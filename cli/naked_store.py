#!/usr/bin/env python3
"""Persistent state store, admission control, and GitHub Releases resolver for NakedCLI.

License: Apache-2.0
Note: State files under ~/.naked/ (or $NAKED_HOME) model multi-server deployments
and persist resolved digests, audit logs, networks, and NakedBus channels.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

MEM_RE = re.compile(r"^(\d+)(MiB|GiB|M|G)?$", re.IGNORECASE)
MAX_GUEST_CORES = 15
HYPERVISOR_RESERVE_FRAMES = 8
MAX_FRAMES = 256  # 512 MiB default NakedHyper v1 window (2 MiB/frame)
FRAME_SIZE_MIB = 2


def naked_home() -> Path:
    base = Path(os.environ.get("NAKED_HOME", Path.home() / ".naked"))
    base.mkdir(parents=True, exist_ok=True)
    return base


def parse_memory_mib(raw: str) -> int:
    m = MEM_RE.match(raw.strip())
    if not m:
        raise ValueError(f"Invalid memory size {raw!r} (expected e.g. 512MiB, 8GiB)")
    val = int(m.group(1))
    unit = (m.group(2) or "MiB").lower()
    if unit in ("gib", "g"):
        return val * 1024
    return val


def parse_cpu_centi(raw: str) -> tuple[int, str]:
    """Return (centi_cpu_units, mode). Rejects invalid or <=0 allocations."""
    val = float(raw)
    if val <= 0:
        raise ValueError("CPU allocation must be > 0")
    centi = round(val * 100)
    if abs(val * 100 - centi) > 1e-6:
        raise ValueError("Fractional CPU granularity is 0.01")
    if centi < 100:
        return centi, "fractional"
    if centi % 100 != 0:
        raise ValueError("Multi-core fractional allocations are not supported; use integer cores or 0.01..0.99")
    return centi, "dedicated"


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def save_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def servers_path() -> Path:
    return naked_home() / "servers.json"


def load_servers() -> dict:
    return load_json(servers_path(), {"active": None, "servers": {}})


def save_servers(data: dict) -> None:
    save_json_atomic(servers_path(), data)


def server_state_path(name: str) -> Path:
    return naked_home() / "state" / f"{name}.json"


def default_server_state(name: str, host: str, arch: str = "x86_64", cores: int = 8, ram_mib: int = 512) -> dict:
    return {
        "name": name,
        "host": host,
        "arch": arch,
        "hypervisor": "NakedHyper",
        "guest_abi_version": 1,
        "total_cores": cores,
        "guest_cores": max(1, cores - 1),
        "total_ram_mib": ram_mib,
        "hypervisor_reserve_mib": HYPERVISOR_RESERVE_FRAMES * FRAME_SIZE_MIB,
        "core_reserve_centi": 5,
        "last_nonce": 0,
        "apps": {},
        "networks": {"internal": {"type": "private", "members": []}},
        "bus": [],
        "events": [],
        "audit": [],
    }


def load_server_state(name: str) -> dict:
    reg = load_servers()
    if name not in reg["servers"]:
        raise ValueError(f"Unknown server {name!r}")
    meta = reg["servers"][name]
    return load_json(
        server_state_path(name),
        default_server_state(
            name,
            meta["host"],
            meta.get("arch", "x86_64"),
            meta.get("cores", 8),
            meta.get("ram_mib", 512),
        ),
    )


def save_server_state(name: str, st: dict) -> None:
    save_json_atomic(server_state_path(name), st)


def record_event(st: dict, kind: str, target: str, detail: str) -> None:
    entry = {"ts": round(time.time(), 3), "kind": kind, "target": target, "detail": detail}
    st["events"].append(entry)
    st["audit"].append(entry)
    if len(st["events"]) > 200:
        st["events"] = st["events"][-200:]


def active_server_name(override: str | None = None) -> str:
    reg = load_servers()
    name = override or reg.get("active")
    if not name or name not in reg["servers"]:
        raise ValueError("No active server. Run `naked connect <host>` or `naked server use <name>`.")
    return name


def check_admission(st: dict, app_name: str, cpu_centi: int, mode: str, mem_mib: int) -> None:
    """Deterministic admission check matching NakedCLI_Admission."""
    used_cpu_centi = 0
    used_mem_mib = 0
    for k, app in st["apps"].items():
        if k == app_name:
            continue
        used_cpu_centi += int(app["cpu_centi"])
        used_mem_mib += int(app["memory_mib"])

    max_cpu_centi = int(st["guest_cores"]) * 100
    if used_cpu_centi + cpu_centi > max_cpu_centi:
        raise ValueError(
            f"CPU overcommit rejected: requested {cpu_centi/100:.2f} + used {used_cpu_centi/100:.2f} > {max_cpu_centi/100:.2f} guest cores"
        )

    avail_mem_mib = int(st["total_ram_mib"]) - int(st["hypervisor_reserve_mib"])
    if used_mem_mib + mem_mib > avail_mem_mib:
        raise ValueError(
            f"Memory overcommit rejected: requested {mem_mib}MiB + used {used_mem_mib}MiB > {avail_mem_mib}MiB available (reserve={st['hypervisor_reserve_mib']}MiB)"
        )


def parse_image_ref(ref: str) -> tuple[str, str]:
    """Accept naughtcrash/nakedkv@v1.0.0 or github.com/owner/repo@v1.0.0."""
    clean = ref.strip()
    if clean.startswith("github.com/"):
        clean = clean[len("github.com/") :]
    if "@" in clean:
        repo, ver = clean.split("@", 1)
    else:
        repo, ver = clean, "latest"
    if repo.count("/") != 1:
        raise ValueError(f"Invalid repository reference {ref!r}; expected owner/repo[@version]")
    return repo, ver


def fetch_github_release(repo: str, version: str, arch: str) -> dict:
    """Resolve GitHub Release metadata for a public or private repo.

    Never executes downloaded code or scripts. Supports GITHUB_TOKEN / GH_TOKEN.
    """
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if version == "latest":
        url = f"https://api.github.com/repos/{repo}/releases/latest"
    else:
        url = f"https://api.github.com/repos/{repo}/releases/tags/{version}"
    req = urllib.request.Request(url)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "NakedCLI/0.1.0")
    if token:
        req.add_header("Authorization", f"Bearer {token}")

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            rel = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GitHub Releases API error {exc.code} for {repo}@{version}") from exc

    tag = rel.get("tag_name", version)
    assets = rel.get("assets", [])
    chosen = None
    for a in assets:
        nm = a.get("name", "")
        if nm.endswith(".naked") and (arch in nm or "any" in nm):
            chosen = a
            break
    return {
        "repo": repo,
        "tag": tag,
        "url": rel.get("html_url"),
        "asset": chosen.get("name") if chosen else None,
        "download_url": chosen.get("browser_download_url") if chosen else None,
        "asset_count": len(assets),
    }


def images_dir() -> Path:
    d = naked_home() / "images"
    d.mkdir(parents=True, exist_ok=True)
    return d


def load_images_index() -> dict:
    return load_json(images_dir() / "index.json", {"images": {}})


def save_images_index(idx: dict) -> None:
    save_json_atomic(images_dir() / "index.json", idx)
