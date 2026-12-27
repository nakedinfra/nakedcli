#!/usr/bin/env python3
"""NakedCLI (`naked`) — Unified management CLI for NakedHyper bare-metal ecosystems.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from naked_pkg import (  # noqa: E402
    build_package,
    generate_keypair_files,
    inspect_package,
    verify_package,
)
from naked_store import (  # noqa: E402
    active_server_name,
    check_admission,
    default_server_state,
    fetch_github_release,
    images_dir,
    load_images_index,
    load_server_state,
    load_servers,
    naked_home,
    parse_cpu_centi,
    parse_image_ref,
    parse_memory_mib,
    record_event,
    save_images_index,
    save_server_state,
    save_servers,
)


def emit(obj: dict | list, as_json: bool, text: str | None = None) -> None:
    if as_json:
        print(json.dumps(obj, indent=2, sort_keys=True))
    elif text is not None:
        print(text)
    else:
        print(json.dumps(obj, indent=2, sort_keys=True))


def default_app_name(repo: str) -> str:
    return repo.split("/")[-1].lower()


def next_cell_id(st: dict) -> int:
    used = {int(a["cell_id"]) for a in st["apps"].values()}
    for cid in range(1, 105):
        if cid not in used:
            return cid
    raise RuntimeError("No free cell IDs (Max_Cells=104)")


def load_yaml_file(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"YAML file not found: {path}")
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Deployment YAML must be a mapping")
    return data


def cmd_connect(args: argparse.Namespace) -> None:
    reg = load_servers()
    host = args.host
    name = args.name or host.split(":")[0]
    reg["servers"][name] = {
        "host": host,
        "arch": args.arch,
        "cores": args.cores,
        "ram_mib": parse_memory_mib(args.memory),
        "connected_at": round(time.time(), 3),
    }
    reg["active"] = name
    save_servers(reg)
    st = load_server_state(name)
    record_event(st, "connect", name, f"Connected to {host} ({args.arch}, {args.cores} cores)")
    save_server_state(name, st)
    emit(
        {"connected": True, "server": name, "host": host, "arch": args.arch},
        args.json,
        f"Connected to {name} ({host}) [{args.arch}, {args.cores} cores, {args.memory}]",
    )


def cmd_server(args: argparse.Namespace) -> None:
    reg = load_servers()
    sub = args.server_cmd
    if sub == "add":
        reg["servers"][args.name] = {
            "host": args.host,
            "arch": args.arch,
            "cores": args.cores,
            "ram_mib": parse_memory_mib(args.memory),
        }
        if not reg.get("active"):
            reg["active"] = args.name
        save_servers(reg)
        emit({"added": args.name, "host": args.host}, args.json, f"Added server {args.name} -> {args.host}")
    elif sub == "remove":
        reg["servers"].pop(args.name, None)
        if reg.get("active") == args.name:
            reg["active"] = next(iter(reg["servers"]), None)
        save_servers(reg)
        emit({"removed": args.name}, args.json, f"Removed server {args.name}")
    elif sub == "list":
        rows = []
        for n, m in reg["servers"].items():
            rows.append({"name": n, "host": m["host"], "arch": m.get("arch", "x86_64"), "active": n == reg.get("active")})
        text = "\n".join(
            f"{'*' if r['active'] else ' '} {r['name']:<16} {r['host']:<24} {r['arch']}" for r in rows
        ) or "(no servers configured)"
        emit({"servers": rows}, args.json, text)
    elif sub == "use":
        if args.name not in reg["servers"]:
            raise ValueError(f"Unknown server {args.name!r}")
        reg["active"] = args.name
        save_servers(reg)
        emit({"active": args.name}, args.json, f"Active server: {args.name}")
    elif sub == "info":
        name = active_server_name()
        st = load_server_state(name)
        info = {
            "name": st["name"],
            "host": st["host"],
            "arch": st["arch"],
            "hypervisor": st["hypervisor"],
            "guest_abi_version": st["guest_abi_version"],
            "total_cores": st["total_cores"],
            "guest_cores": st["guest_cores"],
            "total_ram_mib": st["total_ram_mib"],
            "apps_count": len(st["apps"]),
        }
        text = (
            f"Server     : {info['name']} ({info['host']})\n"
            f"Hypervisor : {info['hypervisor']} (Guest ABI v{info['guest_abi_version']})\n"
            f"Arch       : {info['arch']}\n"
            f"Cores      : {info['total_cores']} total ({info['guest_cores']} guest)\n"
            f"RAM        : {info['total_ram_mib']} MiB\n"
            f"Apps       : {info['apps_count']}"
        )
        emit(info, args.json, text)
    elif sub == "resources":
        name = active_server_name()
        st = load_server_state(name)
        used_cpu = sum(int(a["cpu_centi"]) for a in st["apps"].values())
        used_mem = sum(int(a["memory_mib"]) for a in st["apps"].values())
        avail_mem = int(st["total_ram_mib"]) - int(st["hypervisor_reserve_mib"])
        res = {
            "server": name,
            "cpu_total": st["guest_cores"],
            "cpu_used": round(used_cpu / 100.0, 2),
            "cpu_free": round((st["guest_cores"] * 100 - used_cpu) / 100.0, 2),
            "ram_total_mib": st["total_ram_mib"],
            "ram_reserved_mib": st["hypervisor_reserve_mib"],
            "ram_used_mib": used_mem,
            "ram_free_mib": avail_mem - used_mem,
        }
        text = (
            f"CPU : {res['cpu_used']:.2f} / {res['cpu_total']:.2f} guest cores used ({res['cpu_free']:.2f} free)\n"
            f"RAM : {res['ram_used_mib']} / {avail_mem} MiB used ({res['ram_free_mib']} MiB free, {res['ram_reserved_mib']} MiB HV reserve)"
        )
        emit(res, args.json, text)


def _install_app(
    st: dict,
    ref: str,
    cpu_str: str,
    mem_str: str,
    app_name: str | None = None,
    pkg_file: str | None = None,
    pubkey: str | None = None,
    network: str | None = None,
) -> dict:
    repo, ver = parse_image_ref(ref)
    name = app_name or default_app_name(repo)
    cpu_centi, mode = parse_cpu_centi(cpu_str)
    mem_mib = parse_memory_mib(mem_str)

    # Independent package signature verification when local .naked is supplied.
    digest = "unverified-local-state"
    build_seq = 1
    if pkg_file:
        ok, msg, meta = verify_package(
            Path(pkg_file),
            trusted_pub_path=Path(pubkey) if pubkey else None,
            expected_arch=st["arch"],
        )
        if not ok:
            raise ValueError(f"Package verification failed (fail-closed): {msg}")
        digest = meta["image_sha256"]
        build_seq = int(meta["build_seq"])
        ver = meta["version"]

    check_admission(st, name, cpu_centi, mode, mem_mib)
    prev = st["apps"].get(name)
    cid = int(prev["cell_id"]) if prev else next_cell_id(st)
    history = list(prev.get("history", [])) if prev else []
    if prev:
        history.append(
            {
                "image": prev["image"],
                "version": prev["version"],
                "digest": prev["digest"],
                "build_seq": prev["build_seq"],
                "cpu_centi": prev["cpu_centi"],
                "memory_mib": prev["memory_mib"],
            }
        )

    st["last_nonce"] += 1
    rec = {
        "name": name,
        "cell_id": cid,
        "image": f"{repo}@{ver}",
        "repo": repo,
        "version": ver,
        "digest": digest,
        "build_seq": build_seq,
        "arch": st["arch"],
        "mode": mode,
        "cpu_centi": cpu_centi,
        "memory_mib": mem_mib,
        "state": "running",
        "restarts": int(prev["restarts"]) if prev else 0,
        "network": network,
        "history": history[-5:],
        "updated_at": round(time.time(), 3),
    }
    st["apps"][name] = rec
    if network:
        net = st["networks"].setdefault(network, {"type": "private", "members": []})
        if name not in net["members"]:
            net["members"].append(name)
    record_event(st, "install", name, f"{repo}@{ver} cell={cid} cpu={cpu_centi/100:.2f}({mode}) mem={mem_mib}MiB")
    return rec


def cmd_install(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    rec = _install_app(st, args.image, args.cpu, args.memory, args.name, args.package, args.pubkey, args.network)
    save_server_state(sname, st)
    emit(rec, args.json, f"Installed {rec['name']} (cell {rec['cell_id']}) [{rec['image']}] cpu={rec['cpu_centi']/100:.2f} ({rec['mode']}) mem={rec['memory_mib']}MiB -> running")


def cmd_list(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    apps = list(st["apps"].values())
    if not apps:
        emit({"apps": []}, args.json, "(no applications deployed)")
        return
    lines = [f"{'NAME':<14} {'CELL':<5} {'STATE':<10} {'CPU':<12} {'MEM':<9} {'IMAGE'}"]
    for a in sorted(apps, key=lambda x: x["cell_id"]):
        lines.append(
            f"{a['name']:<14} {a['cell_id']:<5} {a['state']:<10} {a['cpu_centi']/100:.2f} ({a['mode'][:4]})  {a['memory_mib']}MiB    {a['image']}"
        )
    emit({"apps": apps}, args.json, "\n".join(lines))


def cmd_inspect(args: argparse.Namespace) -> None:
    st = load_server_state(active_server_name())
    if args.app not in st["apps"]:
        raise ValueError(f"Unknown app {args.app!r}")
    emit(st["apps"][args.app], args.json)


def cmd_lifecycle(args: argparse.Namespace, action: str) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    app = st["apps"].get(args.app)
    if not app:
        raise ValueError(f"Unknown app {args.app!r}")
    st["last_nonce"] += 1
    if action == "start":
        app["state"] = "running"
    elif action == "stop":
        app["state"] = "stopped"
    elif action == "restart":
        app["restarts"] = int(app["restarts"]) + 1
        app["state"] = "running"
    elif action == "remove":
        st["apps"].pop(args.app)
        for net in st["networks"].values():
            if args.app in net["members"]:
                net["members"].remove(args.app)
        record_event(st, "remove", args.app, "Cell removed & resources reclaimed")
        save_server_state(sname, st)
        emit({"removed": args.app}, args.json, f"Removed {args.app}")
        return
    record_event(st, action, args.app, f"state={app['state']} restarts={app['restarts']}")
    save_server_state(sname, st)
    emit(app, args.json, f"{action.title()} {args.app}: state={app['state']} restarts={app['restarts']}")


def cmd_scale(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    app = st["apps"].get(args.app)
    if not app:
        raise ValueError(f"Unknown app {args.app!r}")
    cpu_centi, mode = parse_cpu_centi(args.cpu)
    mem_mib = parse_memory_mib(args.memory)
    check_admission(st, args.app, cpu_centi, mode, mem_mib)
    app["cpu_centi"] = cpu_centi
    app["mode"] = mode
    app["memory_mib"] = mem_mib
    st["last_nonce"] += 1
    record_event(st, "scale", args.app, f"cpu={cpu_centi/100:.2f}({mode}) mem={mem_mib}MiB")
    save_server_state(sname, st)
    emit(app, args.json, f"Scaled {args.app}: cpu={cpu_centi/100:.2f} ({mode}) mem={mem_mib}MiB")


def cmd_upgrade(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    app = st["apps"].get(args.app)
    if not app:
        raise ValueError(f"Unknown app {args.app!r}")
    ref = args.image or app["image"]
    rec = _install_app(
        st,
        ref,
        f"{app['cpu_centi']/100:.2f}",
        f"{app['memory_mib']}MiB",
        app_name=args.app,
        pkg_file=args.package,
        pubkey=args.pubkey,
        network=app.get("network"),
    )
    save_server_state(sname, st)
    emit(rec, args.json, f"Upgraded {args.app} -> {rec['image']} (seq={rec['build_seq']})")


def cmd_rollback(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    app = st["apps"].get(args.app)
    if not app or not app.get("history"):
        raise ValueError(f"No rollback revision available for {args.app!r}")
    prev = app["history"].pop()
    app["image"] = prev["image"]
    app["version"] = prev["version"]
    app["digest"] = prev["digest"]
    app["build_seq"] = prev["build_seq"]
    app["cpu_centi"] = prev["cpu_centi"]
    app["memory_mib"] = prev["memory_mib"]
    app["restarts"] = int(app["restarts"]) + 1
    st["last_nonce"] += 1
    record_event(st, "rollback", args.app, f"Rolled back to {prev['image']} (seq={prev['build_seq']})")
    save_server_state(sname, st)
    emit(app, args.json, f"Rolled back {args.app} -> {app['image']}")


def cmd_top(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    used_cpu = sum(int(a["cpu_centi"]) for a in st["apps"].values())
    used_mem = sum(int(a["memory_mib"]) for a in st["apps"].values())
    avail_mem = int(st["total_ram_mib"]) - int(st["hypervisor_reserve_mib"])
    lines = [
        f"SERVER {sname} ({st['host']}) | {st['arch']} | CPU {used_cpu/100:.2f}/{st['guest_cores']:.2f} | RAM {used_mem}/{avail_mem} MiB",
        f"{'CELL':<5} {'APP':<14} {'STATE':<10} {'CPU':<8} {'MEM':<8} {'RESTARTS'}",
    ]
    for a in sorted(st["apps"].values(), key=lambda x: x["cell_id"]):
        lines.append(f"{a['cell_id']:<5} {a['name']:<14} {a['state']:<10} {a['cpu_centi']/100:<8.2f} {a['memory_mib']:<8} {a['restarts']}")
    emit({"server": sname, "apps": list(st["apps"].values()), "cpu_used": used_cpu / 100.0, "ram_used_mib": used_mem}, args.json, "\n".join(lines))


def cmd_stats(args: argparse.Namespace) -> None:
    st = load_server_state(active_server_name())
    app = st["apps"].get(args.app)
    if not app:
        raise ValueError(f"Unknown app {args.app!r}")
    data = {
        "name": app["name"],
        "cell_id": app["cell_id"],
        "state": app["state"],
        "cpu_allocated": app["cpu_centi"] / 100.0,
        "memory_allocated_mib": app["memory_mib"],
        "restarts": app["restarts"],
        "telemetry_source": "local_control_state",
    }
    emit(data, args.json)


def cmd_logs(args: argparse.Namespace) -> None:
    st = load_server_state(active_server_name())
    evs = [e for e in st["events"] if e["target"] == args.app]
    text = "\n".join(f"[{e['ts']}] {e['kind']}: {e['detail']}" for e in evs) or f"(no logs for {args.app})"
    emit({"app": args.app, "logs": evs}, args.json, text)
    if args.follow and not args.json:
        print("(follow mode: press Ctrl+C to stop)")


def cmd_events(args: argparse.Namespace) -> None:
    st = load_server_state(active_server_name())
    text = "\n".join(f"[{e['ts']}] {e['kind']:<10} {e['target']:<14} {e['detail']}" for e in st["events"]) or "(no events)"
    emit({"events": st["events"]}, args.json, text)


def cmd_network(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    sub = args.net_cmd
    if sub == "create":
        st["networks"][args.name] = {"type": args.type, "members": []}
        record_event(st, "net_create", args.name, f"type={args.type}")
        save_server_state(sname, st)
        emit({"created": args.name, "type": args.type}, args.json, f"Created network {args.name} ({args.type})")
    elif sub == "list":
        text = "\n".join(f"{n:<16} {m['type']:<10} members={','.join(m['members']) or '-'}" for n, m in st["networks"].items())
        emit({"networks": st["networks"]}, args.json, text)
    elif sub == "attach":
        net = st["networks"].setdefault(args.network, {"type": "private", "members": []})
        if args.app not in st["apps"]:
            raise ValueError(f"Unknown app {args.app!r}")
        if args.app not in net["members"]:
            net["members"].append(args.app)
        st["apps"][args.app]["network"] = args.network
        save_server_state(sname, st)
        emit({"attached": args.app, "network": args.network}, args.json, f"Attached {args.app} -> {args.network}")
    elif sub == "detach":
        net = st["networks"].get(args.network)
        if net and args.app in net["members"]:
            net["members"].remove(args.app)
        if args.app in st["apps"] and st["apps"][args.app].get("network") == args.network:
            st["apps"][args.app]["network"] = None
        save_server_state(sname, st)
        emit({"detached": args.app, "network": args.network}, args.json, f"Detached {args.app} from {args.network}")
    elif sub == "remove":
        st["networks"].pop(args.name, None)
        save_server_state(sname, st)
        emit({"removed": args.name}, args.json, f"Removed network {args.name}")


def cmd_bus(args: argparse.Namespace) -> None:
    sname = active_server_name()
    st = load_server_state(sname)
    if args.bus_cmd == "connect":
        if args.source not in st["apps"] or args.destination not in st["apps"]:
            raise ValueError("Source and destination apps must exist")
        if len(st["bus"]) >= 8:
            raise ValueError("Max NakedBus channels (8) reached")
        ch = {"channel_id": len(st["bus"]) + 1, "source": args.source, "destination": args.destination, "epoch": 1}
        st["bus"].append(ch)
        record_event(st, "bus_connect", f"{args.source}->{args.destination}", f"ch={ch['channel_id']}")
        save_server_state(sname, st)
        emit(ch, args.json, f"NakedBus ch{ch['channel_id']}: {args.source} -> {args.destination}")
    elif args.bus_cmd == "list":
        text = "\n".join(f"ch{c['channel_id']} {c['source']} -> {c['destination']} (epoch={c['epoch']})" for c in st["bus"]) or "(no bus channels)"
        emit({"channels": st["bus"]}, args.json, text)


def cmd_pull(args: argparse.Namespace) -> None:
    repo, ver = parse_image_ref(args.ref)
    arch = args.arch
    rel = fetch_github_release(repo, ver, arch)
    idx = load_images_index()
    key = f"{repo}@{rel['tag']}"
    idx["images"][key] = rel
    save_images_index(idx)
    emit(rel, args.json, f"Resolved {key} ({arch}) -> asset={rel['asset'] or 'none'} url={rel['url']}")


def cmd_images(args: argparse.Namespace) -> None:
    idx = load_images_index()
    text = "\n".join(f"{k:<36} asset={v.get('asset') or '-'}" for k, v in idx["images"].items()) or "(no cached images)"
    emit(idx, args.json, text)


def cmd_image(args: argparse.Namespace) -> None:
    if args.img_cmd == "inspect":
        meta = inspect_package(Path(args.image))
        emit(meta, args.json)
    elif args.img_cmd == "verify":
        ok, msg, meta = verify_package(
            Path(args.image),
            trusted_pub_path=Path(args.pubkey) if args.pubkey else None,
            expected_arch=args.arch,
        )
        emit({"valid": ok, "reason": msg, "manifest": meta}, args.json, f"{'VALID' if ok else 'REJECTED'}: {msg}")
        if not ok:
            sys.exit(1)
    elif args.img_cmd == "remove":
        idx = load_images_index()
        idx["images"].pop(args.image, None)
        save_images_index(idx)
        emit({"removed": args.image}, args.json, f"Removed image {args.image}")


def cmd_pkg(args: argparse.Namespace) -> None:
    if args.pkg_cmd == "keygen":
        generate_keypair_files(Path(args.priv), Path(args.pub))
        emit({"priv": args.priv, "pub": args.pub}, args.json, f"Generated Ed25519 keypair: {args.priv}, {args.pub}")
    elif args.pkg_cmd == "build":
        res = build_package(
            image_path=Path(args.image),
            out_path=Path(args.out),
            name=args.name,
            version=args.version,
            arch=args.arch,
            build_seq=args.seq,
            priv_key_path=Path(args.key),
            cpu_min=float(args.cpu_min),
            cpu_rec=float(args.cpu_rec),
            mem_min_mib=parse_memory_mib(args.mem_min),
            mem_rec_mib=parse_memory_mib(args.mem_rec),
            cell_id_hint=args.cell_id,
        )
        emit(res, args.json, f"Built & signed {res['package']} (sha256={res['image_sha256'][:16]}...)")
    elif args.pkg_cmd == "inspect":
        emit(inspect_package(Path(args.package)), args.json)
    elif args.pkg_cmd == "verify":
        ok, msg, meta = verify_package(Path(args.package), Path(args.pubkey), args.arch)
        emit({"valid": ok, "reason": msg, "manifest": meta}, args.json, f"{'VALID' if ok else 'REJECTED'}: {msg}")
        if not ok:
            sys.exit(1)


def _compute_plan(cfg: dict, st: dict) -> list[dict]:
    actions = []
    desired = cfg.get("applications", {})
    for name, spec in desired.items():
        cpu_centi, mode = parse_cpu_centi(str(spec["cpu"]))
        mem_mib = parse_memory_mib(str(spec["memory"]))
        cur = st["apps"].get(name)
        if not cur:
            actions.append({"action": "install", "app": name, "image": spec["image"], "cpu_centi": cpu_centi, "mode": mode, "memory_mib": mem_mib, "network": spec.get("network")})
        elif cur["image"] != spec["image"] or cur["cpu_centi"] != cpu_centi or cur["memory_mib"] != mem_mib:
            actions.append({"action": "update", "app": name, "image": spec["image"], "cpu_centi": cpu_centi, "mode": mode, "memory_mib": mem_mib, "network": spec.get("network")})
    return actions


def cmd_yaml(args: argparse.Namespace, verb: str) -> None:
    cfg = load_yaml_file(args.file)
    if verb == "validate":
        assert "applications" in cfg and isinstance(cfg["applications"], dict), "missing applications mapping"
        for name, spec in cfg["applications"].items():
            parse_image_ref(spec["image"])
            parse_cpu_centi(str(spec["cpu"]))
            parse_memory_mib(str(spec["memory"]))
        emit({"valid": True, "apps": list(cfg["applications"])}, args.json, f"VALID: {args.file} ({len(cfg['applications'])} apps)")
        return

    sname = active_server_name(cfg.get("server"))
    st = load_server_state(sname)
    actions = _compute_plan(cfg, st)
    if verb in ("plan", "diff"):
        text = "\n".join(f"  + {a['action']:<8} {a['app']:<14} {a['image']} cpu={a['cpu_centi']/100:.2f} mem={a['memory_mib']}MiB" for a in actions) or "No changes required (in sync)."
        emit({"server": sname, "actions": actions}, args.json, text)
    elif verb == "apply":
        for n, nspec in cfg.get("networks", {}).items():
            st["networks"].setdefault(n, {"type": nspec.get("type", "private"), "members": []})
        for a in actions:
            _install_app(st, a["image"], f"{a['cpu_centi']/100:.2f}", f"{a['memory_mib']}MiB", app_name=a["app"], network=a["network"])
        save_server_state(sname, st)
        emit({"applied": len(actions), "actions": actions}, args.json, f"Applied {len(actions)} change(s) to {sname}.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="naked", description="NakedCLI — Unified Naked ecosystem management")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("connect")
    c.add_argument("host")
    c.add_argument("--name")
    c.add_argument("--arch", default="x86_64", choices=["x86_64", "aarch64"])
    c.add_argument("--cores", type=int, default=8)
    c.add_argument("--memory", default="16GiB")

    sv = sub.add_parser("server")
    sv_s = sv.add_subparsers(dest="server_cmd", required=True)
    sa = sv_s.add_parser("add"); sa.add_argument("name"); sa.add_argument("host"); sa.add_argument("--arch", default="x86_64"); sa.add_argument("--cores", type=int, default=8); sa.add_argument("--memory", default="16GiB")
    sr = sv_s.add_parser("remove"); sr.add_argument("name")
    sv_s.add_parser("list")
    su = sv_s.add_parser("use"); su.add_argument("name")
    sv_s.add_parser("info")
    sv_s.add_parser("resources")

    ins = sub.add_parser("install")
    ins.add_argument("image")
    ins.add_argument("--cpu", required=True)
    ins.add_argument("--memory", required=True)
    ins.add_argument("--name")
    ins.add_argument("--package")
    ins.add_argument("--pubkey")
    ins.add_argument("--network")

    sub.add_parser("list")
    ip = sub.add_parser("inspect"); ip.add_argument("app")
    for act in ("start", "stop", "restart", "remove"):
        ap = sub.add_parser(act); ap.add_argument("app")

    up = sub.add_parser("upgrade"); up.add_argument("app"); up.add_argument("--image"); up.add_argument("--package"); up.add_argument("--pubkey")
    sc = sub.add_parser("scale"); sc.add_argument("app"); sc.add_argument("--cpu", required=True); sc.add_argument("--memory", required=True)
    rb = sub.add_parser("rollback"); rb.add_argument("app")

    sub.add_parser("top")
    stt = sub.add_parser("stats"); stt.add_argument("app")
    lg = sub.add_parser("logs"); lg.add_argument("app"); lg.add_argument("--follow", action="store_true")
    sub.add_parser("events")

    nw = sub.add_parser("network")
    nw_s = nw.add_subparsers(dest="net_cmd", required=True)
    nc = nw_s.add_parser("create"); nc.add_argument("name"); nc.add_argument("--type", default="private")
    nw_s.add_parser("list")
    na = nw_s.add_parser("attach"); na.add_argument("app"); na.add_argument("network")
    nd = nw_s.add_parser("detach"); nd.add_argument("app"); nd.add_argument("network")
    nrm = nw_s.add_parser("remove"); nrm.add_argument("name")

    bs = sub.add_parser("bus")
    bs_s = bs.add_subparsers(dest="bus_cmd", required=True)
    bc = bs_s.add_parser("connect"); bc.add_argument("source"); bc.add_argument("destination")
    bs_s.add_parser("list")

    pl = sub.add_parser("pull"); pl.add_argument("ref"); pl.add_argument("--arch", default="x86_64")
    sub.add_parser("images")
    im = sub.add_parser("image")
    im_s = im.add_subparsers(dest="img_cmd", required=True)
    imi = im_s.add_parser("inspect"); imi.add_argument("image")
    imv = im_s.add_parser("verify"); imv.add_argument("image"); imv.add_argument("--pubkey"); imv.add_argument("--arch")
    imr = im_s.add_parser("remove"); imr.add_argument("image")

    pk = sub.add_parser("pkg")
    pk_s = pk.add_subparsers(dest="pkg_cmd", required=True)
    pg = pk_s.add_parser("keygen"); pg.add_argument("--priv", required=True); pg.add_argument("--pub", required=True)
    pb = pk_s.add_parser("build")
    pb.add_argument("--image", required=True); pb.add_argument("--out", required=True)
    pb.add_argument("--name", required=True); pb.add_argument("--version", required=True)
    pb.add_argument("--arch", required=True, choices=["x86_64", "aarch64"])
    pb.add_argument("--seq", type=int, required=True); pb.add_argument("--key", required=True)
    pb.add_argument("--cpu-min", default="0.25"); pb.add_argument("--cpu-rec", default="1.0")
    pb.add_argument("--mem-min", default="64MiB"); pb.add_argument("--mem-rec", default="512MiB")
    pb.add_argument("--cell-id", type=int, default=1)
    pi = pk_s.add_parser("inspect"); pi.add_argument("package")
    pv = pk_s.add_parser("verify"); pv.add_argument("package"); pv.add_argument("--pubkey", required=True); pv.add_argument("--arch")

    for yv in ("validate", "plan", "apply", "diff"):
        yp = sub.add_parser(yv); yp.add_argument("file")

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.cmd == "connect": cmd_connect(args)
        elif args.cmd == "server": cmd_server(args)
        elif args.cmd == "install": cmd_install(args)
        elif args.cmd == "list": cmd_list(args)
        elif args.cmd == "inspect": cmd_inspect(args)
        elif args.cmd in ("start", "stop", "restart", "remove"): cmd_lifecycle(args, args.cmd)
        elif args.cmd == "scale": cmd_scale(args)
        elif args.cmd == "upgrade": cmd_upgrade(args)
        elif args.cmd == "rollback": cmd_rollback(args)
        elif args.cmd == "top": cmd_top(args)
        elif args.cmd == "stats": cmd_stats(args)
        elif args.cmd == "logs": cmd_logs(args)
        elif args.cmd == "events": cmd_events(args)
        elif args.cmd == "network": cmd_network(args)
        elif args.cmd == "bus": cmd_bus(args)
        elif args.cmd == "pull": cmd_pull(args)
        elif args.cmd == "images": cmd_images(args)
        elif args.cmd == "image": cmd_image(args)
        elif args.cmd == "pkg": cmd_pkg(args)
        elif args.cmd in ("validate", "plan", "apply", "diff"): cmd_yaml(args, args.cmd)
        return 0
    except Exception as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
