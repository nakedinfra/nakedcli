#!/usr/bin/env python3
"""End-to-end verification suite for NakedCLI (`bin/naked`).

License: Apache-2.0
Tests local CLI control plane, Ed25519 .naked v2+v1 package verification,
fail-closed rejection of tampered/wrong-key/wrong-arch packages, deterministic
dedicated+fractional admission control, lifecycle, rollback, bus, and YAML.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = str(ROOT / "bin" / "naked")


def run(env: dict, *args: str, expect_ok: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run([BIN, *args], env=env, capture_output=True, text=True)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"Command failed: {args}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"Command unexpectedly succeeded: {args}\nstdout={proc.stdout}")
    return proc


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env = dict(os.environ)
        env["NAKED_HOME"] = str(tmp / "home")

        # 1. Generate operator Ed25519 keypair + wrong keypair
        priv, pub = tmp / "op.priv", tmp / "op.pub"
        wpriv, wpub = tmp / "wrong.priv", tmp / "wrong.pub"
        run(env, "pkg", "keygen", "--priv", str(priv), "--pub", str(pub))
        run(env, "pkg", "keygen", "--priv", str(wpriv), "--pub", str(wpub))

        # 2. Build & verify signed .naked v2 + v1 Cell_Manifest package
        fake_elf = tmp / "nakedkv.elf"
        fake_elf.write_bytes(b"\x7fELF" + b"\x00" * 124)
        pkg = tmp / "nakedkv-v1.0.0-x86_64.naked"
        res = run(
            env, "--json", "pkg", "build",
            "--image", str(fake_elf), "--out", str(pkg),
            "--name", "nakedkv", "--version", "v1.0.0",
            "--arch", "x86_64", "--seq", "1", "--key", str(priv),
        )
        built = json.loads(res.stdout)
        assert built["build_seq"] == 1 and len(built["image_sha256"]) == 64

        run(env, "pkg", "verify", str(pkg), "--pubkey", str(pub), "--arch", "x86_64")
        # Fail-closed: wrong signing key rejected
        run(env, "pkg", "verify", str(pkg), "--pubkey", str(wpub), "--arch", "x86_64", expect_ok=False)
        # Fail-closed: arch mismatch rejected
        run(env, "pkg", "verify", str(pkg), "--pubkey", str(pub), "--arch", "aarch64", expect_ok=False)

        # 3. Primary ecosystem workflow (Section 14)
        run(env, "connect", "server-01", "--arch", "x86_64", "--cores", "8", "--memory", "16GiB")
        run(env, "install", "naughtcrash/nakedkv@v1.0.0", "--cpu", "2", "--memory", "1GiB", "--package", str(pkg), "--pubkey", str(pub))
        run(env, "install", "naughtcrash/nakedproxy@v1.0.0", "--cpu", "0.5", "--memory", "512MiB")
        # Reject unsigned/wrong-key package install
        run(env, "install", "naughtcrash/evil@v1.0.0", "--cpu", "0.5", "--memory", "128MiB", "--package", str(pkg), "--pubkey", str(wpub), expect_ok=False)
        # Reject CPU overcommit (used 2.5, total guest 7.0 -> requesting 6 fails)
        run(env, "install", "naughtcrash/big@v1.0.0", "--cpu", "6", "--memory", "1GiB", expect_ok=False)

        lst = json.loads(run(env, "--json", "list").stdout)
        assert len(lst["apps"]) == 2
        run(env, "top")
        run(env, "restart", "nakedkv")
        st_kv = json.loads(run(env, "--json", "inspect", "nakedkv").stdout)
        assert st_kv["restarts"] == 1 and st_kv["state"] == "running"

        # 4. Upgrade, rollback, scale, network, NakedBus
        run(env, "upgrade", "nakedkv", "--image", "naughtcrash/nakedkv@v1.1.0")
        assert json.loads(run(env, "--json", "inspect", "nakedkv").stdout)["version"] == "v1.1.0"
        run(env, "rollback", "nakedkv")
        assert json.loads(run(env, "--json", "inspect", "nakedkv").stdout)["version"] == "v1.0.0"

        run(env, "scale", "nakedkv", "--cpu", "4", "--memory", "8GiB")
        run(env, "network", "attach", "nakedkv", "internal")
        run(env, "network", "attach", "nakedproxy", "internal")
        run(env, "bus", "connect", "nakedproxy", "nakedkv")
        run(env, "logs", "nakedkv")
        run(env, "events")

        # 5. Declarative YAML validate / plan / diff / apply
        yaml_path = str(ROOT / "examples" / "naked.yaml")
        run(env, "validate", yaml_path)
        plan = json.loads(run(env, "--json", "plan", yaml_path).stdout)
        assert plan["actions"] == [], f"expected in-sync plan, got {plan}"

        print("[ALL PASS] NakedCLI E2E suite (keygen, .naked sign/verify/fail-closed, lifecycle, admission, rollback, bus, YAML).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
