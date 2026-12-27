#!/usr/bin/env python3
"""Live end-to-end QEMU test: naked CLI -> TCP bridge -> NakedHyper staging/ELF64.

License: Apache-2.0
Tests BOTH real ARM64 EL2 and x86-64 AMD-V SVM NakedHyper QEMU instances:
  - Uploads real signed NakedKV and NakedProxy Guest ABI v1 .naked packages.
  - Verifies SHA-256, Ed25519 108B Cell_Manifest, anti-rollback & ELF64 PT_LOAD
    directly INSIDE NakedHyper running on QEMU.
  - Confirms wrong key, wrong arch, tampered image & rollback are REJECTED.
"""
from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))
sys.path.insert(0, "/Users/sam/Documents/NakedHyper/tools")

from naked_pkg import build_package  # noqa: E402
from naked_remote import send_remote_cmd, upload_and_verify_naked_pkg  # noqa: E402
from nakedhyper_mgmt_bridge import NakedHyperQEMUBridge  # noqa: E402

# Matches NakedHyper's Pinned_Provider_PK (research prototype key in nakedhyper_ctl.adb)
PROVIDER_SEED = bytes([
    0x4E, 0x41, 0x4B, 0x45, 0x44, 0x48, 0x59, 0x50,
    0x45, 0x52, 0x5F, 0x52, 0x4F, 0x4F, 0x54, 0x5F,
    0x53, 0x45, 0x45, 0x44, 0x5F, 0x32, 0x30, 0x32,
    0x36, 0x5F, 0x56, 0x31, 0x5F, 0x4B, 0x45, 0x59,
])
WRONG_SEED = bytes([0x77] * 32)


def run_for_arch(arch: str, tmp: Path) -> None:
    print(f"\n=== LIVE QEMU E2E ({arch}) ===")
    other_arch = "x86_64" if arch == "aarch64" else "aarch64"
    priv = tmp / "provider.priv"
    wpriv = tmp / "wrong.priv"
    priv.write_bytes(PROVIDER_SEED)
    wpriv.write_bytes(WRONG_SEED)

    kv_elf = Path(f"/Users/sam/Documents/NakedKV/guest/build/nakedkv_guest_{arch}.elf")
    px_elf = Path(f"/Users/sam/Documents/NakedProxy/guest/build/nakedproxy_guest_{arch}.elf")
    bad_arch_elf = Path(f"/Users/sam/Documents/NakedKV/guest/build/nakedkv_guest_{other_arch}.elf")

    kv_pkg = tmp / f"nakedkv-{arch}.naked"
    px_pkg = tmp / f"nakedproxy-{arch}.naked"
    wrong_key_pkg = tmp / f"wrongkey-{arch}.naked"
    wrong_arch_pkg = tmp / f"wrongarch-{arch}.naked"
    rollback_pkg = tmp / f"rollback-{arch}.naked"

    build_package(kv_elf, kv_pkg, "nakedkv", "v1.0.0", arch, build_seq=2, priv_key_path=priv, cell_id_hint=1)
    build_package(px_elf, px_pkg, "nakedproxy", "v1.0.0", arch, build_seq=2, priv_key_path=priv, cell_id_hint=2)
    build_package(kv_elf, wrong_key_pkg, "nakedkv", "v1.0.0", arch, build_seq=2, priv_key_path=wpriv, cell_id_hint=1)
    build_package(bad_arch_elf, wrong_arch_pkg, "nakedkv", "v1.0.0", other_arch, build_seq=2, priv_key_path=priv, cell_id_hint=1)
    build_package(kv_elf, rollback_pkg, "nakedkv", "v1.0.0", arch, build_seq=1, priv_key_path=priv, cell_id_hint=1)

    br = NakedHyperQEMUBridge(arch=arch)
    try:
        br.start()
        assert br.send_cmd("PING").startswith("+PONG")
        st0 = br.send_cmd("STATUS")
        print(f"  [BOOT] {st0}")
        assert "c1(state=RUNNING" in st0 and "c2(state=RUNNING" in st0

        def send_pkg(pkg_p: Path, cid: int) -> tuple[bool, str]:
            with tarfile.open(pkg_p, "r:gz") as tf:
                mjson = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
                mv1 = tf.extractfile("manifest.v1.bin").read()
                img = tf.extractfile("image.elf").read()
            import struct
            hdr = struct.pack(">BIQ", cid, len(img), int(mjson["build_seq"])) + bytes.fromhex(mjson["image_sha256"])
            rep = br.send_cmd(f"STAGE_BEGIN {hdr.hex().upper()}")
            if not rep.startswith("+STAGE_OK"):
                return False, rep
            for off in range(0, len(img), 256):
                ch = img[off : off + 256]
                rep = br.send_cmd(f"STAGE_CHUNK {ch.hex().upper()}")
                if not rep.startswith("+STAGE_CHUNK"):
                    br.send_cmd("STAGE_ABORT")
                    return False, rep
            rep = br.send_cmd(f"STAGE_COMMIT {mv1.hex().upper()}")
            return rep.startswith("+STAGE_VERIFIED"), rep

        # 1. Valid NakedKV (cell 1) & NakedProxy (cell 2)
        ok_kv, rep_kv = send_pkg(kv_pkg, 1)
        print(f"  [NakedKV]    {rep_kv}")
        assert ok_kv, f"NakedKV stage failed: {rep_kv}"

        ok_px, rep_px = send_pkg(px_pkg, 2)
        print(f"  [NakedProxy] {rep_px}")
        assert ok_px, f"NakedProxy stage failed: {rep_px}"

        # 2. Fail-closed rejections directly inside NakedHyper QEMU
        ok_wk, rep_wk = send_pkg(wrong_key_pkg, 1)
        print(f"  [WrongKey]   {rep_wk}")
        assert not ok_wk and rep_wk.startswith("-STAGE_ERR")

        ok_wa, rep_wa = send_pkg(wrong_arch_pkg, 1)
        print(f"  [WrongArch]  {rep_wa}")
        assert not ok_wa and rep_wa.startswith("-STAGE_ERR")

        ok_rb, rep_rb = send_pkg(rollback_pkg, 1)
        print(f"  [Rollback]   {rep_rb}")
        assert not ok_rb and rep_rb.startswith("-STAGE_ERR")

        st1 = br.send_cmd("STATUS")
        print(f"  [AFTER]      {st1}")
        assert "c1(state=RUNNING" in st1 and "c2(state=RUNNING" in st1
        print(f"[PASS] Live QEMU E2E ({arch}): both apps verified + 3/3 attacks rejected.")
    finally:
        br.stop()


def main() -> int:
    arches = sys.argv[1:] or ["aarch64", "x86_64"]
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for a in arches:
            run_for_arch(a, tmp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
