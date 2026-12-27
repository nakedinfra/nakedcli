#!/usr/bin/env python3
"""Naked application package (.naked) builder, signer, inspector, and verifier.

License: Apache-2.0
Extends NakedHyper's 108-byte v1 Cell_Manifest with a versioned v2 JSON manifest
packaged alongside the raw executable image inside a deterministic tar.gz (.naked).
"""
from __future__ import annotations

import hashlib
import io
import json
import struct
import tarfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PACKAGE_SPEC_VERSION = 2
GUEST_ABI_VERSION = 1
CELL_MANIFEST_V1_LEN = 108
MAX_IMAGE_BYTES = 64 * 1024 * 1024  # 64 MiB bounded parser limit
VALID_ARCHES = ("x86_64", "aarch64")


@dataclass
class NakedManifestV2:
    package_spec_version: int
    name: str
    version: str
    arch: str
    nakedcore_compat: str
    guest_abi_version: int
    build_seq: int
    image_filename: str
    image_size: int
    image_sha256: str
    cpu_min: float
    cpu_recommended: float
    memory_min_mib: int
    memory_recommended_mib: int
    network_required: bool
    devices: list[str]
    permissions: list[str]
    storage_mib: int
    health_check: dict
    state_migration_compat: str
    entry_pa: int = 0x0020_0000
    cell_id_hint: int = 1


def canonical_manifest_bytes(m: NakedManifestV2) -> bytes:
    return json.dumps(asdict(m), sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_v1_cell_manifest_payload(cell_id: int, build_seq: int, image_sha256_hex: str) -> bytes:
    """Exact 44-byte unsigned body of NakedHyper's 108-byte Cell_Manifest."""
    digest = bytes.fromhex(image_sha256_hex)
    if len(digest) != 32:
        raise ValueError("image_sha256 must be 64 hex chars (32 bytes)")
    return struct.pack(">IQ", cell_id, build_seq) + digest


def sign_v1_cell_manifest(
    priv: Ed25519PrivateKey, cell_id: int, build_seq: int, image_sha256_hex: str
) -> bytes:
    body = build_v1_cell_manifest_payload(cell_id, build_seq, image_sha256_hex)
    sig = priv.sign(body)
    out = sig + body
    assert len(out) == CELL_MANIFEST_V1_LEN
    return out


def verify_v1_cell_manifest(
    pub: Ed25519PublicKey,
    manifest_v1: bytes,
    expected_cell: int,
    installed_seq: int,
    actual_sha256_hex: str,
    allow_rollback: bool = False,
) -> Tuple[bool, str, int]:
    if len(manifest_v1) != CELL_MANIFEST_V1_LEN:
        return False, "invalid v1 manifest length", 0
    sig, body = manifest_v1[:64], manifest_v1[64:]
    try:
        pub.verify(sig, body)
    except InvalidSignature:
        return False, "bad Ed25519 signature on v1 manifest", 0
    cell_id, build_seq = struct.unpack(">IQ", body[:12])
    sha_hex = body[12:44].hex()
    if cell_id != expected_cell:
        return False, f"cell_id mismatch (got {cell_id}, expected {expected_cell})", 0
    if sha_hex != actual_sha256_hex.lower():
        return False, "image SHA-256 mismatch against v1 manifest", 0
    if build_seq == 0:
        return False, "build_seq must be >= 1", 0
    if not allow_rollback and build_seq <= installed_seq:
        return False, f"rollback blocked (build_seq={build_seq} <= installed={installed_seq})", 0
    return True, "ok", build_seq


def generate_keypair_files(priv_path: Path, pub_path: Path) -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_bytes(priv.private_bytes_raw())
    pub_path.write_bytes(pub.public_bytes_raw())
    priv_path.chmod(0o600)


def load_private_key(path: Path) -> Ed25519PrivateKey:
    raw = path.read_bytes()
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte raw Ed25519 seed in {path}")
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_public_key(path: Path) -> Ed25519PublicKey:
    raw = path.read_bytes()
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte raw Ed25519 public key in {path}")
    return Ed25519PublicKey.from_public_bytes(raw)


def build_package(
    image_path: Path,
    out_path: Path,
    name: str,
    version: str,
    arch: str,
    build_seq: int,
    priv_key_path: Path,
    cpu_min: float = 0.25,
    cpu_rec: float = 1.0,
    mem_min_mib: int = 64,
    mem_rec_mib: int = 512,
    nakedcore_compat: str = ">=0.1.0",
    cell_id_hint: int = 1,
    storage_mib: int = 0,
    permissions: list[str] | None = None,
) -> dict:
    if arch not in VALID_ARCHES:
        raise ValueError(f"Unsupported arch {arch!r}; expected one of {VALID_ARCHES}")
    raw = image_path.read_bytes()
    if not raw or len(raw) > MAX_IMAGE_BYTES:
        raise ValueError(f"Image size out of bounds: {len(raw)}")

    sha = hashlib.sha256(raw).hexdigest()
    priv = load_private_key(priv_key_path)
    pub_hex = priv.public_key().public_bytes_raw().hex()

    manifest = NakedManifestV2(
        package_spec_version=PACKAGE_SPEC_VERSION,
        name=name,
        version=version,
        arch=arch,
        nakedcore_compat=nakedcore_compat,
        guest_abi_version=GUEST_ABI_VERSION,
        build_seq=build_seq,
        image_filename="image.elf",
        image_size=len(raw),
        image_sha256=sha,
        cpu_min=cpu_min,
        cpu_recommended=cpu_rec,
        memory_min_mib=mem_min_mib,
        memory_recommended_mib=mem_rec_mib,
        network_required=True,
        devices=[],
        permissions=permissions or ["net:virtio", "bus:spsc"],
        storage_mib=storage_mib,
        health_check={"type": "heartbeat", "interval_ms": 1000, "timeout_ms": 5000},
        state_migration_compat="arena-v1",
        cell_id_hint=cell_id_hint,
    )

    m_bytes = canonical_manifest_bytes(manifest)
    sig_v2 = priv.sign(m_bytes)
    manifest_v1 = sign_v1_cell_manifest(priv, cell_id_hint, build_seq, sha)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_path, "w:gz") as tf:
        for fname, data in [
            ("manifest.json", m_bytes),
            ("manifest.sig", sig_v2),
            ("manifest.v1.bin", manifest_v1),
            ("signer.pub", priv.public_key().public_bytes_raw()),
            ("image.elf", raw),
        ]:
            info = tarfile.TarInfo(name=fname)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))

    return {
        "package": str(out_path),
        "name": name,
        "version": version,
        "arch": arch,
        "build_seq": build_seq,
        "image_sha256": sha,
        "signer_pub_hex": pub_hex,
    }


def _read_pkg_members(pkg_path: Path) -> dict[str, bytes]:
    expected = {"manifest.json", "manifest.sig", "manifest.v1.bin", "signer.pub", "image.elf"}
    members: dict[str, bytes] = {}
    with tarfile.open(pkg_path, "r:gz") as tf:
        for ti in tf.getmembers():
            if not ti.isfile() or ti.name not in expected:
                continue
            if ti.size > MAX_IMAGE_BYTES + 1024 * 1024:
                raise ValueError(f"Member {ti.name} exceeds size limit")
            f = tf.extractfile(ti)
            if f is None:
                continue
            members[ti.name] = f.read()
    missing = expected - set(members)
    if missing:
        raise ValueError(f"Missing package members: {sorted(missing)}")
    return members


def inspect_package(pkg_path: Path) -> dict:
    m = _read_pkg_members(pkg_path)
    meta = json.loads(m["manifest.json"].decode("utf-8"))
    meta["signer_pub_hex"] = m["signer.pub"].hex()
    meta["manifest_v1_len"] = len(m["manifest.v1.bin"])
    return meta


def verify_package(
    pkg_path: Path,
    trusted_pub_path: Path | None = None,
    expected_arch: str | None = None,
    expected_abi: int = GUEST_ABI_VERSION,
) -> Tuple[bool, str, dict]:
    try:
        m = _read_pkg_members(pkg_path)
    except Exception as exc:
        return False, f"corrupt package: {exc}", {}

    meta = json.loads(m["manifest.json"].decode("utf-8"))
    if meta.get("package_spec_version") != PACKAGE_SPEC_VERSION:
        return False, "unsupported package_spec_version", meta
    if meta.get("guest_abi_version") != expected_abi:
        return False, f"guest_abi_version mismatch ({meta.get('guest_abi_version')} != {expected_abi})", meta
    if expected_arch and meta.get("arch") != expected_arch:
        return False, f"arch mismatch ({meta.get('arch')} != {expected_arch})", meta

    actual_sha = hashlib.sha256(m["image.elf"]).hexdigest()
    if actual_sha != meta.get("image_sha256"):
        return False, "image SHA-256 digest mismatch", meta

    if trusted_pub_path is None:
        return False, "fail-closed: no trusted signing key configured (--pubkey required)", meta

    pub = load_public_key(trusted_pub_path)
    try:
        pub.verify(m["manifest.sig"], m["manifest.json"])
    except InvalidSignature:
        return False, "invalid Ed25519 signature on manifest.json", meta

    ok_v1, msg_v1, _ = verify_v1_cell_manifest(
        pub,
        m["manifest.v1.bin"],
        expected_cell=int(meta["cell_id_hint"]),
        installed_seq=0,
        actual_sha256_hex=actual_sha,
    )
    if not ok_v1:
        return False, f"v1 Cell_Manifest verification failed: {msg_v1}", meta

    return True, "verified", meta
