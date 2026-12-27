#!/usr/bin/env python3
"""Live TCP remote management client for NakedHyper (via nakedhyper_mgmt_bridge.py).

License: Apache-2.0
Sends bounded line-oriented commands (PING, STATUS, STAGE_BEGIN, STAGE_CHUNK,
STAGE_COMMIT, STAGE_ABORT, SIGNED <hex>) over TCP.
"""
from __future__ import annotations

import socket
import struct
import tarfile
import json
from pathlib import Path


def send_remote_cmd(host: str, port: int, line: str, timeout: float = 10.0) -> str:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((line.strip() + "\n").encode("ascii"))
        data = b""
        while b"\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.decode("ascii", errors="replace").strip()


def upload_and_verify_naked_pkg(
    host: str,
    port: int,
    pkg_path: Path,
    cell_id: int | None = None,
    chunk_bytes: int = 256,
) -> tuple[bool, str]:
    """Stream a signed .naked package chunk-by-chunk to a live NakedHyper server."""
    with tarfile.open(pkg_path, "r:gz") as tf:
        manifest_json = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
        manifest_v1 = tf.extractfile("manifest.v1.bin").read()
        image = tf.extractfile("image.elf").read()

    cid = int(cell_id if cell_id is not None else manifest_json["cell_id_hint"])
    build_seq = int(manifest_json["build_seq"])
    sha_bytes = bytes.fromhex(manifest_json["image_sha256"])

    begin_hdr = struct.pack(">BIQ", cid, len(image), build_seq) + sha_bytes
    rep = send_remote_cmd(host, port, f"STAGE_BEGIN {begin_hdr.hex().upper()}")
    if not rep.startswith("+STAGE_OK"):
        return False, rep

    for off in range(0, len(image), chunk_bytes):
        ch = image[off : off + chunk_bytes]
        rep = send_remote_cmd(host, port, f"STAGE_CHUNK {ch.hex().upper()}")
        if not rep.startswith("+STAGE_CHUNK"):
            send_remote_cmd(host, port, "STAGE_ABORT")
            return False, rep

    rep = send_remote_cmd(host, port, f"STAGE_COMMIT {manifest_v1.hex().upper()}")
    if not rep.startswith("+STAGE_VERIFIED"):
        return False, rep
    return True, rep
