# Naked Application Package Specification (`.naked` v2)

Deterministic `tar.gz` archive containing:
- `manifest.json` — canonical sorted JSON v2 metadata (name, version, arch, `nakedcore_compat`, `guest_abi_version`, `build_seq`, `image_sha256`, min/recommended CPU & RAM, devices, permissions, storage, health check, `state_migration_compat`).
- `manifest.sig` — raw 64-byte Ed25519 signature over `manifest.json`.
- `manifest.v1.bin` — exact `108 B` `NakedHyper` v1 `Cell_Manifest` (`64 B sig` + `4 B BE Cell_ID` + `8 B BE Build_Seq` + `32 B SHA-256`).
- `signer.pub` — 32-byte raw Ed25519 public key (informational; **never** auto-trusted — verifier requires explicit trusted `--pubkey`).
- `image.elf` — freestanding `x86_64` or `aarch64` ELF64 guest image (`<= 64 MiB`).
