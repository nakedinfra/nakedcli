# Security, Verification & Roadmap

## Security Model (`SECURITY.md` summary)
- Fail-closed verification: unsigned packages, missing `--pubkey`, bad Ed25519 signatures, SHA-256 mismatches, arch/ABI mismatches, and unauthorized rollbacks (`build_seq <= installed_seq`) are rejected before staging.
- GitHub ownership alone does **not** establish trust in an executable.
- Downloaded code/scripts are **never** executed automatically.
- Role-based authorization (`Viewer` / `Operator` / `Admin`) + strict monotonic 64-bit anti-replay nonce checking enforced in `NakedCLI_Protocol`.
- No hardware-enforced device isolation is claimed until SMMU / AMD-Vi programming is completed in `NakedHyper`.

## Verification Status (`VERIFICATION.md` summary)
- **Implemented & tested (`-gnata`):** `NakedCLI_Types`, `NakedCLI_Protocol`, `NakedCLI_Admission` (`tests/test_nakedcli_spark.adb`).
- **Implemented & tested (E2E CLI):** `bin/naked` covering server, install, lifecycle, scale, rollback, monitoring, network, bus, `.naked` pkg build/sign/inspect/verify (including fail-closed rejection of tampered image & wrong key), and YAML `validate`/`plan`/`apply`/`diff`.
- **Modeled (TLA+ spec authored):** `verification/tla/NakedCLIDeployment.tla` (TLC execution pending JVM/tla2tools in CI).
- **Planned:** Live TCP/TLS remote management daemon inside `NakedHyper`, chunked ELF64 loader, persistent storage, hardware IOMMU (SMMU / AMD-Vi), physical silicon validation.
