<p align="center">
  <img src="assets/logo.svg" alt="NakedCLI logo" width="128" height="128" />
</p>

# NakedCLI (`naked`)

Unified management CLI, `.naked` package format, and SPARK/Ada protocol/admission core for deploying and managing bare-metal Naked applications (`NakedKV`, `NakedProxy`, `NakedWebSocket`) on **NakedHyper**.

> **Status honesty:** This repository implements and tests the **SPARK/Ada protocol + admission core**, the **`.naked` v2 package builder/signer/verifier** (extending NakedHyper's `108 B` v1 `Cell_Manifest`), **GitHub Releases client**, **declarative YAML deployer**, and **all `naked` CLI commands** against persistent local control state. It does **not** yet claim live networked execution of standalone `.naked` ELF images inside physical-silicon NakedHyper cells — see [ARCHITECTURE.md](ARCHITECTURE.md) and [VERIFICATION.md](VERIFICATION.md) for exact implemented vs pending hypervisor gaps.

## License
Apache-2.0
