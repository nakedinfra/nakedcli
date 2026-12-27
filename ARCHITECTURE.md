# NakedCLI Architecture & Ecosystem Gap Analysis

## Inspected Repositories (ground truth)
- **`NakedHyper` (`b47ab35`)**: Type-1 separation hypervisor (`x86-64 AMD-V SVM` & `ARMv8-A EL2`). `Max_Cells = 104`, `Max_Cores = 16` (`0` = BSP control plane, `1..15` = guest cores), `Max_Frames = 256 × 2 MiB = 512 MiB` window (`0..7` reserved). Dedicated (`Core_Dedicated`) & Fractional (`Core_Fractional`, `1..100` centi-CPUs). Signed binary control frames (`72 B` Ed25519+nonce + opcodes `1..10`) and `108 B` `Cell_Manifest`.
- **`NakedCore` (`ac90f6f`)**: Freestanding L2–L4 runtime (W^X, SMP, `Chunk_Slab` `262,144` slots, VirtIO, Ethernet/ARP/IPv4/UDP, `1M` TCP, GOP HUD).
- **`NakedKV` (`ccc7966`)**: Bare-metal RESP2/3 DB (`:6379`), Ed25519 mgmt (`:6380`), custom AEAD (`:6381`), live dynamic `Dyn_Tenants` + `Dyn_KV` chunked slabs.
- **`NakedProxy` (`8a217cf`)**: Standalone `SPARK_Mode => On` edge layer (`Chunk_Slab` supervisor, TLS 1.3 `HKDF`/`ClientHello` via `SPARKNaCl`, zero-copy HTTP/1.1 Upgrade).

## Real Gaps in NakedHyper (for live end-to-end remote deployment)
1. **Remote management transport:** Control plane today is serial UART hex (`nakedhyper_ctl`), not mutually authenticated TCP/TLS.
2. **Image upload & staging:** `CMD_COMPLETE_RELOAD` expects `Entry_PA` already placed in RAM.
3. **General-purpose ELF64 guest loader:** Currently runs compiled-in guest payloads.
4. **Persistent image storage & deployment config:** Volatile across reboots today.
5. **Virtual L2/L3 network switch:** `NakedBus` is 16-slot `128 B` SPSC shared-memory IPC only.
6. **Hardware IOMMU programming:** `NakedHyper_IOMMU` is a verified policy model only (no SMMU / AMD-Vi programming yet).
7. **Memory window scaling:** `Max_Frames = 256 × 2 MiB = 512 MiB` must expand for multi-GiB guests (`8 GiB` `NakedKV`).
8. **Operator key management:** Replace hardcoded research-prototype `Provider_Seed` with configurable operator Ed25519 keys + RBAC + rotation.
