# NakedHyper Guest ABI (`v1`)

Defines the boot contract for standalone `NakedCore`-based applications running inside isolated `NakedHyper` cells (`x86-64 AMD-V SVM` & `ARMv8-A EL2`):

- **Address space:** `W^X`-enforced Stage-2 (`VTTBR_EL2`) / NPT (`N_CR3`). Frames `0..7` (`0..16 MiB`) are strictly unmapped (hypervisor self-protection).
- **Entry point:** `image.elf` `e_entry` validated against cell-owned `Perm_RX` guest frames.
- **CPU modes:**
  - `Core_Dedicated`: exclusive 1:1 physical core pinning (0 scheduler overhead).
  - `Core_Fractional`: single-vCPU cell, `0.01..1.00` CPU share, hardware timer preemption with full FP/SIMD/SSE save/restore.
- **IPC:** `NakedBus` 16-slot unidirectional `128 B` SPSC shared-memory rings with epoch bump on restart.
- **Console / Health:** Hypervisor-mediated ring buffer for structured logs and heartbeat deadlines.
