# NakedCLI Management Protocol (`v1` + `v2`)

Reuses `NakedHyper`'s exact signed binary frame format (`src/core/nakedhyper_control.ads`):
- Bytes `1..64`: Ed25519 signature over bytes `65..End`
- Bytes `65..72`: 64-bit big-endian monotonic anti-replay nonce
- Byte `73`: Opcode (`1..10` NakedHyper v1; `16..27` NakedCLI v2 remote extensions)
- Bytes `74..End`: Bounded opcode payload (`<= 256 B` control payload)

| Opcode | Name | Min Role | Purpose |
| :--- | :--- | :--- | :--- |
| `1..10` | NakedHyper v1 | Operator/Admin | `Boot_Cell`, `Begin_Restart`, `Complete_Reload`, `Connect_Bus`, `Arm_Fault_Test`, `Poweroff`, `Reset_Topology`, `Config_Core`, `Admit_Cell`, `Set_NonCoop` |
| `16` | `Stage_Chunk` | Admin | Upload chunk of signed `.naked` image |
| `17` | `Stage_Commit` | Admin | Verify digest+signature & activate staged image |
| `18` | `Cell_Stop` | Operator | Stop running cell |
| `19` | `Cell_Remove` | Admin | Delete cell & reclaim frames/cores |
| `20` | `Cell_Scale` | Admin | Re-run admission control & adjust CPU/RAM |
| `21` | `Cell_Rollback` | Admin | Authorized rollback to previous verified digest |
| `22..24` | `Telemetry/Logs/Events` | Viewer | Read-only monitoring & audit trail |
| `25..27` | `Net_*` | Admin | Virtual private network create/attach/detach |
