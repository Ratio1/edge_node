# AuditRegistryV2 ABI

Byte-identical copies of `abi/AuditRegistryV2.json` and `abi/AuditRegistryV2Factory.json` of the contract repository
(`redmesh-attestation-sc`, branch `feat/audit-v2`), commit `7c8a702`: the frozen interface of design 3.15 A (RM-313).
Do not edit here. A changed ABI is a new copy with a new commit and new pins in `tests/test_audit_v2_replies.py` and in Navigator
`lib/domain/auditV2/abi/`.

| file | sha256 |
|---|---|
| `AuditRegistryV2.json` | `eebe2f2da6eeb927054b7ba4b5af09606705f58e9e6e23e98f840ee875c9dc71` |
| `AuditRegistryV2Factory.json` | `132aac1c54cd7066465d1f31098340fa0c3d0836cfc1b10a728db0bbb9b6c389` |

## AuditRecordLog (Audit Trail Thin V2, RM-313 WP-1)

Byte-identical copy of `abi/AuditRecordLog.json` of the contract repository (`redmesh-attestation-sc`), commit `bbd8974`. Unlike the
two files above, the service reads this one at run time (`services/redmesh_registry.py`, `RECORD_LOG_ABI`). Do not edit here; a
changed ABI is a new copy with a new commit and a new pin in `tests/test_chain_service.py`.

| file | sha256 |
|---|---|
| `AuditRecordLog.json` | `b99efbf7330e9f7630d83cde38b8d280847edf9c4e60f29716f8999ab481299f` |
