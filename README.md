# CAIN-42 — RETENTION & CAPACITY EVIDENCE

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED**

RTR-1/2/3 established that no retention algorithm substitutes for stored
capability. RTR-4 grows the pool and measures how far capacity keeps paying.

## Capacity

| Capacity | Sealed primary |
|---:|---:|
| 256 | 0.0573 |
| 512 | 0.1654 |
| 1024 | 0.3633 |
| 2048 | 0.9388 |
| unbounded | 0.9388 |

RTR-4: pool ~1920 behaviours; verdict **CAPACITY_SCALING_SUPPORTED**. The curve saturates at the pool, not at a retention heuristic.

## What this means

Memory capacity is a capability lever. The next constraint is the **supply of
distinct behaviours**, not the eviction rule. This is a constructed permutation
microcosm, not general intelligence.

## Bundles

- `rtr1-retention-rsi-2026-12-04`
- `rtr2-capacity-ceiling-2026-12-04`
- `rtr2-distillation-2026-12-04`
- `rtr3-partitioning-2026-12-04`
- `rtr4-capacity-scaling-2026-12-04`

Each bundle ships its own standalone verifier (`python3 -I verify_*_offline.py .`).
