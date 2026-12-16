# Resource-scoped recovery consistency (P1/P2)

Accepted architecture decision, 2026-12-16, for [#3](https://github.com/arthexis/gway-box/issues/3). Supersedes any earlier interpretation of P1/P2 that requires a mandatory system-wide write fence. It does not authorize a live runner, media access, deployment, or P5.

## P1 — Protect incompatible work

- Reuse the existing Remote executor/broker gate, canonical installer locks, AgentOps submission/repository reservations, and source-owned application boundaries. Each authority retains its existing owner, identity and release/reconciliation protocol. Do not introduce a global coordinator or a parallel lease store.
- Define the protected operation and resource set. Prevent conflicting cooperating work from starting during the applicable reservation; defer on active/uncertain incompatible work, missing critical evidence, unverified owner/root, unsafe customer impact, or insufficient time, power, capacity or I/O budget.
- A compatible writer need not be idle if the capture method independently provides its required consistency and bounded service impact. In particular, ongoing customer transactions are not by themselves a reason to reject a consistent CSMS WAL capture.
- Retain orphan writer receipts, inherited-lock and cgroup cleanup checks, exact-owner thaw and no-overwrite behavior. These protect their actual scope; an empty process list, absent PID or free advisory lock is not a general filesystem consistency proof.
- Manual and scheduled requests follow the same scoped policy. No automatic cancellation, forced unlock, new grant, blanket freeze or service stop. No claim of live admission from the current fixtures.

## P2 — Capture and verify each required resource

| Resource | Required consistency contract | Failure rule |
| --- | --- | --- |
| SQLite | Owner-supported online backup, schema/identity checks, standalone restore and integrity evidence; prevent incompatible schema handoff where necessary | Defer if unsupported, unstable or unverifiable; never restore a raw live DB copy |
| PostgreSQL | Logical dump, required globals/roles, compatible restore and dependency checks | Defer if required dependencies or restore evidence are missing |
| Immutable code | Exact reviewed Git commit objects and authenticated artifact pins | Missing or incorrect object/digest rejects |
| Dirty/untracked work, index and repository metadata | Owner-coordinated capture or stable copies plus a coherent worktree/index restore invariant | Changed or uncertain required state defers; commit archive alone is insufficient |
| Ordinary mutable files | Bounded capture, source identity and metadata/content stability across capture/recheck, required permissions/ownership/ACL/xattr/link handling and verified staging | Retry within policy or defer; never publish a changed required file as consistent |
| Coupled stores, queues/cursors and referenced blobs | Owner-defined boundary or verified replay/restore invariant for the complete selected group | Independent successful dumps do not prove a coherent group; defer the group |
| Optional/regenerable paths | Explicit policy and omission reason | No implicit exclusion of required operational records |

Each resource/group records its method, scope, consistency point or bounded window, outcome, integrity/restore evidence and limitations. Do not equate an authenticated artifact, stable file copy or independent database snapshot with an atomic whole-node point in time. A native snapshot can permit compatible writers, but cannot establish cross-resource invariants by itself.

Only use narrow, owner-approved suspension where native capture or replay cannot establish the required guarantee, and restore previously running units/triggers using durable original-state evidence. Keep networking, SSH, charging, safety messages and essential control services available. If consistency cannot be obtained safely, defer the generation rather than interrupt incompatible work.

## Publication and remaining acceptance

Every required resource and coupled group must pass its own verification, and all temporary service changes must be safely reconciled, before publishing a verified generation. Keep the last-good generation and historical receipts unchanged on failure. Optional omissions must be explicit. Resource-level evidence is not a production admission or physical boot receipt.

Existing draft owner PRs remain useful: Remote #1085 protects managed admission and publication; AgentOps #227 preserves incompatible writer/lease evidence; CSMS #418 captures one active WAL database with canonical schema handoff exclusion while customer writers continue. None claims global write exclusion. No system-wide exclusion is required for the scoped design.

Still open: live scheduler/runner, verified ordinary mutable-file and metadata capture, complete selected resource inventory and coupled restore/replay, actual owner artifacts/base image and physical acceptance. P5, activation and production media access require separate authorization. Historical evidence remains valid within its original scope.
