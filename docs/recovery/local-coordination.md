> Historical design. [On-demand recovery](on-demand.md) supersedes the scheduling and approval instructions below.

# Local maintenance coordination — source-only reference

P1 of #3 remains incomplete until the selected incompatible entrypoints
adopt the existing reviewed owner reservations and resource capture contracts. This increment intentionally does not install a
service or create state on a GWAY node.

## Existing contracts (source inventory)

- [GWay Remote maintenance-lock V1](https://github.com/arthexis/gway-remote/blob/main/docs/maintenance-lock-v1.md)
  is an installation-only cooperative flock proposal, not proof of coverage.
- [GWay Remote fence inventory](https://github.com/arthexis/gway-remote/blob/main/docs/maintenance-fence-v1d0.md)
  documents separate legacy locks and uninstrumented effects.
- The GWay Reserve source pinned by the AgentOps repository at
  d5959e3b33699bd0c94f947f73c6236300f4ab16 provides owner-local per-resource
  reservations; repo leases additionally depend on an adapter. Reading this
  contract is not executing AgentOps. No global write exclusion was demonstrated or is required.

Do not introduce a second production authority or change existing permissions.
Reconcile the common host/UID, lock ordering, repository and node-scoped effects,
local charging/customer impact, protected operator work, deployments and the
selected consistency groups before runtime adoption. Prevent incompatible work
from starting under the applicable existing owner reservation. A read-only
status snapshot plus a Box-only lock is not sufficient for exclusion. Compatible
writers may continue during verified native snapshots, immutable Git capture,
or bounded stable copies; a changed required resource defers the generation.
Do not infer global exclusion from advisory locks or require a universal fence.

## Cooperative reference and schedule

The private local SQLite journal implements atomic reference claims using
BEGIN IMMEDIATE, mutually exclusive maintenance/work, unique request IDs,
token-bound terminal transitions, durable unresolved claims without expiry
and bounded redacted history. It is only authoritative for callers that use
the same trusted local database before effects. An active claim is never
automatically cleared after process death, restart or time expiry. No
administrative force-release interface is included. State paths must be on a
trusted private local filesystem, with trusted ancestors and no competing
untrusted writer. The module has no public CLI for initialization, claim,
release or live operations. Tests use temporary directories only.

The schedule module evaluates the configured local window, remaining time,
duration estimate, retry opportunity and stale last-good timestamp. It never
starts a job. A separate [systemd timer plan](on-demand.md) renders an
uninstalled one-shot or daily opportunity and uses the same guarded `backup run`
entrypoint. The CLI offers read-only views:
```sh
python3 -B scripts/gway-box.py backup preview --policy docs/recovery/gway-001.example.json --estimated-seconds 7200
python3 -B scripts/gway-box.py backup status --state-directory /private/test-state
python3 -B scripts/gway-box.py backup history --state-directory /private/test-state --limit 50
```

The second and third commands require an existing reference journal; no
implicit creation. Schedule preview does not yet derive last-good from actual
verified generation receipts. DST transition windows outside the reviewed
Monterrey use case still require explicit acceptance. No installed timer,
live admission, work interruption or automatic retry engine is implemented.
The reference journal reports coverage_verified=false and live_admission=false
even when cooperative participants are idle.

## Next acceptance

Cross-repository adoption and a validated local authority adapter, durable
scheduler attempt/deferral reasons and last-good receipts, crash/uncertainty
reconciliation and coverage of the selected incompatible producers are still
required for P1. See [resource consistency](resource-consistency.md). P2–P4
remain partial/pending and P5 separately authorized. No real node or media
interaction is permitted by this PR.

## CLI reconciliation (source-only)

The six backup subcommands now have an explicit interface. `backup run`
uses exactly the same policy and scheduling evaluation as preview and
returns exit 3 (deferred); no reservation is taken, no backup is performed
and no attempt is persisted. `backup schedule --policy FILE --estimated-seconds N`
is a read-only opportunity evaluation, not a timer or registration command.
Both report no live runner. Stale last-good remains conservative until an
independently verified production recovery receipt is available.

`backup verify DIRECTORY --manifest-sha256 SHA256 --architecture arm64 --source-node gway-001`
reuses the existing recovery-mode bundle verifier, with an independently
trusted manifest digest and an explicitly identified original node.
It rejects provisioning bundles and corrupt or mismatched recovery payloads.
Exit 0 means staged integrity only; it does not establish restoration,
dependency closure, physical last-good, boot, or backup admission.
Exit 2 means invalid input/evidence; exit 3 means deferred (not a failure
of a running backup). Status/history remain reference-journal views.

The owner-side Remote #1085, AgentOps #227 and CSMS #418 candidates retain
their existing locks and producer admission contracts. They must remain
owner-managed; the Box CLI cannot promote CI evidence, an observation,
or a successful staging verifier into a production reservation. No owner
main merge, live caller, new authority, permissions, or deployment is
authorized by this CLI change.

## Unambiguous schedule boundaries

The existing schedule evaluator and CLI preview share the same local window
resolver. Ambiguous or nonexistent local boundaries reject instead of silently
choosing a DST fold or inventing a time in a gap. A valid window spanning an
offset transition uses elapsed UTC seconds for the duration and retry checks.
A next-day opening is likewise checked before it is returned. The reviewed
Monterrey schedule remains unchanged. This is a conservative read-only policy
check, not a timer, persisted attempt, or production admission authority.

## Durable redacted deferral reasons

New disposable reference journals use schema v2, adding an optional enumerated
reason to deferred/skipped maintenance receipts. An identical request/outcome/
reason is idempotent; changing any of them is rejected. History reports only
allowlisted reason codes or null, never free-form diagnostics. Existing v1
journals remain readable and retain legacy reasonless operations; no implicit
migration or retrospective reason inference is permitted. This is the existing
reference journal, not an additional owner reservation or live scheduler.
No CLI write operation, timer or installed-state migration is introduced.

## Scheduled deferral receipts

The development timer now records eligible scheduled deferrals using the
fixed private state directory described in [local timer](on-demand.md).
This is immutable opportunity history, not a parallel maintenance authority;
the owner locks remain required before actual capture. Do not clear an
incomplete or conflicting receipt to retry a slot. Manual calls and rejected
launch gates still have no effects. An actual execution ledger, independently
verified last-good promotion and live runner remain pending.
