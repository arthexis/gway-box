# Local maintenance coordination — source-only reference

P1 of #3 remains incomplete until all actual incompatible entrypoints adopt a
single reviewed authority. This increment intentionally does not install a
service or create state on a GWAY node.

## Existing contracts (source inventory)

- [GWay Remote maintenance-lock V1](https://github.com/arthexis/gway-remote/blob/main/docs/maintenance-lock-v1.md)
  is an installation-only cooperative flock proposal, not proof of coverage.
- [GWay Remote fence inventory](https://github.com/arthexis/gway-remote/blob/main/docs/maintenance-fence-v1d0.md)
  documents separate legacy locks and uninstrumented effects.
- The GWay Reserve source pinned by the AgentOps repository at
  d5959e3b33699bd0c94f947f73c6236300f4ab16 provides owner-local per-resource
  reservations; repo leases additionally depend on an adapter. Reading this
  contract is not executing AgentOps. No canonical global backup exclusion
  or complete active-work coverage was demonstrated.

Do not introduce a second production authority or change existing permissions.
Reconcile the common host/UID, lock ordering, repository and node-scoped effects,
local charging/customer activity, manual operator work, deployments and service
quiescence in the owning repositories before any runtime adoption. All
incompatible work must be prevented from starting while maintenance is reserved;
a read-only status snapshot plus a Box-only lock is not sufficient.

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
starts a job. The CLI offers read-only views:
```sh
python3 -B scripts/gway-box.py backup preview --policy docs/recovery/gway-001.example.json --estimated-seconds 7200
python3 -B scripts/gway-box.py backup status --state-directory /private/test-state
python3 -B scripts/gway-box.py backup history --state-directory /private/test-state --limit 50
```

The second and third commands require an existing reference journal; no
implicit creation. Schedule preview does not yet derive last-good from actual
verified generation receipts. DST transition windows outside the reviewed
Monterrey use case still require explicit acceptance. No persistent timer,
live admission, work interruption or automatic retry engine is implemented.
The reference journal reports coverage_verified=false and live_admission=false
even when cooperative participants are idle.

## Next acceptance

Cross-repository adoption and a validated local authority adapter, durable
scheduler attempt/deferral reasons and last-good receipts, crash/uncertainty
reconciliation and full producer coverage are still required for P1. P2–P4
remain partial/pending and P5 separately authorized. No real node or media
interaction is permitted by this PR.
