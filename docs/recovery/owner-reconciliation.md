# P2 owner reconciliation

This is a source-review checkpoint for the proposed recovery inventory, not
an inventory of installed machines. Source defaults, examples and historical
metadata candidates do not establish an active service, database, account,
credential, filesystem boundary or capture authorization. Retain each
required resource until its owner establishes its current role or provides an
explicit reviewed omission with recovery consequences. Do not expand access
permissions to reconcile an inaccessible candidate.

## Source constraints

| Required resource | Exact source reviewed | Required next evidence |
|---|---|---|
| `remote-jobs`, `executor-jobs` | [Remote executor identity](https://github.com/arthexis/gway-remote/blob/1b9dde4800a5f02bf0a1cdf444d1008c5385bd68/gway_remote/node_exec_identity.py), [job worker](https://github.com/arthexis/gway-remote/blob/1b9dde4800a5f02bf0a1cdf444d1008c5385bd68/gway_remote/node_exec_worker.py) | The default account and a separately configured executor use different state roots. The worker chooses the ledger from the selected account, not simply the historical default state constant. Owner must identify the active ledger and whether another ledger is required historical evidence; inaccessible does not imply obsolete. |
| `reports-warehouse`, `reports-auth`, `reports-cursors` | [Reports auth](https://github.com/arthexis/ocpp-reports/blob/5bcbbd357bbb1bb5803c592e76bdf8e97dbae4f8/docs/dashboard-authentication.md), [continuous ingest](https://github.com/arthexis/ocpp-reports/blob/5bcbbd357bbb1bb5803c592e76bdf8e97dbae4f8/docs/continuous-ingest.md), [collector hold](https://github.com/arthexis/ocpp-reports/blob/5bcbbd357bbb1bb5803c592e76bdf8e97dbae4f8/docs/collector-maintenance.md), [replication](https://github.com/arthexis/ocpp-reports/blob/5bcbbd357bbb1bb5803c592e76bdf8e97dbae4f8/docs/replication-freshness.md) | The current source default auth DB differs from the historical candidate by basename; deployments may override it. Owner must select the exact instance and protected session/account state, not replace the installed path speculatively. Ingest resumes from committed cursor; collector holds are source scoped, durable and share the writer lock. A hold for some other maintenance purpose is not backup admission. Select owner role, relevant forwarder/binding/ACK state and validate replay/no-loss under the selected CSMS boundary. |
| `csms`, Reports coupled group | [CSMS export cursor contract](https://github.com/arthexis/ocpp-csms/blob/34bf96b3b21f52990db709597bfa83e8467cf600/docs/export-cursor-contract.md) | Owner SQLite evidence is authoritative; diagnostic JSON is not. Cursor replay is deduplicated by source/event identity, but same-source rollback may retain source ID. Verify producer high-watermark and consumer restore coherence, not merely equal source IDs. Do not stop CSMS for backup. |
| `codex-primary`, `codex-agent`, `agent-state` | [AgentOps owner ledger/scheduler](https://github.com/arthexis/gway-agent-ops/blob/3416027bc30ca75ca6f257c05c51f70c30eb6df3/README.md) | The durable task ledger location is configurable. Require the owner-selected concrete databases, history, dispatch/workspace data and held reservation; never replay interrupted/uncertain task launches as new work. Existing source defaults are not complete scope. |
| `kindle-state` | [Kindle owner contract](https://github.com/arthexis/kindle-postbox/blob/50c110c82505c8bd81a5c6c0d43fdf1d2eb94c64/docs/recovery-stage.md) | Obtain private selection of inbox/public/per-device libraries, backups, registry, protected configuration and original Tome source. Owner contract uses both import triggers and daemon; capture needs independently authenticated producer completion receipt bound to exact inbox content and a held owner-approved boundary, not just a successful stable copy. Explicit unfinished-upload markers defer, even when old. Structural receipt binding is not attestation. No ambiguous replay overwrite or inferred USB delivery. |
| `mail-index` | [GWay Mail](https://github.com/arthexis/gway-remote/blob/cb7fbe4b1f339e877d7fd095ff2e147ac117b977/gway_remote/mail_service.py) | Direct SMTP has no separate persistent queue. Snapshot receipts via SQLite. Restore sender configuration and verify deduplication by principal and request ID before accepting traffic. Reconcile attempting and uncertain outcomes externally. Never resend on restore. Reassess if the implementation introduces a queue. |

## Required private owner submissions

Complete these submissions with the private handoff format in
[selected resource inventory](selected-resource-inventory.md), retaining
separate independent owner authentication and acceptance.

- Box/component owners: boot and root/package/configuration selectors,
  protected identity and credentials, boot layout and required peripheral
  configuration. No root tree as an undifferentiated capture; no secrets or
  private material committed.
- Repository owners/AgentOps: explicit worktrees (including linked
  worktree common metadata and dirty/untracked evidence), both Codex
  homes and durable AgentOps resource set. A nonempty exact list is still
  a candidate set; the owner must establish complete selection.
- Remote: actual executor identities, ledger retention and operation/deployment
  receipts; selected desktop index and either required private blobs or an
  explicit owner-approved omission with tested reference invariants.
- CSMS/PostgreSQL/Reports: actual schema/store and required DB consumers,
  protected roles and credential restoration, authentic per-source cursor
  state, unit/triggers, replay and bounded impact.
- Mail/Arthexis/Kindle owners: actual private queue/config/identity/content
  scopes, referenced data, restore and replay constraints.

None of these files authorizes a live service stop, owner account expansion,
private data export, backup run, production generation publication or media
operation. Structural composition and metadata checks are intentionally
distinct from authenticated owner submissions and verified actual recovery.
