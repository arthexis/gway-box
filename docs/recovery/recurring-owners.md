# Recurring installed recovery (#131)

## Audit and trust boundary

The schema 2 dispatcher pins a single date, request, plan and private site.
The v21 resource and restore hashes cover canonical private owner records.
Eight builders check a contract clock in the lease and the archive builder
checks it twice. Changing one date invalidates the reviewed chain. A static
service fragment pin also blocks legitimate deployments. The old dispatcher
and unchanged site continue enforcing their original one-shot semantics.

Schema 3 encloses that reviewed template. The separately approved raw
dispatch SHA-256 authenticates both the template and migrated site, modes,
service identities and predecessor digest. Owner records remain byte-for-byte
intact. Their validity interval becomes historical evidence only upon explicit
approval of the new pair. Selection, recovery obligations and installed code
remain approved until replaced or revoked. Changes to membership, selectors,
unit paths, manager, allowed states, adapter, runtime or policy require review
and a new pin. No remote lookup, fallback discovery or automatic learning.

## Offline migration

Use a protected review copy. In an existing mode 0700 directory put mode 0600
single-link files named dispatch.json, policy.json, site.py and one canonical
<group-id>.json per inventory group. Use the independently retained raw
dispatch digest. Run from the reviewed checkout.

```sh
python3 -IB scripts/migrate-recovery-contracts.py --directory /private/review \
  --dispatch-sha256 "$OLD_PIN" --mode manual --mode scheduled
```

Specify only modes being approved, including the original mode. The default
checks metadata without importing private code. Add --write to publish one
exclusive recurring.draft.json with exact file contents. Compare both raw
digests with a second check. Independently review the source diff and
runtime manifest before approving any new pin. Only the known eight service
and one archive dialects are supported. Unknown syntax, incomplete groups,
bad predecessor hashes or a changed resource require owner review. Never
extend an expired receipt. Producer, consistency and other evidence checks
remain in the private provider. No command here installs or activates a pair.

The raw predecessor pin authenticates the private inventory and graph.
Migration verifies owner, method, group order, dependency edges, coverage,
selection and approvals against the same profiles as the installed builder.
Supported variants include native system SQLite supplements and the
explicit client-only charging profile. No public defaults are merged.

The official Remote deployment checks 34 exact paths before calling the
Box inactive Ansible playbook. Recurring execution lives in the existing
recovery-installed.py. The migration tool runs from the reviewed checkout
and stays outside the node runtime. Compare the deployment receipt's
manifest_sha256 to the draft custody and generation runtime hashes.
The owner components and private pair still require their own approval.

## Separate local authorization

The root owner or trusted deployment process maintains the existing fixed
dispatch and an independent /etc/gway-box/recovery-run-authority.json under
the same protected path rules (root, regular, mode 0600, no links). Use one
atomic file replacement under deployment exclusion. The exact fields are

| Field | Reviewed value |
| --- | --- |
| schema_version | integer 1 |
| dispatch_sha256 | approved schema 3 raw digest |
| enabled | true to permit attempts, false to revoke |
| modes | permitted subset of the approved modes |
| erase_enrollment_sha256 | exact normalized target digest from the review |
| valid_from, valid_until | integer Unix seconds, inclusive start and exclusive end of the destructive grant |
| revisions | object mapping approved service identity hashes to current fragment SHA-256 values |

The grant may cover multiple opportunities. It cannot extend an active
attempt or authorize another card. Missing or expired grants block admission
without changing owner policy. Deployment can publish an exact replacement
hash for an enrolled service. Its key is Box's canonical JSON digest of
[group, unit, original expected object], including the original fragment pin.
The dispatch services map lists these keys and original pins. An absent
override requires the original bytes. Obtain replacement pins from the
independently authorized release, never from an unexplained observation.
All existing state, path, identity, lock and live application checks still
apply. Replace or remove the grant to stop future work. In-flight checks reject
changes. Protect and audit root writes as for the installed policy itself.

## Execution and recovery

The existing run-installed command takes the new dispatch pin. Scheduled
requests use the exact UTC opportunity and durable exclusive claim. Manual
requests use random 128-bit IDs. Autonomous base pairs use the approved
base-once directory name suffixed by the request ID under the same private
parent. A previous pair and checkpoint are never adopted or removed.

Box reobserves the approved baseline and revalidates identity under custody.
Previously observed required rows must still be observable. A reviewed null
for SQLite, Git HEAD, owner evidence, unit or timer stays pending until the
corresponding capture or verification phase. Null cannot certify success.
Other required observations, including paths, file hashes and package state,
must be obtained before admission. Missing evidence never falls back to an
old measurement. The final owner, candidate and offline checks still apply. The monotonic attempt deadline never renews. The independent
media owner still verifies enrollment, exclusivity and the approved custody
strategy, including the explicit disposable-target case. Daily timer planning
only returns a proposal.

Keep the existing private 0700 opportunity directory provisioned for both
modes. Preserve review-<request-id>.json, claims and maintenance journals.
For interrupted schema 3 system groups, reconcile-installed additionally
requires --request-id with the recorded ID. It verifies the original
restoration binding and obtains independent restoration proofs. It cannot
resume a backup. Historical files confer no execution authority.

For installed-recovery-owner-contract-changed check the reviewed local
records. For service-revision-unapproved compare the deployment receipt.
For run-authority-expired review the separate erase grant. For
run-evidence-expired or run-evidence-replayed reconcile the attempt and
wait for another eligible opportunity. For target-not-authorized or
wrong-target verify enrollment without modifying media. Keep private
records, digests, code and diagnostics off public issue threads.

## SQLite observations

For a standalone database Box reads at most 64 MiB through a held source
descriptor, rejects WAL, SHM and rollback journal sidecars, and checks source
identity and metadata before and after the copy and after the native check.
SQLite opens only the exact private copy in read-only immutable mode. Box
requires writable tmpfs at `/dev/shm`, a private directory and at least
4 MiB free beyond the database size. A failed check never falls back to
persistent storage or edits the database header.

An installed refusal ends in `-resource-N`. N is the zero-based position in
the pinned baseline resources array. Use the position locally to identify
the selector. Keep its path, SQL and contents private.

| SQLite reason | Operator action |
| --- | --- |
| snapshot-required | Use the coordinated native snapshot for a live database. Never delete sidecars. |
| source-changed or source-unavailable | Check source identity, writer exclusion, size and permissions. |
| tmpfs-unavailable | Verify the tmpfs mount, private access, free space and inodes. |
| deadline or check-unavailable | Check the observation budget and native SQLite schema support. |
| integrity-failed | Preserve the source and investigate the native integrity failure on an isolated copy. |

Operational errors leave integrity unknown. A successful standalone check
provides a content digest and integrity observation only. The owner capture,
isolated restore, snapshot proof and final candidate checks still apply.
