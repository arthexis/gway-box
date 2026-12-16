# Restore group dependency contract — source-only P2/P4

The proposed `gway-001.dependencies.json` references exactly the group IDs in
`gway-001.resources.json`. It separates restore ordering from package
dependency resolution and the owner-specific invariant. System preparation
precedes every application group; Reports replay follows charging recovery.
Artifact review follows Remote recovery as a conservative proposed ordering,
not a claim that all services depend on Watchtower. Other application-specific
edges remain subject to owner review; no service activation is implied.

Place both documents into the existing authenticated recovery bundle as
`metadata` artifacts at `recovery/inventory.json` and
`recovery/dependencies.json`. Retain the existing recovery-image and
restore-plan roles and package dependency contract. The existing builder,
importer and localhost Ansible staging path preserve these bytes unchanged.

    python3 -B scripts/gway-box.py backup verify-contract /private/stage/generation --manifest-sha256 TRUSTED_DIGEST --architecture arm64 --source-node gway-001

This verifies the original recovery-mode manifest and exact payload bytes,
required metadata roles, inventory coverage, node identity, graph completeness,
acyclic ordering and known minimum ordering constraints. An independently
authenticated manifest digest and a trusted immutable staging directory are
required. It never executes commands in the graph or grants an owner reservation.
It neither certifies inventory completeness nor performs any restore. The
existing integrity-only backup verify command is unchanged. For operational
acceptance, an owner must supply actual resource-scoped boundary and replay
evidence; fixture results are not production admission.

Privacy correction: GWay Remote's
[artifact-store contract](https://github.com/arthexis/gway-remote/blob/a7f7a038314e78be6371b43290d66d2d6015cc16/docs/artifact-store.md)
excludes private pixel data from backups by default. The desktop-blob scope is
a required review obligation, not a mandatory copy of captures. The owner
must define omission/replay semantics and verify retained references; opt-in
retention needs explicit policy. Never restore a dangling required reference
or silently retain private pixels.

P1 owner reservations, actual replay/restore adapters, complete private payload
and base-image acquisition, and live runner/installer remain outstanding.
No deployment, production changes, media writes or P5 acceptance.

The existing localhost staging playbook supports explicit
`box_stage_require_recovery_contract: true` in recovery mode. The authenticated
source is checked before any staging write (also in Ansible check mode), and
the independent destination is checked after import or re-verification. Invalid
metadata fails before creation; existing generic bundle staging remains
compatible when the new option is not requested. The real isolated Ansible
fixture checks valid, invalid, repeated and check-mode behavior. This is only
staging, not an installation or activation gate for production.

## Real CSMS/Reports replay fixture

The existing native ARM64 isolated wheelset job now runs the actual pinned
CSMS EventStore/export and Reports follow/ingest APIs after offline install.
A disposable producer and warehouse are independently captured and restored
using the existing Box SQLite primitives. Older warehouse + newer producer
must replay forward, preserving the source identity, committed cursor,
immutable events/samples and final stopped transaction. Repeated historical
replay must not duplicate evidence or regress the cursor. A newer warehouse
with an older producer, mismatched source identity or missing committed event
must fail the fixture prefix check before replay. No sockets/listeners or
charging traffic are used; synthetic evidence is written only via the real
owner store API in temporary directories.

Owner references: [CSMS export contract](https://github.com/arthexis/ocpp-csms/blob/ed787d8908a3cb4c95e514aa974fecb3999dba4d/src/ocpp_csms/export_contract.py)
and [Reports continuous ingestion](https://github.com/arthexis/ocpp-reports/blob/4dd957ebdc425fb63a522d13515defab12db05d0/docs/continuous-ingest.md).
The prefix check is a bounded single-source fixture, not a new production
admission or replay implementation. Reports continues to own ingest and
projection. Actual warehouse replication/forwarder receipts, multiple source
identities, external auth database and other owner-specific state still need
review. No deployment, activation, production reserve, or P5 acceptance.

## Reports replication recovery fixture

The same pinned native ARM64 wheelset runs the actual Reports historical queue,
changefeed, forwarder cursor/binding and Collector acceptance functions. Only
HTTP transport is mocked; no server, network access or real credentials.
Two independent CSMS stores and satellite warehouses share a disposable
Collector. The fixture restores the queued journal, older acknowledged cursor
and newer Collector independently after a committed but lost ACK. The exact
outstanding batch must replay without duplicate changes, receipt freshness
advance or mutation of the other source. Historical sample enqueue is
idempotent, and local ingest cursor is unchanged. A Collector behind a
confirmed ACK, missing producer journal or mismatched binding fails before
replay; a warehouse with multiple local evidence identities must still be
rejected by the owner Forwarder. No reset or cursor rewrite.

This is bounded fixture acceptance, not a production scanner. The actual
Collector transport, credential restore, owner holds, arbitrary batch sizes
and recovery after partially overlapping ACK ranges require separate evidence.
The owner ACK contract rejects mismatched returned ACKs; no implicit rewind,
fast-forward or correction is authorized. P5 and owner deployment remain
separate.

## Generation-local evidence references (P3)

The existing private staged-generation index can attach an immutable detached
fixture evidence receipt to a previously recorded recovery generation with
an authenticated manifest and valid restore dependency contract. The caller
supplies the independent digest of exact receipt bytes, containing generation,
manifest digest, source identity, architecture, group, fixture ID, exact
source revision, and passed outcome. A distinct group/fixture key is
append-only; conflicting bytes, another generation, unknown group, failed
outcome or corrupt bundle reject. Existing integrity receipts are unchanged;
legacy v1 indexes gain an additive evidence table only on explicit attachment.
Readback reverifies the generation and stored receipt digest. This is a
source-only library, no new CLI, reservation, publication or live index access.
The detached digest is not a signature and a claim is not a verified owner
restore. All production/restore flags remain false. Tests use synthetic
receipts; automatic attachment of actual integration evidence to an actual
recovery generation remains a separate gate.

The real wheelset acquisition explicitly requests the pinned Reports `web` extra for Collector imports. All resulting wheels are included in the existing hashed acquisition receipt; offline installation does not download dependencies. The initial missing-FastAPI CI failure is retained as historical evidence.
