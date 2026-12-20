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

## Binding actual replay evidence to an exact disposable generation

The ARM64 Reports fixture now builds and independently imports a recovery
bundle containing the actual warehouse, forwarder and Collector snapshots,
the existing inventory and graph, and the wheel acquisition receipt. It
uses a fixture-only node ID and an explicitly nonbootable marker. The three
restores read the imported payloads, not the original snapshots. Only after
all replay and rejection assertions does it attach the detached receipt to
the existing generation index and reverify after reopen. CI logs the exact
receipt and SHA-256 with the tested Git checkout revision (which can be the
PR merge checkout rather than the PR head). The wheel receipt is manifest-bound.
No independent signature, production restore, actual node, media or admission
is implied. CI fixture files are temporary; the log is retained under normal
CI retention, not an independently durable production archive.

## Codex/AgentOps dependent state (source-only P1/P2)

The pinned owner [session inventory](https://github.com/arthexis/gway-agent-ops/blob/c3c5b28e3fd7aeb86b50be3a5f7e9434c2b1540c/scripts/review_agent_sessions.py)
reads state_5.sqlite thread IDs, parent IDs and archived state. Box now
verifies that limited topology against the exact digest of a private restored
standalone snapshot, using native SQLite capture and restore fixtures. It
rejects missing parents, duplicates, cycles, wrong digest and sidecars;
never reads prompts, resumes a thread, starts Codex or changes any lease.
No claim of compatibility with all Codex database versions or session
rollout formats. Primary and AgentOps CODEX_HOME require independent owner
inventory, exact account/workspace/rollout binding and known writer boundary.
The owner [App Server journal](https://github.com/arthexis/gway-agent-ops/blob/c3c5b28e3fd7aeb86b50be3a5f7e9434c2b1540c/gway_agent_ops/app_server_journal.py)
and [recovery](https://github.com/arthexis/gway-agent-ops/blob/c3c5b28e3fd7aeb86b50be3a5f7e9434c2b1540c/gway_agent_ops/app_server_recovery.py)
are authoritative for dispatch evidence; copied history cannot release a
reservation or resume an in-flight RPC. The owner draft maintenance boundary
is still not wired to Box; live owner state and auth are excluded from tests.

## Retained recovery fixture evidence and legacy Codex rollouts

Reports native ARM64 CI now exports only the synthetic input generation and
its detached exact receipt/digest after successful replay. A second independent
import and index attachment must verify before upload via the pinned standard
GitHub artifact action. Thirty-day retention, existing job permissions, no
production data or keys. Verify the downloaded manifest and receipt against
the separately recorded CI log digests; the artifact is not a signature or a
production backup. No live media or new authority.

Codex legacy plaintext JSONL binding uses the upstream [thread schema](https://github.com/openai/codex/blob/58a34cdec07973026e933ce8ee6d436df11d22b9/codex-rs/state/migrations/0001_threads.sql),
[rollout tests](https://github.com/openai/codex/blob/58a34cdec07973026e933ce8ee6d436df11d22b9/codex-rs/rollout/src/recorder_tests.rs)
and [event protocol](https://github.com/openai/codex/blob/58a34cdec07973026e933ce8ee6d436df11d22b9/codex-rs/protocol/src/protocol.rs)
at the rust-v0.177.3 commit. Exact recorded paths must be under the selected
original home, but only private staged copies are opened. Match all indexed
rollouts by explicit digest and session metadata, workspace and archived
location; bind the owner App Server journal by exact issue/at filename and
account/policy digests plus a uniquely started/completed turn. This is narrow
synthetic fixture coverage, only legacy JSONL and completed/reaped journal
records, not a general Codex parser. No compressed or paginated histories,
failed/interrupted turns, current account authentication, actual cleanup,
resume, release or dispatch authority. Historical workspace paths that changed
are deferred rather than guessed. Independent owner boundary, real rollout
inventory and remaining resource dependencies remain open.

## Worktree and paginated dispatch recovery (bounded fixture)

The existing two-pass worktree capture is restorable in a private, new
staging path for same-owner resources. See [resource consistency](resource-consistency.md)
for the shared stable-tree/worktree restore adapter and its limits. The exact
capture receipt and all payloads are checked; a restored projection rechecks
mode, mtime, ownership, supported xattrs/ACLs, symlink text, internal hardlink
topology and logical bytes before no-replace publication. Privileged metadata,
special modes and external Git metadata still defer. Real disposable Git
tests compare HEAD, staged index, dirty diff and untracked file bytes; the
combined Codex/Git generation fixture now also checks links and user xattrs
after restore and independent import. No Git commands are executed by the
restore library itself; restored Git configuration/hooks are not activated.
This is not a live worktree restore.

For non-forked plaintext paginated rollouts, use the upstream pinned
[projection schema](https://github.com/openai/codex/blob/58a34cdec07973026e933ce8ee6d436df11d22b9/codex-rs/state/thread_history_migrations/0001_thread_history.sql)
and [materialization test](https://github.com/openai/codex/blob/58a34cdec07973026e933ce8ee6d436df11d22b9/codex-rs/thread-store/src/local/thread_history_materialization_tests.rs).
Require a separately restored digest-pinned SQLite history snapshot, complete
contiguous rollout ordinals, exact projection EOF checkpoint, and matching
completed dispatch turn with start/end byte positions and no error. This
validates the selected dispatch and checkpoints, not every projected item,
all historical turns, lineage, compression, or the native Codex runtime.
New private capture receipts retain the canonical original source path. The
composition verifies the restored Codex dispatch first, then requires that
exact workspace identity in the independently digest-pinned worktree receipt.
A combined disposable test restores a real dirty/staged Git workspace linked
to a paginated dispatch, and rejects another valid worktree capture. Older
receipts without source_path cannot be used for this binding. This is local
fixture composition; an owner-held reservation and generation admission
remain further P1/P2 gates. No resume authorization.

## Compressed rollouts, lineage, local projected inventory and combined evidence

For the pinned Codex 0.177.3 plain or single-frame Zstandard rollout format,
verify the stored byte digest, then decode with bounded native libzstd output.
Compare uncompressed byte offsets (as the upstream materialization tests do),
including the exact ancestor history_base bookmark, contiguous ordinals and
acyclic ancestry. Restrict lineage to indexed rollout IDs equal to thread IDs;
reverted alternate rollout IDs and subagent visibility boundaries defer.
Optional strict inventory covers all local completed turns and completed
user/agent item IDs, types, ordinals and turn references in the supported
fixture subset. Other event/projector semantics defer rather than silently
claiming completeness. It does not verify full item payload projections,
truncation transformations or inherited item materialization. No native
Codex execution. A combined fixture packs the captured Git and Codex bytes
(including zero-byte blobs) in manifest-bound synthetic metadata, imports
and records the generation, restores from imported bytes, checks the real
Git state and paginated compressed lineage, then attaches and reopens a
developer-continuation fixture receipt using the existing index. The
fixture encoding is not a production packaging format; CI logs retain
only the receipt/digests, not private data. Owner integration remains pending.

## Text payload and inherited segment checks; independent fixture retention

Pinned upstream core TurnItem variants are PascalCase, unlike projected v2
ThreadItemPayload variants. Validate the actual text-only transformation from
[upstream item.rs](https://github.com/openai/codex/blob/58a34cdec07973026e933ce8ee6d436df11d22b9/codex-rs/app-server-protocol/src/protocol/v2/item.rs)
for simple UserMessage and AgentMessage, including concatenation and empty text spans.
Compare projected JSON objects, not just IDs. Rich metadata, repeated updates,
other item types and mid-turn forks defer. Ancestor ranges use the exact
bookmark and local projection rows, with whole completed turns only. The fixture
includes a visible parent prefix and excluded suffix. No full projector claim.
Retain the combined synthetic bundle and detached receipt for 30 days after
independent reimport and second workspace restoration; no live session data,
new grants, production image, reservation mutation or resume.

## Repeated item snapshots and bounded function outputs

The pinned upstream thread_history.rs upsert preserves the first rollout
ordinal and created_at_ms; latest item JSON and updated_at_ordinal replace the
snapshot, while started_at_ms and completed_at_ms retain their first non-null
values. Verify these fields for all supported local items, using the first
rollout timestamp as fallback. FunctionCallOutput supports the direct v2
mapping of plain string results up to 1024 UTF-8 bytes only. No tool is invoked.
Reject stale latest ordinals or rewritten creation/lifecycle evidence. A
whole-turn inherited prefix remains the only supported lineage view. Native
MCP, command output truncation, rich media, other events and full projection
rebuild remain deferred; no source repair or native execution.

## Bounded MCP/command projection and separate reconstruction

The pinned upstream mapping supports an intentionally narrow command subset
(literal true/false, one unknown parsed action, local canonical file URI,
small output, no plugin/process or interaction fields) and MCP text results
without application context, structured content or metadata. Compare full
projected JSON including duration and status; native redaction, truncation,
rich content and other command presentations defer. Nothing is executed.
An explicit rollout-only reconstruction produces a new private SQLite subset
with a Box scope marker and exact checkpoint, turn and item rows. Original
history files remain unchanged; the fixture independently verifies the new
subset against the original rollout pins. Not a native Codex schema or
replacement database; no complete history, resume or admission claim.

## Native schema layout and persisted output limits

The offline schema bundle contains the ten SQL migrations from Codex 0.177.3,
revision 58a34cdec07973026e933ce8ee6d436df11d22b9, with their Git blob identities. The reconstruction applies
those migrations and fills the supported turn metadata, summary item IDs and
item rows. The Box scope marker remains, no SQLx migration ledger is forged,
and neither native Rust opening nor resumption is established. The exact
upstream persistence policy truncates command output and MCP result/error
*before* writing the rollout. Consequently restoration must preserve the
stored preview byte-for-byte, not truncate it again or claim to recover lost
bytes. Accept bounded persisted text command/MCP output (64 KiB) and MCP
arguments (256 KiB) in the supported shapes; reject oversize inputs. Plan
items have direct text mapping. Complex command redaction and structured MCP
remain deferred. The SQL migrations originate from openai/codex (Apache-2.0),
see the upstream source and license at the pinned revision. No production
history or original bytes modified.

## Native library acceptance

The separate CI job acquires pinned Codex source and its locked dependencies
before network isolation. A synthetic Box reconstruction is imported into a
fresh database created by the native codex_state opener; SQLx alone writes
its ten migration receipts. Reopen through the same native library and compare
persisted item payloads using native serde and CoreTurnItem conversion. Native
acceptance concerns only the supported fixture subset, not a live session or
complete history. Structured MCP content without app context/metadata and
Reasoning records have direct bounded projection. No Codex agent or tool is run.

The upstream 0.177.3 release manifest declares its release version while the
committed Cargo.lock retains 0.0.0 for its 180 source-less packages. CI fixes
only those local version fields in its disposable checkout, checks that all
other parsed lock fields (including external checksums, sources, revisions and
dependency lists) remain identical, and still requires cargo fetch and test
with --locked. If any other resolution change is required, acceptance fails.
This is a release-metadata reconciliation, not a dependency update.

Native serde acceptance exposed the actual nested UserInput text field as
`text_elements`, not `textElements`. Both reconstruction and independent
fixture expectations use the pinned native spelling. The native test now
compares every reconstructed item, including both ancestor items, directly
against its original CoreTurnItem as well as the native serde round trip.
