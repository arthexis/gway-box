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

The three owner PRs are merged: Remote #1085 protects managed admission and publication; AgentOps #227 preserves incompatible writer/lease evidence; CSMS #418 captures one active WAL database with canonical schema handoff exclusion while compatible customer writers continue. The exact merged revisions used by Box's network-isolated `owner-boundary-offline` CI job are:

- Remote: `36a01b38fa2c404bbcf3551b80436133fe460bec` (#1085; ordinary rollout verified on gway-001 and Watchtower).
- AgentOps: `3416027bc30ca75ca6f257c05c51f70c30eb6df3` (#227).
- CSMS: `3792887cd3461a1842a5ccf6f2309f77908739e6` (#418).

The fixture derives the selected executor's canonical disposable home, ledger, broker and owner roots using the actual non-root test UID. Installed identity/configuration, supervisor observations and the CSMS active-storage/lock selectors are simulated; the selected UID and lock identities are not. The real owner locks, ledger, SQLite captures, restore and CSMS durable standalone capture receipt are checked. Noncanonical roots, incompatible writers, stale final observations, changed owner lock identity, interrupted gate ownership and unverified supervisor cleanup must defer or leave no sealed staged receipt. The witness is rechecked while its owner context is held; the sealed Box fixture receipt records the verified private staged set, not a reusable authority. The original operator and root-package lock owners are not impersonated or attested by this fixture.

This completes the source-level owner-contract reconciliation for P1. No system-wide exclusion is required. Live backup admission still requires the Box supervisor to acquire any relevant original operator/package locks in the documented order, attest actual installed provenance and account, and integrate the selected resource contracts and recovery lifecycle. Runtime admission, scheduling, last-good promotion and physical acceptance remain disabled.

Still open: live scheduler/runner, verified ordinary mutable-file and metadata capture, complete selected resource inventory and coupled restore/replay, actual owner artifacts/base image and physical acceptance. P5, activation and production media access require separate authorization. Historical evidence remains valid within its original scope.

## Stable tree/worktree staging implementation

`scripts/capture-stable-resource.py` provides a source-only Python capture adapter for one explicitly selected, trusted local tree. It reads regular files without following links, performs two complete content/metadata observations and verifies staged payload hashes before sealing a new private directory. Source directories are traversed through held descriptors, special files and cross-device entries reject, symlink text is recorded without following the target, and internal hardlink groups are represented explicitly (external hardlinks reject). The receipt records mode, UID/GID, mtime, ctime as observation evidence, source inode/device, and raw xattrs including accessible Linux POSIX ACL xattrs. Payload bytes and receipt are private (0600); metadata is not applied to staging. Access times, sparse allocation, filesystem flags, same-device bind-mount detection, complete ACL restoration and portable UID mapping are not proven. This is bounded observed stability, not a filesystem snapshot or a defense against a privileged adversarial writer.

The standalone worktree mode includes the ordinary .git directory, index, tracked, dirty, staged, untracked and ignored contents of the selected tree; it refuses linked worktrees, alternates, shallow repositories, nested Git metadata and Git lock files. External Git configuration/filters, submodule/LFS dependencies and full repository portability still require owner-specific inventory/restore acceptance. A disposable real Git test reconstructs a fixture and compares status, staged/unstaged diff and untracked bytes. No arbitrary Git hooks or commands run against the captured source. Generic tree capture must not replace native live DB snapshot adapters or coupled consistency contracts.

One to five attempts within a single cooperative elapsed-time budget (default three attempts / 120 seconds, max 600 seconds), bounded entries, logical bytes, depth and xattrs. Detected source changes discard only the private attempt and retry; exhausted attempts leave an unsealed new directory and return deferred. Unsafe or unsupported resources and timeout reject. Bounds are checked between operations; blocking kernel I/O is not a hard real-time deadline. No existing destination can be reused, no index/last-good pointer is updated, and no operational CLI, service, scheduler or restore runner is enabled. The receipt is a scoped staged result with restore_verified=false, backup_admitted=false and production_last_good=false. P5 remains separate.

## Same-owner staged tree restoration (P2)

The existing `scripts/restore-worktree.py` module exposes
`restore_tree(capture_root, new_destination, trusted_receipt_sha256,
expected_source=...)` for ordinary stable-tree captures. The existing
`restore(..., expected_workspace=...)` worktree API uses the same restore
implementation and still rejects unsupported Git metadata. The receipt's
source path binds the reviewed resource identity; it is never opened during
restore. Use only trusted, immutable private input and a separate private
staging parent, never a live system, checkout or recovery card.

Restore regular files/directories, internal regular-file hardlink groups,
symlink text and link mtime without following targets, ordinary mode and
same effective UID/GID, mtime, Linux `user.*` xattrs and supported POSIX
access/default ACL xattrs. Default ACLs are applied after children exist.
All aliases' captured payloads are independently verified, but aliases
share one restored inode. Before publication, re-scan the actual tree and
compare content hashes, metadata, link text and link topology. Reject
unknown/privileged xattr namespaces, special modes, foreign ownership,
malformed topology, external hardlinks, symlink parents, corrupt/extra
payloads, unsupported ACL/filesystem behavior and changed inputs rather
than discarding state. Preserve absolute/dangling symlink text as inert
staging metadata; do not resolve or attest the target. No arbitrary Git or
hook execution. Mount/file-system flags, atime, sparse allocation, cross-UID
ownership translation, security labels/capabilities and bootability remain
outside this increment.

Publish using Linux atomic no-replace directory rename after verification.
If no-replace is unavailable or the destination already exists, reject.
A post-publication sync error leaves the new tree for explicit reconciliation;
no successful restore receipt is returned. Neither existing generations nor
original resources are changed. The isolated Codex/Git fixture also imports
the manifest-bound captured tree, restores dirty/index state plus links and
metadata, and independently reimports/reverifies the synthetic generation.
Local UID namespace constraints may prevent named ACL creation; hosted CI
must exercise real Linux ACL restoration without skipping that test.

This is a resource restore adapter, not admission, installed recovery
supervision, a database snapshot/replay guarantee, whole-system metadata
coverage, or production last-good promotion. Required captures still need
their actual owner boundary and coupled restore invariant; activation and
physical acceptance remain disabled.

## P2 fixture generation orchestration and durable reconciliation

The selected-resource supervisor is in `scripts/recovery-supervisor.py`. It accepts
the existing inventory/dependency schemas, explicitly bound native resource paths,
trusted owner Python adapters, held owner scope factories and group restore
invariants. Preflight rejects missing or extra resources, groups, adapters and
invariants, wrong owners/methods, overlapping native paths and real node identities.
The fixture source root and staging parent must be private; no executable callback
is accepted from plan JSON. This is a disposable Python fixture API, not the
installed CLI or a live backup admission path.

The supervisor captures and independently restores SQLite, stable trees and
ordinary Git worktrees, and composes owner-specific methods through explicitly
reviewed adapters. It checks the actual staged artifact and restored output hashes,
requires a fresh held owner proof, requires the complete restored dependency-group
invariant, and rechecks contents and prior group receipts before sealing.
The seal binds exact inventory/graph digests, all group receipts and any group
quiescence journal. Incomplete attempts remain unsealed; no existing generation,
last-good index, media or historical receipt is replaced. Successful fixture
outputs explicitly do not attest production inventory completion, admission,
installed restoration, install authorization or boot.

`scripts/recovery-quiescence.py` exercises narrow dependency-aware suspension and
durable reconciliation using **only synthetic fixture units** and an injected
manager. The exact reviewed dependency graph and allowlist are required. It
observes and records all original states before any effect, stops active triggers
and dependent units first, durably records stop intent before each stop, and
restores only the originally active possibly stopped units in dependency order.
Unknown state, lost owner proof, an unexpected transition, changed journal identity
or uncertain start defers. Explicit reconciliation of a pending attempt requires
the same plan and attempt digest plus a fresh held owner proof. A process-exit
fixture verifies that the journal is retained; no production service or startup
hook is installed. A reconciled journal is never an authorization token.

An explicitly reviewed synthetic service can instead be designated
drain-only (e.g. a trigger-activated oneshot). The graph and drain role
are bound to the journal digest. Dependent timer/path triggers stop first;
the transient producer is observed until inactive under a bounded
cooperative deadline and held proof, never stopped or restarted by Box.
The original persistent trigger/daemon state is restored on success,
timeout, failure or explicit interrupted-attempt reconciliation. A
transient service's earlier active state is not a persistent desired
state: initiating a new oneshot to recreate it could duplicate work.
An active producer or lost owner proof during the capture invalidates the
quiet witness and prevents sealing, even if reconciliation succeeds.
Unknown unit state still defers; the fixture does not establish systemd
oneshot state classification, live dependency closure or uploader admission.

The private PostgreSQL adapter now also captures globals via native
`pg_dumpall --globals-only --no-role-passwords`. A separate disposable cluster
integration restores roles and memberships before the native database archive
and checks actual ownership, ACL, membership, grantor and data. The fixture initializes
the same bootstrap role on the destination and reconciles only its exact
already-existing CREATE ROLE statement in a separate private replay copy; the
original dump is preserved and all remaining SQL errors fail the test. Password verifiers are
deliberately excluded from this method: the protected credential/identity capture
and restore contract remains necessary for operational recovery. Globals and
database captures need an owner consistency boundary; neither successful dump
alone claims a coherent application restore. The fixture preserves the prior
coupled SQLite/PostgreSQL divergence test.

The actual-pinned Remote/AgentOps owner integration also exercises the selected
graph supervisor with two real SQLite round trips under the existing owner scope,
without a second reservation. Regression coverage includes absent adapter,
wrong owner, digest and dependency mutation, coupled divergence, scope failure,
pre-effect intent, proof loss, process exit and restart failure.

The Kindle Postbox owner integration pins the public owner revision
`50c110c82505c8bd81a5c6c0d43fdf1d2eb94c64` (owner PRs #3 and #4) before entering the
network-isolated unprivileged CI job. Box captures and independently restores
a private synthetic inbox, public library, registry, device libraries,
manifests and historical backups under the selected graph supervisor. The
actual owner verifier reads the restored policy from its restored prerequisite;
the actual importer replays on a separate disposable copy and must be a no-op
on the second run, preserving the inbox and backup. A conflicting library
edition with a valid manifest defers the Kindle group and prevents the final
generation seal. No owner production source boundary, systemd/FTP producer
quiescence, physical USB delivery, protected config/Tome selection or install
authorization is established by this fixture.

The fixture also checks the actual pinned Kindle unit files (oneshot importer,
postbox daemon, timer and path activation targets) and maps those roles into
a synthetic manager. The importer naturally drains after its trigger
dependencies are inactive; the daemon and timer resume their original
states while an originally inactive path unit remains inactive. Both
successful replay and conflicting-edition deferral reconcile the journal
without starting or terminating the transient importer. Actual producer/
FTP-upload completion, installed drop-ins, manager permissions, real
restart and reboot recovery remain independent owner acceptance gates.

### Coupled service effects

The synthetic quiescence API accepts an optional reviewed mapping
`effect_groups={anchor: [anchor, peer, ...]}` for persistent service units.
An owner must establish that stopping and starting this one anchor has exactly
the declared effect on its group. The unit dependency graph is contracted
into these disjoint groups before ordering; a contracted cycle, overlapping
group, drain-only member, uncertain manager or mixed original group state
defers. Without groups, legacy journal digests and ordering are unchanged.

Before a stop, fsync the entire group stop-intent prefix in one journal
replacement. Verify all reviewed persistent units against expected states
before and after effects, and verify the full quiet witness before capture.
Reconcile only complete durable prefixes, restore a previously active group
through its anchor alone, and confirm every member. If propagation is
incomplete and the anchor is still active, leave the journal pending rather
than restarting it or independently operating a peer. Originally inactive
groups and transient drain-only services are never started to recreate state.

This models the Reports Ingest/CSMS Reader requires/part-of relationship as
a reviewed group, with CSMS outside the suspension boundary. It does not
infer or attest the live manager's propagation outside the reviewed graph,
install systemd control, establish owner locks or authorize service effects.

The offline ARM64 fixture also composes the actual pinned CSMS/Reports wheel
APIs with this supervisor: native SQLite capture/restore of a producer
prerequisite and warehouse, a synthetic Ingest/Reader group, and replay on an
independent private restore copy. It compares complete immutable event and
energy-sample content, rejects same-ID conflicting payload and reverse skew,
and verifies idempotent catch-up. A reverse-skew pair leaves the Reports
journal reconciled but the selected generation unsealed. The diagnostic
timer stays inactive and the synthetic CSMS sentinel stays active throughout.
This does not prove a live owner hold or the absence of later evidence after
the captured producer prefix; same-source rollback beyond that prefix needs
an independent authoritative watermark/reset contract.

For Kindle, the fixture now requires a separate synthetic producer-completion
receipt bound by its exact digest and boundary identifier in the restored
prerequisite. Verify full inbox membership, SHA-256 and size, preserve the
original captured stage, and exercise real import/no-op on a separate copy.
A conflicting library edition, explicit unfinished-upload marker (including
old markers), missing completion receipt, or changed completed payload must
all reconcile the synthetic manager without sealing the generation. A
matching receipt is structural evidence only, not authentication, proof of
actual successful FTP uploads or a held installed owner boundary. The live
FTP producer must authoritatively establish completion and prevent a new or
continued writer from invalidating the selected capture.

### Remaining production P2 acceptance

- Resolve the proposed 23-resource inventory and nine groups for the installed node,
  including actual native DB selections, exact owner-protected identities/secrets,
  Codex/AgentOps state, boot/root and operational receipts; bind each to a reviewed
  method and cross-resource/replay evidence. A fixture seal is not that inventory.
- Review and implement the actual owner-approved service/trigger allowlist and
  system/user-manager adapter (including reboot recovery ownership), Reports
  Ingest/CSMS Reader/diagnostics and Kindle/postbox queue/replay contracts; measure
  bounded impact and preserve critical connectivity and charging. Do not suspend
  PostgreSQL/CSMS by default. No real units have been stopped here.
- Verify the actual protected PostgreSQL credential/role restore and owner-specific
  databases/worktrees/metadata including mixed ownership and portable UID mapping.
  Integrate real owner artifacts and immutable source objects; keep unresolved
  required resources deferred rather than allowing omissions.
- Installed scheduler/runner, resource-pressure admission, transactional media
  publication and operational acceptance remain P3/P4/P5 work or separate explicit
  authorization. Existing gway-001 media, services and nightly timer are untouched.

### Held selected-owner reservation and logical selected staging

`scripts/recovery-owner-reservation.py` binds the existing selected non-root
Remote/AgentOps admission gate to the existing operator deployment-lock inode.
It does not install an alternative admission mechanism or initialize/migrate a
missing Remote ledger. The independently provisioned private state directory
holds an exclusive durable intent before gate acquisition, a release intent
before exact-owner thaw, and an immutable token-free terminal receipt. A
known busy boundary defers; an uncertain acquisition, interrupted capture,
lost witness or incomplete owner release retains the private active marker.
It does not automatically thaw or clear uncertain previous attempts.
The actual Remote/AgentOps integration test exercises that lifecycle with
disposable owner state and a real SQLite snapshot and restore.

`scripts/recovery-selected-stage.py` adds a trusted Python capture API (no
CLI or timer installation). It binds a policy digest, exact inventory and group
graph, owner-source explicit selections, and an independently authenticated
private approval digest covering all resource and group obligations. Historical
paths, discovery roots, incomplete approvals and owner adapter mismatches
defer. Exact selections must be contained in the approved policy include
scope; possible intersections with exclusions defer instead of silently
capturing an unfiltered subtree. The complete held admission witness must
cover all listed owner and system boundaries, installed identity, customer
impact, pressure and private staging storage; the partial Remote/AgentOps
adapter above cannot satisfy it alone.

The implementation performs native SQLite capture and independent restore,
stable-directory round trips, and Git worktree round trips on explicit
selectors under group-specific held scopes. Other methods require exact
source-owned trusted capture/restore adapters; a plan cannot provide shell
commands or implement an owner contract. It checks the capture window,
bounded runtime, source inode identity, free staging space and group owner
restore invariants. In installed manual and scheduled runs, in-memory seals bind the
capture and restored content, dependencies and reconciled service journals.
Rehash actual resources after scope exit and during assembly. Standalone
offline stage tools retain their file exchange format. See the
[live backup contract](live-backup-failure-policy.md).

Still required before any live run: authenticate private selections and
reviewed installed owner adapters; implement the remaining complete admission
and service reconciliation coordinator including root package exclusion,
PostgreSQL and each remaining owner-specific resource/restore invariant;
provide a measured capacity budget and isolated staging; implement and
verify stable target enrollment, bootable independent-media creation and
transactional generation publication; wire the reviewed caller into the
dedicated deployment and approved one-shot timer. Neither of these Python
modules is a live timer target. Do not run them against real node data on the
basis of fixture evidence or use the old legacy backup path.

### System admission, reviewed production-unit adapter and candidate writer

The root-side package guard in `recovery-system-admission.py` acquires the
existing Debian apt/dpkg **POSIX fcntl** lock inodes, nonblocking. It does
not create or repair missing locks, use an incompatible flock, cancel a
package manager, or acquire credentials. Each recheck requires the original
inode, root ownership and kernel-reported full-file lock; a lost POSIX lock
is not confused with a still-open descriptor. A separate reviewed resource
budget measures MemAvailable, Linux PSI and actual filesystem available
bytes/inodes with initial and remaining reserves. Unknown evidence defers.
These are partial guards: board power/thermal, installed identity, customer
impact, complete Remote/AgentOps gate composition and actual local reservations
must still be supplied by their authorities. The root-side and selected
non-root scopes cannot be confused or replaced by a JSON status assertion.

`recovery-systemd.py` implements the bounded **system** manager adapter for
the source-owned Reports/Kindle candidate units. The authenticated private
review binds the exact installed unit fragments/drop-ins, manager relation
properties, unit graph, drain-only roles and effect batches. The existing
durable quiescence journal also binds that digest. Review drift, unreviewed
propagation/trigger/hooks, uncertain states and external dependency
transitions defer. Only the exact reviewed anchor is operated; the pinned
Kindle oneshot is drain-only, including its activating/start state. No real
unit was stopped. Additional installed unit roles, the private review,
manager topology and installed owner scopes still require verification; user
manager support and crash/boot reconciliation ownership remain independent.

`recovery-card-writer.py` implements a conservative independent-media
candidate protocol. The input is an independently prepared, fully assembled
and digest-pinned private root/firmware tree, not a raw live disk or the
selected logical stage alone. The owner must supply independently authenticated
execution/assembly/enrollment/previous-generation digests, hold admission,
prove stable device and protected-device bindings, independently retain and
recheck the last-good media, and own an isolated mounted candidate. Actual
mountinfo, partition device numbers, independent journal/storage, target free
bytes/inodes, empty filesystems and boot PARTUUID references are checked
before copy. No deletion, format, raw-block copy or mount is implemented;
a nonempty old card is rejected even if it matches enrollment. Logical rsync
uses pinned open directory handles and preserves root ownership/modes,
symlinks, hardlinks and ACL/xattrs; FAT compares exact paths and payloads
without pretending to preserve unsupported Unix metadata. The engine syncs
and rehashes both copies, including source stability and exact root/firmware
boot references. It writes a durable attempt before any candidate copy and
never promotes a failed/partial candidate or rewrites an earlier receipt.
The output is a **candidate-filesystems-verified** receipt, not a boot test,
full operational acceptance, automatic last-good switch, or verified
unmounted filesystem check. The source-only unit tests use disposable
directories and injected mount/copy boundaries, not actual media.

A separate `packaging/ansible/install-recovery-runtime.yml` can stage/install
the reviewed inactive source closure using the existing fixed-target
preflight, without private policies, services or device access. Check mode
is read-only; the six-file timer-only recipe remains unchanged. The isolated
Ansible test exercises a complete staged package and import smoke tests.
The timer CLI still defers rather than invoking these primitives until there
is an authenticated, reviewed root/non-root supervisor with all owner-specific
capture/restore adapters, private selections, actual boot/root assembly,
board/customer impact and media ownership, unmounted validation, and a new
authorized window. Do not use this source increment to start the old backup
or switch over to a partially written card.

## Integrated source-to-candidate transaction

The inactive runtime also packages `recovery-coordinator.py`,
`recovery-owner-bridge.py` and `recovery-assembly.py`. The coordinator is a
trusted local Python API, not a new dispatch/authorization service. It binds a
private independently authenticated run review to the precise policy, inventory,
dependency graph, selection, approval, base/overlay plan, enrollment, prior
generation, installed owner runtime and owner import paths. Both manual and
one-shot scheduled calls follow the same transaction; a scheduled request uses
the deterministic opportunity identity (independent of policy edits) and
cannot catch up after its launch grace. The existing Box journal records
idempotency and uncertain attempts, not another replacement owner lease.

The root parent holds the canonical Debian package exclusions and independently
verified root/board/customer/media authority. The bridge forks a single trusted
worker that permanently drops to the existing selected account, clears inherited
FDs/environment and acquires the original Remote/operator/AgentOps reservation.
Its restricted socket exposes only exact check/release witnesses. No credential
or command transport is defined; the worker is trusted code, not a sandbox for
untrusted plugins. Stage admission rechecks the live scopes, staging identity,
space/inode and pressure bounds, and the unmounted card binding. Group-specific
owner scopes and restore invariants remain mandatory. A child crash or uncertain
owner exit is not successful release and is never automatically thawed.

After actual selected capture/restore and normal owner release, the assembler
revalidates the complete receipt graph and payloads. A separately pinned,
prepared boot/root base must omit every selected overlay destination and retain
canonical parents and target-specific boot references. Every restored output
must be mapped exactly once; collisions, overlap, hardlinks leaving the selected
tree, missing outputs and changes to the source/base fail closed. The actual
assembled payload/metadata and boot references are hashed. An installed
owner-specific verifier must independently approve the resulting restored
configuration, including correct ownership, modes and coupled replay;
digest equality alone does not establish those owner properties.

The still-held root scope must attest an independent prior verified generation,
exact target/protected device numbers, empty target, capacity, power, coverage and
in-use exclusion. Only an installed trusted media custodian can supply the
isolated held mount scope. The writer checks the assembled source and copied
candidate, then the custodian must unmount normally. Exact fresh lsblk bindings
and read-only filesystem checks (fsck.vfat -n and e2fsck -f -n on pinned opened
block devices) must pass. The transaction records an offline candidate receipt
only after all scopes exit normally; failure leaves the active transaction for
explicit reconciliation, no automatic retry, repair, formatting, last-good
promotion or boot claim.

Integration tests use real disposable SQLite/stable/owner capture, restored
payload assembly, file copy/manifest verification, a real fork/socket bridge
and journal, with synthetic owner, resource/mount and offline-check witnesses.
A native rsync assembly test runs when rsync is available. These fixtures do
not establish actual installed owner authority or physical media acceptance.
The development timer still defers. Production requires the independently
reviewed installed root/owner adapters, private selection/policy and base,
safe prepared target and independent prior generation; the currently populated
backup card is deliberately not overwritten by this implementation. The
existing inactive Ansible recipe stages the API without enabling any timer.

## Explicit installed dispatch and one-shot service connection

The installed runtime now includes `recovery-installed.py`. The existing
development `backup run` command still only defers. The separate
`backup run-installed` command requires the existing root user on gway-001,
Python isolated mode, an exact independently authorized SHA-256 of the
private dispatch file, and an explicit manual or scheduled mode. It has no
arbitrary executable, provider module, selection path or policy argument.

An operator must independently provision the following existing paths; the
inactive Ansible recipe does **not** create or modify any of them:

- `/etc/gway-box/recovery-policy.json` and
  `/etc/gway-box/recovery-dispatch.json`: canonical root-owned regular files,
  mode 0600, with exact private policy and dispatch bytes.
- `/opt/gway-box/owners/recovery-provider.py`: existing, reviewed root-owned
  trusted source code (not a user-specified plugin); its exact content digest
  is bound by the independently approved dispatch. No default provider ships
  with Box. The provider must authenticate all actual installed dependencies
  and owner/runtime identities before providing held authority.
- Existing private journal/staging directories and independently prepared
  immutable boot/root trees, and the existing opportunity state directory
  `/var/lib/gway-box-opportunities`. No permissions are repaired.

The dispatch object contains exactly schema_version, review, inventory,
dependencies, selection, approval, plan, enrollment, state, workspace,
base_root, base_firmware, owner_import_paths, provider_sha256 and
system_reviews. Review is the exact coordinator run review: its
owner_runtime_sha256 is the canonical digest (sorted ASCII JSON plus newline)
of provider_sha256, system_reviews and owner_import_paths. The dispatch SHA
is over exact bytes, not reserialized JSON. Install/authorization of these
private inputs is an independent owner operation. No credentials or private
examples belong in public source.

The fixed provider exports build_authorities(verified_dispatch), which must
only construct validated authority callbacks and must not start work. It
returns the exact root_scope, media_scope, assembled_verifier,
group_scope_factory, verifiers, captures and reconciliation_scope_factory contracts. Captures are keyed by
every non-native resource ID; Box constructs the actual SelectedOwnerAdapter
binding from the authenticated selection. Every group has a held owner scope
and an independently checked replay verifier. No JSON booleans or static
status substitute for these live scopes. For a reviewed Reports or Kindle
system group, Box composes the owner scope with the actual SystemAdapter and
durable quiescence journal. A system review is a map from group ID to
review, sha256 and bounded drain_timeout: the unit graph must match the exact
reviewed owner and policy (the approved Kindle oneshot is drain-only). Other
units and groups are rejected. Empty system_reviews means there is no
approved system stop; the owner must still establish consistency.

Manual and scheduled installed invocations reach the same coordinator and
native primitives. Before a one-shot dispatch even imports its reviewed
provider, it claims an immutable intent in the **same** opportunity file used
by development deferrals (exclusive creation and directory/file sync).
An existing deferral, claim or incomplete record stops the attempt; a policy
change cannot reopen the same slot. An intent is not a successful backup.
A missed start cannot catch up, and uncertain effects require independent
reconciliation. The coordinator still checks the time window, holds package
and selected-user owner admission, and independently validates all candidate
and prior-generation guards.

`backup installed-timer-plan --dispatch-sha256 SHA` reads/validates the
installed review and renders a **future one-shot** unit plan without executing
the provider, mounting a card, installing units or enabling anything. The
unit calls `python3 -I -B ... backup run-installed --mode scheduled
--dispatch-sha256 SHA`, uses private mount propagation and no catch-up. It
intentionally differs from the device/home-denying development unit; the
production media custodian must independently verify its isolated mount scope.
The rendered unit needs separate review/approval and is not installed by the
inactive runtime recipe. Live readiness is never inferred from a plan.

Tests exercise the full disposable coordinator through the installed dispatch,
the original slot conflict protocol, exact owner adapter binding, actual
system-manager adapter plus original-state journal with mocked observations,
and fixed future unit rendering. The installed root/media provider and
owner-selected private resource contracts still need real independently
reviewed evidence; a populated card or absence of an independent prior
generation blocks media acceptance. No live node or card was accessed here.

### Installed topology and admission corrections

The Reports diagnostics import service is a mandatory drain-only oneshot
whenever it is in the reviewed system group; the graph must contain its
timer, with the exact timer-to-importer edge. Kindle likewise requires both
its timer and path triggers. Stop the triggers before waiting for an active
importer to finish naturally; never stop or restart the importer itself.
The coupled Reports ingest and reader still require the exact reviewed
effect group and installed unit hashes. Review schema 2 supports an explicit
`absent_optional_wants: ["tmp.mount"]` exception only for that fixed optional
dependency: it must still be absent, inactive, have no fragment/drop-ins or
pending daemon reload, and have no strong or conflict edge. A loaded unit,
changed topology or unreviewed absence fails closed. Schema 1 has no
exception. Recheck the topology after each effect as well as before it.

The installed resource budget requires an exact capacity projection for
every selected resource: capture bytes/inodes, restore bytes/inodes,
temporary peak bytes/inodes, plus reviewed metadata bytes/inodes. The
coordinator checks the actual base manifests, conservatively counts both
the restored staging and assembled copies, rounds allocation per entry,
and verifies the measured initial capacity plus reserve before reservation
or capture. This is a reviewed peak budget, not a filesystem quota or a
guarantee about unbounded owner output.

PSI remains the default. For a host with unavailable PSI an owner may
explicitly review `pressure_mode: "activity"` and independent
`activity_limits`: cpu_busy_pct, cpu_iowait_pct, disk_busy_pct, disk_queue,
runnable_per_cpu, blocked_tasks, major_faults_per_second,
swap_pages_per_second, direct_reclaim_pages_per_second. This is not PSI
stall time or an equivalent conversion. The admission checks actual
per-CPU, task, memory paging/reclaim and all visible block counters in
short monotonic windows. CPU busy is the tick-weighted aggregate across
all observed cores; a single busy core does not defer when the aggregate
remains below the reviewed limit. A high per-core I/O wait, blocked tasks, run queue, busy disk or high disk
queue still triggers immediate backoff, as do excessive aggregate CPU and
major fault rates. Resource checks never replace power, owner or media checks.

### Confirm small paging bursts before pausing (#158)

For manual and scheduled activity-mode runs, an isolated breach of the
reviewed swap or direct scan rate requests **one adjacent 1.05 s sample**
before pausing rsync if both conditions hold.

* MemAvailable stays at least 512 MiB above the reviewed hard minimum at
  each observation. This buffer equals the maximum input family of one
  base SQLite shadow. It allocates and reserves nothing.
* The combined pswpin, pswpout and pgscan_direct deltas, scaled by the
  kernel page size and elapsed time, total at most 64 KiB/s. This allows
  a single 64 KiB page or 16 ordinary 4 KiB pages per second. This is a
  conservative activity score, not a count of unique bytes transferred.
  Occupied swap is diagnostic only. No major fault limit may be breached.

These are ceilings on when a configured breach may be confirmed, not new
node-specific limits. During confirmation an already running sender may
continue. The caller waits and cannot enter the next stage. A second breach,
including a different pressure signal, causes backoff. A clean window with
sufficient headroom allows continuation. During recovery from a pause there
is no extra grace. A new full clean sample is required. A hard memory,
filesystem capacity, counter continuity or binding failure still aborts.

The existing coordinator backs off for 1, 2, 4, 8 and then 10 seconds per
retry within the original deadline and authorized window. Recovery also
takes sampling and revalidation time. The coordinator separately bounds
waits while group scopes are held. The streaming base checkpoint schedules
the next activity check 15 seconds after success. No votes accumulate across
such gaps. No extra file, lock, diagnostic output or deadline extension.

For a reproducible regression check run
`PYTHONPATH=tests python3 -B -m unittest test_recovery_system_admission.ActivityTests test_recovery_coordinator.InitialCPUWaitTests`.
Use synthetic counters, then evaluate end-to-end latency on disposable
hardware before rollout. Check peak memory, swap activity, direct reclaim,
foreground latency, elapsed pause duration and payload rate independently.

The installed dispatch also independently checks the fixed legacy gway-001
backup timer/service are inactive, retired and without an unexpected
trigger before claim/provider import and at held root checks. An enabled
or elapsed timer fails closed. Box does not disable, mask or stop those
units itself. The new one-shot plan remains review-only until separately
authorized and installed; neither this guard nor an inactive runtime
constitutes operational acceptance.


### P1.1 — Restoration independent of backup admission

An installed system group must expose a separate live
`scope.restoration_recheck(pins)` witness before Box records any stop intent.
The exact pins include dispatch and review SHA-256, owner runtime, request,
group, selected-stage attempt SHA-256 and system review SHA-256. The witness
must attest installed identity and the held group restoration scope; it
must not depend on backup pressure, capacity, device binding, schedule or
work deadline. The coordinator separately checks the original package lock,
Remote/AgentOps and operator deploy reservations and exact active maintenance
row. The owner bridge keeps its original reservation through a bounded
180-second compensation grace beyond the work deadline, not an extension
of the backup window. All capture, assembly and media operations still use
the original admission and deadline.

The pause context uses a fresh, start-only SystemAdapter for reconciliation
with the independent restoration proof and a bounded deadline. It validates
the reviewed unit bytes/graph and the durable original-state and stop-intent
journal, never stopping anything or restarting drained importers. A failed
capture remains failed: no receipt is sealed and no candidate write, retry,
promotion or reservation release is inferred from service restoration.
Actual loss of owner identity, ambiguous unit state, changed topology or
unwritable/corrupt journal remains a blocker; preserve evidence instead of
guessing. OS I/O and an uncooperative owner callback are not hard real-time
bounded by Python; manager subprocesses are explicitly time-limited.

For an interrupted installed attempt an independently authorized operator
may use the fixed root-only isolated operation:

```
/usr/bin/python3 -I -B /opt/gway-box/scripts/gway-box.py backup reconcile-installed \
  --dispatch-sha256 SHA --group reports-replay
```

The only other accepted group is kindle-replay. Supply the exact **original**
retained private dispatch and corresponding reviewed policy/provider; it is
not a new backup authorization. The operation verifies the exact active
maintenance row, durable dispatch binding, canonical stage-attempt receipt,
private directory identities, exact review and journal before any service
effect. It then holds the existing package exclusion and calls the fixed
provider's `reconciliation_scope_factory(pins, directory, deadline)`.
That fresh owner scope must independently attest original attempt
termination, exact attribution of its stop intents, installed identity,
the held group restoration scope and the original Remote/AgentOps and
operator-deployment exclusion/reconciliation boundaries. It is
**not** a forced release of an orphaned Remote gate. No default provider
implements these site-specific authority checks. The command only reconciles
the requested group from its existing journal; its receipt explicitly
leaves backup admission, continuation, reservation release and last-good
promotion false. The work window may be expired. No service or timer is
created or enabled. Older attempts lacking the new durable dispatch binding
are rejected and require independent owner reconciliation.

### Composed installed provider, dispatch schema 2

`owners/recovery-provider.py` is the source-owned composition entrypoint for
an explicitly reviewed provider installation. It is not an automatically
installed default provider. Dispatch schema 2 adds two fields,
`provider_components` and `custody`, to schema 1. The component map contains `root`, `media`, and
`group-<group ID>` for every exact approved inventory group, each with the
SHA-256 of the actual reviewed Python source bytes. No path, import, command
or callable selector can appear in that mapping. Schema 1 retains its existing
explicit standalone-provider behavior; schema 2 never falls back to it.
`owner_runtime_sha256` also binds the complete map and custody review for
schema 2. The provider source hash binds the composition entrypoint itself.

The dispatcher checks each fixed `/opt/gway-box/owners/components/<ID>.py`
file through the existing canonical root-owned regular-file reader. It
rejects absence, symlink/unsafe parents, extra/missing component IDs, duplicate JSON keys
or noncanonical inputs, and digest mismatch. The bounded component closure is
checked even during timer planning without executing source; the exact bytes
of the entire closure are authenticated again before compiling any provider
or component on actual dispatch. No generated bytecode or configurable import
path is used. The reviewed fragments are trusted privileged code; their
installed dependencies must be independently reviewed by their owners, and
builders must construct callbacks only, not enter scopes or perform effects.

The fixed entrypoint builds the following contracts from authenticated
component builders, passing each a separate copy of the approved dispatch:

- `root`: `root_scope`, `assembled_verifier` (real board/customer, installed
  identity, resource coverage, independent prior generation, and restored
  ownership/metadata/boot checks).
- `media`: `hold_custody` and `media_scope` (real exclusive isolated mount ownership for the
  exact enrolled empty target; no format or overwrite authority inferred).
- Each `group-<group ID>`: `hold_admission(pins, deadline)`,
  `verify_assembled(directory, result, deadline)`, `scope(directory, attempt, held)`,
  `verify(restored, dependencies)`, `captures` (mapping of non-native member IDs
  to real capture/restore callbacks) and `sqlite_sets` (explicit member IDs for
  which the group owner selects the Box SQLite set capture helper). A group
  named in `system_reviews` additionally supplies `reconcile(pins, directory,
  deadline)` for an independent fresh restoration-only witness. The live
  group scope still must expose its own independent restoration recheck before
  any stop. A group cannot provide another group's capture, duplicate a capture,
  replace a native method, or omit a required non-native capture or verifier.

The SQLite helper performs actual online snapshots plus standalone integrity
and restore verification for every exact owner-selected SQLite selector,
checks source identities and the held scope before and after each snapshot,
and uses newly created private staging outputs. It does not enumerate more
files, assume a shared multi-database transaction, copy raw live WAL files,
recover arbitrary session files, or replace the group replay verifier.
Selection of every related file and any owner-specific history/replay contract
remains an explicit owner obligation. The helper's output is keyed by selector
ID, like the native selected capture.

### Installed system and media custody (P1.3.3)

Box supplies the two reviewed sources in `owners/components/root.py` and
`owners/components/media.py`. Their builders use the existing coordinator
API. The root builder receives the shared custody context and the exact
group guards from the provider. Construction has no host or media effects.
The inactive Ansible package deliberately leaves these privileged components,
the entrypoint, the site-specific group code and the private files uninstalled.

The private `custody` review requires exactly the following values.

- `machine_id_sha256` binds the exact bytes of the installed machine ID.
  `runtime_manifest_sha256` is the compact sorted JSON SHA-256 from the
  dedicated deployment receipt. Root checks the installed file closure,
  ownership and hashes, the provider and every component on each live check.
- `max_temperature_millicelsius` is an explicit positive integer at most
  85000. CPU temperature must stay below it. Any active or latched
  throttling bits, unknown observation, or unavailable firmware tool defers.
- `prior_mount` identifies a pre-existing, separate, read-only ext4 archive
  on an independent read-only disk. Both the filesystem and the block device
  must report read-only. The archive contains `root/` and `firmware/`.
  Box pins the prior disk sequence, rehashes both trees and checks boot
  references with `prior_enrollment` before any candidate mount. The archive
  must be independent of the source, unlock and candidate disks.
- `prior_format` selects exactly one verification protocol. With
  `box-completion-v1`, `review.prior_generation_sha256` pins the exact
  terminal `completion.json` for a prior offline-verified Box transaction.
  Its assembly digest must match the archive. With `reviewed-legacy-v1`, the
  owner independently authenticates a preserved legacy export and its
  original verification receipt before approving a private commitment.
  The archive carries the original receipt bytes in `legacy-receipt`.
  The prior pin is the canonical Box digest (sorted ASCII JSON plus newline)
  of the object produced by `_legacy_binding`. It includes schema version 1,
  scope `independent-reviewed-legacy-generation`, box ID, machine ID hash,
  raw legacy receipt hash and actual assembly digest including enrollment.
  The receipt remains opaque. The operator must verify its provenance and
  meaning independently. The runtime only checks the previously approved
  commitment against both the receipt and the measured trees. Neither mode
  derives approval from files on the candidate or falls back to the other.
- `target_projection` contains `root` and `firmware`, each with positive
  `bytes` and `entries` upper bounds covering the entire assembled volume.
  Both the projection and actual payload must fit with the approved reserves.
  The existing staging projection remains independent.

Each group holds an owner admission scope in dependency order for the whole
transaction. Its live `recheck()` must return the supplied group, request,
review, selection, approved members and owner restore evidence pins plus
`installed_identity_verified`, `owner_coverage_verified` and
`customer_impact_clear` as true. The owner is responsible for its actual
service and dependency observations. These scopes must coexist with the
coordinator's existing package, selected-user and narrower capture locks.
The required per-group `verify_assembled` checks the final mapped payload,
including the ownership, permissions and replay invariants of that group.
All groups must succeed before Box rehashes the final assembly and binds
its execution and assembly digests to one use of the writable scope.

The Linux media custodian requires a dedicated mount namespace distinct
from PID 1 with private propagation at its staging locations. It holds
cooperative locks on pinned disk and partition descriptors, checks disk
sequence and size, directly probes partition identity, verifies current
lsblk topology and source/unlock exclusion and rejects mounts seen in
other observable process mount namespaces, holders or swap use. Any
uncertain observation defers. Advisory locks require cooperating writers.
The custodian never selects the boot disk or /dev/sda, formats, repairs,
repartitions, deletes data, forces unmounts or tries another target.

Before capture and again before writable mounts it requires clean offline
checks, mounts read-only with ext4 journal replay disabled, checks emptiness
and capacity, then unmounts normally. It repeats full coordinator admission
before each writable mount. Only the exact private mount IDs are allowed.
An interrupted pair unwinds in reverse order. Replaced mounts block cleanup
and completion. The existing writer rechecks capacity, integrity, metadata
and boot references. The coordinator then verifies the unmounted filesystems.

Tests use disposable trees, SQLite databases, fixture owner observations
and injected kernel boundaries. No hardware or installed owner acceptance
is implied. A populated target still blocks this writer. Keep the existing
backup intact until a separately approved safe target and independent prior
are available. P2 and physical acceptance remain open.

### P1.3.4 — 001 recovery groups

The bundled group adapters cover the nine groups and 23 members in the
001 inventory. They are opt-in source components. They require private
site code with authentic access to each application's recovery contracts.
No application data, private site implementation, privileged installation
or service change is included. The public selection remains incomplete.

For this mode, dispatch schema 2 must pin the existing root, media and
all nine `group-<id>` components plus **both** `group-adapters` and `site`.
All use the same fixed root-owned component directory and byte verification
before compilation. The exact map is included in the runtime digest.
Standalone schema 2 group implementations continue to work without the
pair. Mixing profiles and standalone builders is unsupported.

The nine source profiles return fixed group IDs, ordered member ownership
and methods, prerequisites and a comparison function. The shared adapter
rejects changed membership, owner, method, dependency or group coverage.
The supervisor continues to dispatch native captures and the two exact
Codex SQLite sets. Every other capture requires an independent owner
round trip. Each group's measurement must match at its capture boundary,
on its isolated restore and on the final mapped candidate. The adapter
keeps the validated measurements in memory only and exposes just the
declared prerequisites to each comparison. A group becomes available to
dependents only after leaving its checked capture scope normally.

#### Private site integration

The independently reviewed `site.py` exposes
`build_authorities(bundle, *, group)`. Construction must be free of I/O
and return only the following functions. Site code is privileged. It must
use the actual owner APIs with their existing application identities and
reservations. Never import mutable user code as root. Never synthesize
evidence from the public inventory, a previous run or the expected pins.

- `hold_admission(pins, deadline)` returns a context manager. Its witness
  implements the admission recheck above and
  `assembled_measurement(outputs, result, deadline)`. Outputs map each
  member to its restored part names and final absolute assembly paths.
  The site must check the actual mapped files, ownership, permissions,
  metadata and application invariants. Only boot-root may map to firmware.
- `capture_scope(pins, directory, held, deadline)` returns a context manager
  bound to the group admission pins plus the exact attempt digest. Its
  witness must return the same pins and fresh `capture_scope_held` evidence
  from `recheck()`. It must hold the required reservations while captures
  and isolated restore checks run. The owner must distinguish compatible
  live snapshots from stores requiring quiescence.
- The capture witness supplies
  `capture_restore(binding, captured, restored, deadline, proof)` for each
  non-native resource other than the Codex SQLite sets. Respect the
  monotonic deadline and recheck the supplied proof throughout. Produce new
  private artifacts at both destinations using the approved owner method.
  Return exactly `group`, `resource`, `attempt_sha256`, `binding_sha256`,
  `owner_evidence_sha256` and `checks`. The latter contains affirmative
  capture and isolated-restore results and the exact additional checks in
  `Group.capture` for CSMS, PostgreSQL or Kindle. The supervisor hashes
  both outputs independently. A receipt alone cannot seal a group.
- `source_measurement(deadline)` returns a fresh normalized projection
  at the **captured** consistency point. For compatible concurrent writers
  this must come from the actual snapshot boundary. A later live read may
  have advanced. `restore_measurement(restored, prior, deadline)` must
  derive the same projection independently by exercising the isolated
  restored data and declared dependencies without external delivery.
  `assembled_measurement` applies the same contract to the final outputs.
- Only groups with a reviewed system plan supply the additional
  `reconcile(pins, directory, deadline)` context manager with a fresh
  restoration witness. Their capture witness must also implement
  `restoration_recheck(pins)` independently of workload admission. The
  installed dispatcher verifies the full compensation pins and flags.
  Failed admission must never prevent authorized service restoration.

#### Required measurements

The exact private shapes and checks live in the nine group profiles.
Use canonical lowercase SHA-256 values for content commitments and
opaque IDs, with unique keys checked **before** building any dictionary.
Reject duplicate records, unknown or ambiguous application states and
incomplete inventories. Commitments must cover the full selected state,
including payload identity, without exposing private values in logs.

| Group | Independent measurements and rejection criteria |
| --- | --- |
| System | Exact boot, identity and peripheral selector coverage plus ownership and permission evidence. |
| Developer | Every worktree including dirty state, both Codex sets, associated sessions and durable task state. Only pending tasks may be resumed. |
| Remote | Both ledgers, registration and deployment receipts. Reject uncertain, running, terminal or duplicate resume entries. |
| Charging | Actual CSMS store and schema fence with charging available, source high-watermarks, logical databases, globals, roles, extensions and compatible isolated restore. |
| Reports | Restored warehouse, authentication and events. Committed cursors cannot exceed recovered CSMS heads. Deduplicated replay must reach every required head. |
| Artifacts | Required references must match verified retained blobs exactly. Bind the reviewed disposition of excluded blobs to the desktop owner evidence. |
| Mail | Verified index and exact partition of expected deliveries into pending or completed with matching payloads. |
| Arthexis | Both selected instances and their referenced payload hashes, including shared references. |
| Kindle | Authenticate the producer receipt independently, match the exact inbox and reject unfinished uploads. Verify trigger, registry, Tome and delivery state. |

The disposable integration test runs the selected-stage supervisor with
the real public inventory and dependency graph, synthetic private selectors,
native SQLite and tree restore paths, and fixture site observations.
The site-specific exports, service authorities and measurements still need
separate installed acceptance. No P2 completion or boot approval follows.

### P1.3.5 — Private selection and dispatch review

Use `scripts/compose-recovery-dispatch.py` from an independently reviewed
source checkout. It prepares a schema 2 draft for the nine bundled adapters.
It does not load the provider or site, open selected resources, inspect
devices, collect credentials, reserve a slot, create units or install policy.
The tool is outside the inactive runtime package. Keep all private inputs and
outputs off Git and outside installed configuration directories.

1. Obtain the public source commitments from the exact reviewed checkout.

       python3 -I -B scripts/compose-recovery-dispatch.py --source-pins

   This reports the inventory and graph, the 30-file runtime manifest, the
   provider and the twelve public component hashes. The overall
   `source_sha256` covers this object before adding the overall digest.
   Compare these values with independent source and deployment evidence.
   No private site component is read or inferred.

2. Have the authorized owners provide the following four files in one
   existing, canonical, absolute, owner-controlled 0700 review directory.
   Each file must be a regular single-link 0600 file of the same owner,
   at most 1 MiB. Use the same effective account for offline review.

   - `selection.json` is the protected result of the
     [selection handoff](selected-resource-inventory.md). All 23 resources
     need exact owner-source bindings. Historical roots are insufficient.
   - `approval.json` is the owner's independent selected-stage approval.
     It contains schema version 1, box ID, the canonical selection digest,
     inventory review digest, resource rows with binding and owner evidence
     digests, and group rows with owner restore evidence digests. Use
     `recovery-selected-stage._review` for the exact fields. Document and
     resolve outstanding obligations independently before signing off.
   - `policy.json` is an explicitly selected operational recovery policy.
     Its bytes are preserved. The reviewer never enables a disabled policy.
     Use independent media, America/Monterrey and a single same-day window.
   - `review.json` binds the exact file bytes, public sources and remaining
     owner decisions as described below. Obtain its raw SHA-256 through an
     independently authenticated review. Computing a digest locally cannot
     establish the reviewer's identity or authorization.

3. Check the complete inputs without writing a draft.

       python3 -I -B scripts/compose-recovery-dispatch.py \
         --directory /private/review --review-sha256 "$REVIEW_SHA256"

   Only an explicit `--write-draft` on the same command publishes a new
   `dispatch.draft.json` in that directory. Publication rechecks the
   metadata and parent identity and refuses to replace an existing entry.
   The redacted receipt gives counts and the hash of the exact prospective
   dispatch bytes. Reject changed bytes. The draft itself is sensitive.
   Do not install or schedule it without a separate operational review.

#### Review document

All fields are required. No implicit selectors, service plans or credentials
are supplied. The positive test in `tests/test_recovery_dispatch_composer.py`
builds synthetic examples using disposable data.

| Field | Required private input |
| --- | --- |
| `schema_version`, `box_id` | Integer 1 and `gway-001` |
| `inputs` | Exactly `selection`, `approval`, `policy`, each the lowercase SHA-256 of that file's raw bytes |
| `source_sha256`, `site_sha256` | Public source commitment above and separately approved exact private site source hash |
| `paths` | Canonical disjoint absolute `state`, `workspace`, `base_root`, `base_firmware` outside selected resources, prior mount and opportunity state |
| `owner_import_paths`, `system_reviews` | Selected account's reviewed import paths and exact system plans. An explicit empty object requires independently verified safe capture without pauses. |
| `enrollment`, `custody` | Reviewed device enrollment and complete P1.3.3 custody review, including the matching runtime manifest digest |
| `base` | Independent base manifests for `root` and `firmware`, each with `sha256`, `bytes`, `entries` from the approved prepared base |
| `allocation_units` | Measured allocation sizes in bytes for `staging`, `root` and `firmware` |
| `mappings` | Complete assembly mappings with `group`, `resource`, `source`, `volume`, `destination`. Only boot-root may map to firmware. |
| `run` | Explicit `mode`, `scheduled_date`, `estimated_seconds`, `capture_seconds`, `selected_user`, `target_reserve_bytes`, `target_reserve_inodes`, `budget` with all resource projections, and `prior_generation_sha256`. Manual mode additionally requires `request_id`. |

For scheduled mode the opportunity identity is derived using the existing
one-shot launch guard at the reviewed future opening. A missed start rejects.
Manual mode requires a unique 32-character lowercase hexadecimal request ID
and enough remaining time. Live admission always rechecks the clock.
Nested dispatch digests use the coordinator's canonical JSON with trailing
newline, except for the existing media and runtime manifest encodings.
The outer file commitments always cover raw bytes.

The offline capacity check rejects impossible staging budgets and nominal
partition sizes. Actual free blocks, inodes, current owner identity, payload
coverage, producer authenticity and the independent prior still require live
verification. A valid draft authorizes no node or media action.

### P1.4 — Assemble private owner code for review

The offline site composer joins nine independently reviewed owner factories
into a single private Python source draft compatible with the installed
schema 2 loader. Use it before preparing the dispatch draft. The existing
single-file site interface remains available. Neither path supplies default
application identities or authority.

Use a separate 0700 directory outside Git, the selected inputs and installed
locations. Provide regular 0600 single-link files owned by the reviewing
account. No private implementation or credentials belong in this repository.

- Provide exactly one required input named `owner-<group-id>.py` per
  group in the public inventory. Use UTF-8, LF and a final newline. The
  first line must be `def build_authorities(bundle, *, group):`.
- In that function define plain local functions for admission (two
  arguments), capture (four) and, only for the reviewed system groups,
  independent reconciliation (three). Use ordinary positional arguments,
  without decorators, defaults or annotations. Imports and context manager
  construction belong inside the callbacks. Finish with a literal dictionary
  mapping `hold_admission`, `capture_scope` and, where required, `reconcile`
  to the local functions. Use the private site integration contract above.
  Each source file is limited to 256 KiB and the aggregate to 1 MiB.
- Provide an independently authenticated `site-review.json` with exactly
  the fields below. Obtain its raw SHA-256 separately. Refuse an unexpected
  source, owner, change of scope or unreviewed service plan.

| Field | Value |
| --- | --- |
| `schema_version`, `box_id` | Integer 1 and `gway-001` |
| `source_sha256` | Public commitment from the dispatch composer's `--source-pins` |
| `groups` | All nine group IDs mapped to the SHA-256 of the exact owner file bytes |
| `policy_sha256` | SHA-256 of the exact approved policy bytes |
| `selection_sha256`, `approval_sha256`, `system_reviews_sha256` | Coordinator digests of the corresponding JSON values, sorted ASCII JSON with default separators and a final newline |
| `system_groups` | Exact list of keys of the system reviews object, limited to Reports and Kindle |

Check the prospective source without importing it or writing files.

    python3 -I -B scripts/compose-recovery-site.py \
      --directory /private/site-review --review-sha256 "$SITE_REVIEW_SHA256"

Only the explicit option `--write-draft` publishes a new `site.draft.py`
in that directory. It rechecks inputs and directory identity before
exclusive publication. Independently inspect the result and compare its
raw digest to the receipt before supplying the approved `site_sha256` to
the private dispatch review. The generated entry point checks the reviewed
source components, inventory, dependencies, policy binding, selection,
approvals and system plans before selecting a group.

Static validation and compilation do not prove application behavior.
All fragments share the same privileged interpreter when installed.
Only trusted owner code may enter this process. Independently exercise
each real owner scope, compensation and replay contract under the approved
site boundary. No installation, authentication, reservation, service action,
device access or operational acceptance occurs during composition.

## Live capture review for #142 and arthexis/gway-remote#1250

The operator reports the historical broker work is no longer running.
This is operational context only. Keep the original outcomes unchanged.
The proposal has no per-request exceptions, retirement operation, history
scan or change to the installed admission decision.

The unit of consistency is a restored group plus its declared dependencies.
Both modes call run-installed. Manual and scheduled opportunities retain
their own authorizations, slot rules, time and pressure limits. After
authentication and per-attempt derivation, capture_requirements projects
the reviewed bindings, owner methods, dependencies and base filters for
review only. It is exercised off-node and cannot authorize capture.

* The local-system-v1 base includes root and boot firmware outside the
  exact filters. It can contain public launchers, provider registrations,
  checkouts, release pointers, package state, queues and durable journals.
  A checksum pass cannot establish that an interrupted multi-file publish
  is coherent. Keep package and incompatible deployment exclusion through
  verification of the base and any coupled overlays. Reconcile current
  pointer/manifest, prepared replacements and unresolved journal effects
  under the owning authority. An unidentified writer or ambiguous handoff
  affecting this set defers. No new omissions are proposed.
* Base SQLite discovery requires a stable family for its bounded RAM shadow.
  Use native owner backup and standalone restore for compatible live WAL
  writers. Keep schema handoffs excluded, validate coupled cursors and
  referenced data together, and reject changing ordinary mutable sets.
* Hold each group through its capture and restored dependency invariant,
  hash again before thaw, restore only originally active approved units,
  then rehash and bind successful reconciliation before group completion.
  A group seal alone cannot release a shared cross-group obligation.
  Direct Git reads the source during candidate transfer. Its worktree,
  index, companion and hook protection must survive that final verification.
* The target must still pass independent enrollment, prior-generation,
  erase authorization where applicable, capacity, mounted identity,
  checksums and offline verification. Physical boot is manual. Candidate
  success neither enables scheduling nor certifies a boot or last-good.

### Minimum production dependency

Remote's current owner_scope_fixture calls maintenance_scope_status for
the entire reservation. That boolean cannot distinguish a present
publication conflict from an unresolved historical outcome. Before any
switch, the original authority must bind the actual incompatible operations
to this selection and the base, block new and queued conflicting transitions,
and recheck current ownership, activity and outstanding durable effects
through the last dependent seal. Retain the current guard until that proof
exists. Absence of a lock holder alone does not establish it. Unknown
incompatible state must defer. No blanket service stop is needed.

### Offline verification

Run python3 -B -m unittest discover -s tests -p test_live_capture.py.
The owner-boundary-offline job also runs both modes with the pinned
Remote/AgentOps contexts and a real disposable operator lock. It checks
competing writer exclusion while the native gate is held. All installed
selectors, manager observations, pressure, rsync transport, mounts and
filesystem checks are fixtures. Real SQLite WAL data is recovered from
the isolated candidate. Unit restoration after interruption and direct
Git transfer are separately covered in test_recovery_installed.py and
test_direct_git.py. None of these results establishes live coverage.
