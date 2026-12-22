# Selected resource inventory — P2 source-only

The proposed [gway-001 resource inventory](gway-001.resources.json) translates
the observed P0 inventory and resource-scoped P1/P2 decision into explicit
required capture scopes and review groups. It is an initial candidate, not
a complete enumeration of current node state or proof of a shared transaction.
Owner labels are proposed review responsibilities, not new permissions or locks.
A group is a restore-review obligation, not an authorization to stop services.
The scopes are descriptive, not executable path selectors or rsync includes.

Validate the contract offline:

    python3 -B scripts/recovery-inventory.py docs/recovery/gway-001.resources.json

Every required scope must belong to exactly one review group. Missing,
duplicate, unknown or unsupported scopes reject. Groups can still depend on
other groups; actual cross-group restore order, precise resource selection,
owner-defined evidence and replay invariants must be reviewed separately.
SQLite discovery scopes include all required discovered DBs plus related
files; the historical 21 candidates are not a completeness guarantee.
The PostgreSQL and CSMS group does not assert that CSMS uses PostgreSQL;
the owner must establish actual consumers and dependencies. No raw live DB
copy is a valid database capture. The validator reads only the supplied
source document and never admits work, accesses live state, executes an
adapter or updates last-good. It intentionally reports inventory_complete,
restore_verified and backup_admitted false. Optional data and scoped
exclusions remain governed by the existing reviewed backup policy.
Production changes and P5 require separate authorization.

## Candidate selection bindings

`gway-001.selection.json` is a companion to the 22-scope inventory and nine
restore groups. It binds the canonical JSON SHA-256 of both exact documents
and records one review entry for each required resource, including unresolved
ones. Historical observed SQLite paths and enumeration roots are candidates,
never actual installed-path or active-instance observations. A repository
parent must be enumerated as individual worktrees rather than captured as one
Git resource; discovery roots must be enumerated rather than interpreted as
raw database trees.

Validate offline:

    python3 -B scripts/recovery-selection.py \
      docs/recovery/gway-001.resources.json \
      docs/recovery/gway-001.dependencies.json \
      docs/recovery/gway-001.selection.json

The public source plan provides 11 explicit historical path candidates, with
12 resources still requiring concrete selection. Private owner selectors,
including private paths for Kindle, stay in protected owner artifacts rather
than public source. A private selection can bind an exact owner source
revision; that is provenance, not authorization. Every candidate retains an
explicit unresolved obligation. Required scopes, owners and methods cannot
be substituted or omitted; unknown fields, duplicate or overlapping selectors,
volatile/device paths, traversal and wildcard-like selectors reject.

Recovery bundles can optionally include this plan as an authenticated
`metadata` artifact at `recovery/selection.json`. The existing
`backup verify-contract` checks exact selection/graph/inventory binding when
present and outputs only counts. A wrong role, malformed binding or incomplete
set rejects; older bundles without selection remain valid and explicitly
report `candidate_selection_verified: false`. That flag is not proof of
installed inventory completion or permission to access any path. No live
discovery, credentials, scheduling, service actions or production media
are involved. Owner-specific replay, consistency and physical acceptance
remain separate.

## Bounded metadata observation (P2)

`scripts/observe-recovery-selection.py` validates the exact selection and
its inventory and graph before opening any candidate path. It traverses
descriptor-relative directories without following links, checks each target's
expected metadata type and effective-account access hint, and distinguishes
missing, inaccessible, changed, wrong-type and other uncertain observations.
It will not cross a different device; same-device bind mounts are not proven
absent. No regular resource file is opened, no SQLite connection or Git
operation occurs, and no actual file contents, path names, user IDs or
device/inode identifiers are output. It does not read service credentials,
touch media, or administer systemd.

The repository-parent selector counts direct child Git-directory or Git-file
markers (not valid repositories or HEADs); discovery roots count database-like
and sidecar-like filenames without reading headers, schemas, or histories.
For exact `owner-source` bindings, a `sqlite-discovery` resource may instead
specify a nonempty list of concrete `sqlite` selectors and a `git-worktree`
resource may instead specify a nonempty list of concrete `git-worktree`
selectors. Do not mix roots and exact members. Exact worktree metadata checks
require a regular-file or directory `.git` marker without reading or following
it; neither a marker nor a database filename proves a valid repository or
database. The owner still must establish complete scope and coupled invariants.

Metadata traversal is bounded by entries/depth and a cooperative time limit;
symlinks, inaccessible/special entries, other devices, detected changes and
exhausted bounds are reported as incomplete, never treated as an exclusion or
successful owner discovery. These are per-selector observations, not a
coherent all-resource snapshot. Directory traversal can affect access times.
Exact-path metadata checks run before enumeration. The remaining **global**
entry and time budget is divided among the remaining enumeration selectors,
rounding entry shares up; unused capacity passes to subsequent selectors.
No root can consume another root's reserved share. A budget smaller than the
number of roots cannot guarantee positive entry allocation to every root,
and kernel calls can still overrun a cooperative deadline. The total entry
budget is never increased per root. Output remains in original plan order.

For an independently authorized read-only observation on the enrolled node
as its unprivileged owner account, pass the exact trusted plan documents and
explicitly select installed filesystem metadata:

    python3 -B scripts/observe-recovery-selection.py \
      docs/recovery/gway-001.resources.json \
      docs/recovery/gway-001.dependencies.json \
      docs/recovery/gway-001.selection.json \
      --root / --installed-metadata-only --timeout 20 --max-entries 2000

A disposable fixture instead supplies an absolute private local root and
omits the installed flag. The observation emits only resource/selector IDs,
status and bounded counts, timestamps and selection/inventory/graph digests.
Current installed identity, completeness, active users/consumers, capture
authorization and restoration remain unverified even when all selectors are
present. An operator/owner must independently attest identity and bind exact
active resources and permissions before a recovery capture. Missing or
ambiguous observations require owner reconciliation, not privilege expansion,
mounting a different filesystem, automatic omission, or write effects.

## Owner review queue from a candidate observation

The observer's JSON can be reviewed offline against the **exact same** three
trusted inputs:

    python3 -B scripts/review-recovery-observation.py \
      docs/recovery/gway-001.resources.json \
      docs/recovery/gway-001.dependencies.json \
      docs/recovery/gway-001.selection.json observation.json

The review validates the complete observation schema, exact digests, one
matching result per resource and selector, bounded enumeration shape, fixed
status vocabulary, counts and false authority/completion flags. It rejects
missing, duplicated, substituted, invented or overclaimed results rather than
constructing a review from incomplete evidence. It does not open resource
paths, infer actual installed identity, or authorize another observation.
Even a structurally valid observation from an installed-root scope is not an
authenticated observation or a proof of installed state. The output binds the
exact canonical observation digest and separates:

- resources requiring a candidate selector;
- candidates requiring reconciliation (including partial enumeration);
- present metadata requiring owner review of the actual selected resource.

Each existing recovery group is listed in dependency order with resource IDs,
owner and method, counts and explicit unresolved flags. No paths, raw
observation text, database names or private payloads are exported. Every group
remains unresolved, even when its candidate metadata is present. This is a
read-only review queue rather than a new authority, approval store, capture
contract or attestation format. An owner must still independently bind the
actual required resources and verified restore/replay contract.

## Private owner-selected candidate handoffs

Do not put installed protected selectors in Git or copy private owner data
into the public baseline. An independently reviewed owner can prepare a
source-pinned candidate amendment in a private mode-0700 directory. For
example, this is a synthetic handoff (replace the example digest/revision
with the exact reviewed values):

    {
      "schema_version": 1,
      "box_id": "gway-001",
      "base_selection_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "owner": "gway-agent-ops",
      "repository": "fixture/owner",
      "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "changes": [{
        "resource": "codex-primary",
        "selectors": [
          {"id": "ledger", "kind": "sqlite", "path": "/private/fixture/ledger.db"},
          {"id": "history", "kind": "sqlite", "path": "/private/fixture/history.db"}
        ],
        "reason": "Owner-reviewed explicit candidates; complete source and replay evidence still required."
      }]
    }

Compose one or more private mode-0600 handoff files against the **unchanged**
baseline digest using canonical absolute private paths:

    python3 -B scripts/compose-recovery-selection.py \
      docs/recovery/gway-001.resources.json \
      docs/recovery/gway-001.dependencies.json \
      docs/recovery/gway-001.selection.json \
      --handoff /private/review/agent.json \
      --handoff /private/review/kindle.json \
      --output /private/review/selection.json

The output is a new protected selection document, not a modified public
baseline. The composer rejects stale or foreign-owner amendments, exact
source revision omissions, duplicate amendments, empty required resources,
overlap, unsafe selector types/paths and unexpected fields. It retains all
original unresolved obligations and records the private reason for each
replacement; the receipt emits counts/digests only. Handoffs must be private
regular single-link files and output publication is exclusive. The composer
does **not** establish the origin/authenticity of a supplied handoff, resolve
any installed path, grant access, or mark an owner replay invariant verified.
An authenticated and authorized owner must independently approve the actual
private material, and any subsequent observation must use the exact composed
selection digest. Previous observations remain evidence for the old plan
only, not the newly selected members.

See [owner reconciliation](owner-reconciliation.md) for source-reviewed
constraints and the remaining installed decisions.

### Kindle data inside an exact worktree

Pin both owner selections. Select the canonical standalone `kindle-postbox`
Git worktree individually. Give its direct `state` and `devices` directories
together to `kindle-state`, alongside the inbox and public library. Keep
the registry, backups, original Tome input and protected configuration under
owner review. Never use a symlink alias or the repository enumeration root.
Both scans skip only the paired directories. Restore the worktree by selector
ID at its original root-relative location before mapping the two Kindle
outputs named `state` and `devices` there. The base must omit the worktree.
All other outputs remain disjoint. Verify both subtrees independently and
verify the whole assembled card before release. Rebuild all selection,
dependency, approval and dispatch pins after changing the inventory.

### Linked Git checkouts

The default standalone capture still rejects linked metadata. For an owner-reviewed
set, include `"git_layout":{"inactive":[]}` in the private `worktrees` amendment
alongside its exact selectors. The limit is 512 checkout roots for this mode,
within the existing 1,000-selector total. Select each common checkout once
and every live linked checkout separately. Map each selector ID to its original
root-relative location. Git administrative paths are preserved verbatim.
Do not run Git in private staging. Absolute pointers there can still name
the live source. Test with original sources unavailable in isolation.

Capture holds the developer reservation across the set. It restores each tree
privately, then compares a fresh full source scan to each pinned receipt. Allow
capacity and time for the extra pass. Only reciprocal absolute gitfiles with
a normal common directory and complete selected object-store chains are
supported. Shallow boundaries are retained. Relative alternates, cycles,
submodules, active locks, partial clone packs and external dependencies defer.
Owner checks must still establish repository integrity, including object
availability and usable local changes. Metadata alone cannot prove this.

Never prune a registration automatically. For each separately reviewed missing
checkout, the owner may pin the SHA-256 of the canonical JSON array
`[absolute_admin_directory, absolute_missing_gitfile]` (same encoding as the
selection digest) in `inactive`. The marker must still be absent under
no-follow inspection. The registration and its local metadata remain in the
common checkout. A changed pointer, live marker, unused pin or unselected live
checkout prevents acceptance. A temporary checkout must first be reconciled
by its owner at a durable location. Never add a temporary directory to the
include policy or mark a live checkout missing. Refresh the selection, layout,
approval, mappings and capacity review together after changes.

The opt-in set uses descriptor-relative streaming into new private captured
and restored directories. Compare both portable projections and re-scan
source identities after the final checkout. The stage seal hashes entries
incrementally in deterministic traversal order. Limits per grouped scan
are 1,000,000 entries, 128 GiB and 10,000 hardlink groups. The Git
administrative subset retained for pointer checks is bounded at 8 MiB.
The same-owner, no external hardlinks and approved xattr restrictions
still apply. Standalone capture limits are unchanged.

### Git companion entries and the local account

An explicit worktrees set may include additional, disjoint top-level
selectors alongside at least one git-worktree. Use git-note for a single
regular file up to 1 MiB, git-bundles for a flat directory of bundle files,
git-bare for a self-contained bare repository and git-container for a
directory containing one independent checkout. These types preserve their
original absolute destinations. They cannot replace the reciprocal link
checks on regular worktrees. Alternate stores and linked worktrees in
companion repositories defer. Recovery never runs Git on captured data.
Byte equality alone cannot establish the semantic integrity of a bundle.

The optional git_layout.owner array contains the reviewed numeric UID and
primary GID. Both must be positive and match the selected local account.
Omission keeps same-owner capture. The root supervisor may preserve that
specific pair only on freshly created private staging entries. Mixed owners,
special modes, external hardlinks and unsupported attributes defer. Recheck
final owner metadata and content during restore and assembly. No in-place
ownership repair is performed. Changes require a new private selection,
approval and runtime commitment.
