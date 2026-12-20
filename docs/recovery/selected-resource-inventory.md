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

`gway-001.selection.json` is a companion to the 23-scope inventory and nine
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
Metadata traversal is bounded by entries/depth and a cooperative time limit;
symlinks, inaccessible/special entries, other devices, detected changes and
exhausted bounds are reported as incomplete, never treated as an exclusion or
successful owner discovery. These are per-selector observations, not a
coherent all-resource snapshot. Directory traversal can affect access times.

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
