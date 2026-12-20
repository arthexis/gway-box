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
