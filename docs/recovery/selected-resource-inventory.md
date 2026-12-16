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
