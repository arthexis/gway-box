# Retiring absent SQLite families and data directories

For a private v3 system proposal, use `gway-box profile update --retire-absent RESOURCE -M -j`. Repeat the option for each decommissioned resource. Inspect the diff and retained count, then repeat with `--apply SHA256` using the exact preview digest instead of `-M`. This edits the inert proposal only. It never starts a backup, authorizes a medium or creates a fleet profile.

The operation requires the original private selection. It keeps the original inventory and dependency pins, all unrelated bindings and recovery constraints. Retired selectors stay private for absence checks. They have no destination and no native capture. Ordinary refresh still preserves temporarily missing selections. Existing fleet profiles use their declared choices instead.

Only native SQLite selectors and plain data directories (historical media or in-place system data) qualify. A directory must be absent, even an empty directory counts as present. Box never creates the retired path. Database sidecar checks apply only to SQLite selectors.

A present database, a sidecar, a symlink, a missing decision, an incompatible profile or a changed proposal blocks publication. If the resource returns, reconcile the profile before archiving. An existing execution pin cannot be reused. Regenerate and review the proposal when the inventory or deployment changes.
