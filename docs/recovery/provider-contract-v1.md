# Offline recovery provider API v1

Use `scripts/recovery_providers.py` in owner CI and profile review. This API
does not load code from a package or grant permission to run a backup.
The installed dispatch keeps its existing checks during migration.

## Inputs to preview(profile, observations, catalog, packages)

The caller authenticates the offline release catalog and approved role
independently of the packages. Supply a complete node inventory including
previously managed groups and persistent state. Discovery must reject
unknown inventory sources upstream. A stopped service is insufficient
evidence of absence. Never derive trusted pins from discovered bytes.

- `profile` contains disjoint lists `required` and `optional`, and
  `resources` mapping every group to its exact list of resource IDs.
  Include `system-rebuild` in required. Apps depend on it implicitly.
- `observations` maps every group to three booleans. `installed` records
  installation, `persistent` records local durable state and `previous`
  records prior coverage. An absent optional group must have all three
  false and no discovered package. Reconcile stale state separately.
- `catalog` maps group IDs to trusted `manifest_sha256` and
  `package_sha256` values for the approved release. `packages` maps
  discovered IDs to exact `manifest` and `package` bytes.
- A manifest is a UTF-8 JSON object of at most 1 MiB. The example below
  uses synthetic bounds and the SHA-256 of the single byte x.

```json
{
  "api": 1,
  "id": "reports-replay",
  "package_sha256": "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
  "requires": ["charging-recovery"],
  "resources": {"reports-warehouse": "sqlite"},
  "capacity": {
    "capture_bytes": 4096, "capture_inodes": 1,
    "restore_bytes": 4096, "restore_inodes": 1,
    "temporary_bytes": 0, "temporary_inodes": 0
  }
}
```

Identifiers match `[a-z][a-z0-9-]{0,79}`. Methods are stable-tree,
git-worktree, sqlite, sqlite-discovery, postgres-logical and owner-contract.
Every installed provider claims its entire approved resource set once.
The plan includes dependency order, omissions, pins and provider subtotals
(capture + twice restore + temporary peak). Add base, metadata, allocation
rounding and reserves separately in the installed admission path. A
ValueError must defer the whole plan. Never fall back to fewer providers.

## Owner conformance

Use the executable Example fixture in `tests/test_recovery_providers.py`.
Run `python3 -B -m unittest discover -s tests -p test_recovery_providers.py`.
Call `exercise` with a trusted disposable adapter, resource list and an
independently pinned map of expected restored SHA-256 values. The adapter
discovers IDs, admits, reserves, captures and restores into isolated
storage. Its verify method checks owner-specific coupled invariants before
returning digests. Run again with interrupt=True to reconcile immediately
after capture. Admission, reconciliation and release must return True.
Release runs even on exceptions after reservation. Test process death,
durable restart and actual service recovery separately in each owner repo.

Keep private selectors and identities local. Integrating authenticated
inventory collection, owner implementations, package distribution and
installed execution remains gated on parity with the current recovery path.
