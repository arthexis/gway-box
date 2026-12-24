# Reconcile 001's reviewed selection for the next generation (#98)

The 22-resource private review is valuable evidence, but is not an approval
for the expanded 23-resource inventory. Use it to avoid re-enumerating the
entire node from scratch. The new `remote-fault-history` binding is a
historical candidate only, not an assertion that its path or owner is ready.
All old selectors remain intact; a changed owner, scope, dependency graph,
additional resource or wrong predecessor pin requires a fresh explicit design
review rather than automatic migration. Approvals, owner leases, private
site code, observations, capacity and timer/target reviews are never carried
forward by this utility.

## Structural reconciliation (no live node access)

Run the new check from the reviewed Box revision, using the exact prior public
inventory and the independently retained digest of the old private selection:

```sh
python3 -B scripts/reconcile-recovery-selection.py \
  --previous-inventory /private/previous-inventory.json \
  --prior-selection /private/selection-v21.json \
  --prior-selection-sha256 PREVIOUS_CANONICAL_SELECTION_SHA256
```

Only when the check succeeds, use `--output /private/next-selection.draft.json`
to write a *new* private draft (mode 0600 in an existing private parent). Never
overwrite the prior review. The check returns counts and digests only; keep
all private selectors, receipts, and exact device identities on the owner
system. No repository commit should contain private material.

## Owner review on 001 (not a backup)

1. Rerun the existing bounded `observe-recovery-selection.py` installed-root
   metadata observation with the exact new draft and current inventory/graph,
   then route its receipt via `review-recovery-observation.py`. Resolve missing,
   inaccessible, ambiguous and unclassified selectors; do not adopt historical
   paths as live proof. Metadata observation does not read live DB contents.
2. Obtain exact owner-reviewed selectors for the new fault SQLite resource.
   Reconcile both Codex homes: compare their enumerated `.db`, `.sqlite` and
   `.sqlite3` candidates and explicit exclusions with the reviewed set. Include
   the previously missed development DB where installed. Preserve session
   history and meaningful owner evidence. The new schema-2 dispatch requires
   each standalone SQLite path to be in the baseline and restored at its exact
   destination; owner-scoped snapshot/isolated restore must prove integrity.
3. Reconcile all nine owner groups and fresh reservations; preserve previous
   comparison and isolated restoration evidence as evidence only, not an
   authorization. Recreate the owner approvals, source/site/runtime pins and
   projected staging bounds for all 23 resources. Record source allocation and
   conservative capture/restore/temporary peak bytes and inodes; verify them
   against the actual staging filesystem and load/pressure gates. A previous
   measured staging margin is not proof of current capacity.
4. Capture a fresh request-bound audit baseline with the current source identity
   and review explicit exclusions. Retain historical journal faults until
   independent reconciliation verifies coverage. Compose the new private site
   and schema-2 dispatch in check-only mode; reconcile all blockers before any
   installation or activation. Validate the future timer occurrence separately.

Acceptance is a private reviewed report with 23/23 resources, paths and owner
coverage, measured capacity, and explicit unknown/failure reasons; no claim
of active admission, physical boot or backup completion. Preparing a draft
never starts a backup, changes the timer, purges files, touches the protected
original SD or writes a destination card.
