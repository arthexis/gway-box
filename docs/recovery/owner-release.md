# P2.3 offline release review

Build in a disposable trusted workspace. Review the source revision and
supply the independently approved SHA-256 of each source file. Use Box
`owners/components/group-system-rebuild.py` for the baseline and the Remote
repository's `recovery/group-remote-continuation.py` and
`recovery/group-artifact-recovery.py` for the two Remote groups.

```sh
mkdir -m 700 "$stage/providers"
python3 -B scripts/recovery_release.py "$source" --source-sha256 "$pin" \
  --capacity "$reviewed_bounds" --providers "$stage/providers"
```

Repeat the Python command per group. Bounds use the six positive capture
and restore and nonnegative temporary fields in provider-contract-v1.md.
The command writes an opaque package and v1 manifest exclusively. Discard
the staging directory on failure. Review its reported catalog candidates
independently before signing a release. Run the P2.2 preview against a
separately approved inventory and compare coverage against the active role.

The static declaration comparison covers group ID, resource ownership,
methods and dependencies. It cannot establish semantic equivalence or
authorize execution. Never import these staged packages in discovery.
Keep existing installed profiles and private reservation checks until the
owner capture and replay implementation passes operational acceptance.

## P2.4 installed adapter

The eight external components in owners/components match the source revisions
and hashes in owner-sources.json. System recovery remains native to Box.
Update the lock and components together after review. The Box installed
adapter additionally requires the explicit native `remote-fault-history`
SQLite resource under the same held Remote group when the reviewed inventory
contains it. Its resource approval, snapshot/restore, and final payload hash
are independent of the legacy job projection. The older v1 opaque Remote
provider does not claim this new resource; do not treat that older manifest
as coverage of the expanded inventory. Dispatch still checks
the approved closure before compilation. No discovered package is imported.

Each application capture lease must implement the context manager
`restore_inputs(restored, deadline)`. Keep the reservation and all input
streams open until exit. Use independently reviewed producer evidence and
the isolated restore only. Do not open production databases or resume tasks.
Provide exactly these fields per group:

- developer-continuation uses selected session digests and streams as
  `selected` and `streams`.
- remote-continuation uses records under `remote-jobs` and `executor-jobs`.
- charging-recovery uses `exports` of (source ID, recovered head, pages).
- reports-replay uses an empty mapping. Box checks the single restored
  warehouse against the sealed CSMS witnesses. Schema differences defer.
- artifact-recovery and arthexis-recovery use `payloads` of (ID, stream).
- mail-replay uses `reviewed_holds` against the single restored receipt DB.
- kindle-replay uses `entries`, `producer_receipt` and `producer_inbox`.

These checks supplement the existing normalized projections, independent
admission proofs and assembly checks. A missing site, lease, input or
approval blocks live use. Disposable tests do not establish operational
acceptance. Keep private site code and dispatch separate from this release.

### Client-only and direct-candidate admission

The root guard re-reads the exact reviewed private policy and checks the live
PostgreSQL package/filesystem role. Retained regular `conf.d` fragments are
not an installed server or cluster; unknown or complete cluster configuration,
live data and server binaries remain ineligible. CSMS independently commits
its consumer inventory and verifies the isolated export/replay. For reviewed
dispositions, the held system-site admission exposes
`verify_dispositions(rows, deadline)`: the receipt binds the request ID,
policy digest and disposition-list digest, and lists every exact row with
`owner_verified: true` after independently checking its evidence and live
scope. Missing, stale, or incomplete evidence defers; a policy hash by itself
never certifies exclusion.

For direct Git, the coordinator holds the actual Remote/AgentOps and operator
deployment lease continuously from before the first source seal until after
candidate verification, rather than requiring a root Boolean or releasing
between staging and transfer. The root checks the original assembly and then
only the exact writable custody pair, supplies the verified candidate root to
the site projection, and rejects mismatched or repeated verification. The
private site must independently measure the real target, including the Git
portable seals and all other owner invariants.

### Single-use private base assembly

The authenticated v2 assembly plan may opt into `base_transfer: single-use-private-v1`. Default behavior remains the independent base copy. The opt-in requires a canonical, private, owner-controlled `base-once-*` directory containing exactly the reviewed `root` and `firmware` trees, separate from the recovery workspace but on the same filesystem. The coordinator verifies this binding and counts free staging space after the base is allocated; only the redundant additional base copy is removed from the staging projection. Target capacity, native SQLite/Git owner evidence and reserve checks remain mandatory.

After checking the exact base manifest and every overlay destination, assembly records a durable handoff intent and atomically moves the entire private pair with no-replace semantics. It verifies the moved base manifest, independently copies and verifies the selected restores, then remeasures the actual base projection outside the authenticated overlay paths. The plan-bound handoff receipt is included in the assembly receipt. A failed or uncertain handoff is not reusable; preserve the attempt for reconciliation, do not infer that the original private base is available or replay it. This never moves the live source root, mounts the candidate early, or skips the final candidate verification. The bounded two-million-entry limit covers the measured 001 full-system tree.

### Reviewed shared pre-push hook

The direct Git layout may explicitly bind `shared_pre_push` with the exact selected account's `.config/git/arthexis/pre-push` path, optional historical SHA-256 of its ordinary executable file, and sorted unique worktree selector IDs. Only those worktrees may contain the exact `.git/hooks/pre-push` symlink with that target; no other Git metadata symlink, nested repository, lock or promisor exception is introduced. No hook is executed. The file must retain reviewed owner, mode 0755, single inode link and exact bytes from this transfer, with descriptor-relative no-follow validation on source, sealed base, assembled tree and actual candidate root. The portable Git seal retains the link text, not host-resolved target content. Missing member links, changed payloads, cross-root symlinks or an excluded hook fail closed. Separate Git exception grants authorize preserving root ownership or detaching hardlinks. For each source and restored tree, hash the canonical JSON of each [path, kind, uid, gid, mode, file link count or null]. Hash the canonical JSON of ["git-exception-scope-v1", sorted list of those digests] to approve the metadata scope independently of payload updates. Existing opaque exception grants still authorize only their original exceptions. A mismatch cannot establish which ownership or link exceptions were granted. The portable seal covers the current payload in either case.

### Explicit archival Kindle disposition

The authenticated `kindle-state` selection may opt into
`"kindle_disposition": "archive-only-v1"` for a particular backup.
It preserves exact selected files and directory trees including partial or
conflicting uploads, numeric ownership, permissions and content. It is **not**
a certification of past producer completion or USB delivery and does not
authorize replay. Without this field, all normal producer receipt,
upload-completion and replay checks remain mandatory.

An archive-only selection requires exact owner-source selectors, no Kindle
system-quiescence plan, a separately pinned site owner that explicitly
implements `kindle_archive_v1`, and repeated `archive_boundary_recheck`
checks at admission and capture for the actual stable, inactive importer
and producer boundary. The owner must independently attest the completed
capture/isolated restore through `verify_archive_snapshot`. No service is
started or stopped by this alternate capture.

Before assembly can be admitted, and again on any direct candidate,
the inactive image must contain persistent masks for all four Kindle import
units (service, legacy service, timer, path); the pinned site independently
verifies original unit configuration preservation and absence of automatic
import routes via `verify_archive_installation`. Apply masks only to the
staged image, never the live source. Keep the original unit configuration
and any enabled-state evidence in the archive. Re-enabling the importer
later requires a separate reviewed action. The archive projection explicitly
records `replay_certified: false` and `producer_completion_attested: false`.
