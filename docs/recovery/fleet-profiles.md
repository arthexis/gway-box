# Private node releases (#3, #107)

## Scope

Use the Box source CLI for profile publication and offline rehearsal. No step
here installs a writer or authorizes erasure. The existing 001 writer, its
34-file allowlist, its policy and its installed dispatch remain separate.
The source command reports profile-tools-unavailable in a runtime lacking
the offline tools. Keep the active release and its independent approval
outside the source checkout and the observed system fixture. A Git update must never overwrite them.

Prepare a new private directory (0700, owned by the operator) per version
on the node's durable local filesystem. Use the [provider format](provider-contract-v1.md)
for inventory.json and providers/<id>/{manifest.json,package}. Pin inventory
bytes only after independent validation of the local package catalog. Packages
are data during discovery. Running a package from its own manifest is forbidden.

Use the following command on isolated fixtures. Supply the expected SHA-256
of the exact profile bytes from a separate trusted approval. The observation
is a recorded lsblk JSON fixture in the format specified by recovery-media.py.

    python3 -IB scripts/gway-box.py backup profile RELEASE --publish CANDIDATE \
      --profile-sha256 PIN --system-root FIXTURE --observation DEVICES --mode manual

Omit --publish to reuse the saved profile.json. Scheduled and manual calls
have the same compiler. Publication uses a private file, fsync and a
no-replace hard link within the release. Repeating identical publication is
safe. Stage changes in a separate directory. Select the prior approved pin
and directory to roll back. An interrupted publish can leave a private
temporary file, never a partially written active profile. No timer is enabled.

## Profile v1

The exact fields are version (1), box_id (gway-NNN), purpose, modes,
machine_sha256 (trimmed machine-id bytes), root_partuuid, protected_mounts
(including /), inventory_sha256, enrollment (two-partition Box v1 for this
node), stage (null for planning only, otherwise exact policy_sha256 and
approved_sha256 for the reviewed private selection), exclusions (IDs mapped to excluded or regenerable). Keep all private
values off Git. Purpose is operational-recovery, full-archive or clean-rebuild.
Only operational recovery has a rehearsal path. Neither alternative silently
inherits its restore contract. The synthetic releases in test_recovery_fleet.py
show the complete format without live IDs.

Required providers and optional providers with positive installation evidence
must cover their exact typed resources. An optional absence requires absence
of persistent and prior state. Unknown, ambiguous or orphan state is unverified.
Every dependency must be selected and every claim unique. No implicit app
selection, network inventory, Watchtower, global lock or cross-node fallback.
Exclusions are decisions for the compiler. They cannot safely filter a raw
root copy until the local baseline owner binds them to reviewed paths.
A protected mounted Bastion remains protected even when omitted by a profile.
001 still requires its independent unlock device. A media match authorizes
no writes. The live executor must independently hold source and target,
check holder and mount namespaces, generation protection, real capacity and
window, and validate package authority at the point of use.

The provisioning role only seeds the initial selection. Subsequent changes
belong to the private node release. Include profile.json and inventory.json
in a protected baseline configuration tree with the owner approval pin.
The selected-stage fixture restores both files and verifies their byte
digests before accepting replay. Keep the independent trusted release pin
outside the candidate. Compare the previous selection and re-review drift
rather than adding resources found during a scan.

The baseline owner declares boot/firmware, package and OS configuration,
users and numeric ownership, ACLs, units, networking and durable system state.
Opt in to protected credentials separately. Applications own consistency,
capture, isolated restore and verification for every private resource.
For migration use legacy_selection with the reviewed inventory and graph.
The projection includes provider membership, method claims and graph edges.
Use bind_selection to reject missing dependencies or changed methods.
A trusted caller supplies the authenticated provider pins and native adapters
to execute_profile_stage. It recompiles the local plan before entering the
existing selected stage with the original approvals. The fixture exercises
stable resources, SQLite and an owner callback through isolated replay. Compare compiled claims, graph, exclusions and restore gates before
approving the release. A present service alone cannot authorize private data.
The 001 test projects the real public nine groups and all 23 resources using
synthetic packages. 004 is a minimal *test fixture*, not a field inventory.

## Reuse decision

| Tool | Best fit | Offline Pi and direct-media constraints |
| --- | --- | --- |
| [rsync](https://download.samba.org/pub/rsync/rsync.1), GPL-3.0+ | Direct local ext4 pass with numeric IDs, hard links, ACLs, xattrs and sparse files. Separate FAT pass. | No repository, small staging cost. Checksum rereads cost time. Handle vanished paths and native DBs separately. |
| [Borg](https://borgbackup.readthedocs.io/en/stable/usage/create.html), BSD-3-Clause | Deduplicated encrypted file archives, hard links and metadata. | Budget repository index/cache RAM and SD writes. Need offline ARM64 client, keys, extraction space and boot rebuild. |
| [restic](https://restic.readthedocs.io/en/stable/050_restore.html), BSD-2-Clause | Encrypted content snapshots and selective restore. | Test metadata parity and pack cache costs. Requires separate restore, repo credentials and retention policy. |
| [Kopia](https://kopia.io/docs/features/), Apache-2.0 | Encrypted deduplication and policy snapshots. | Budget cache and maintenance, verify ARM64 restore fidelity. Snapshot mount alone cannot boot a Pi. |
| [raspiBackup clone](https://framps.github.io/raspiBackupDoc/how-to-enable-clone.html) and [restore](https://framps.github.io/raspiBackupDoc/restore-options.html) | Pi-specific rsync delta restore, partition selection, external root and resizing. | A backup then clone needs extra storage. Device plus PARTUUID alone cannot replace Box custody. Review hooks for charger continuity before any adoption. |
| [ReaR](https://relax-and-recover.org/documentation/), GPL-3.0 | Rescue environment and bare-metal layout reconstruction. | Validate board firmware, ARM64 rescue path and networking before adopting. Greater packaging burden than an existing Pi baseline. |

The operator already booted a prior 001 replacement SD. The gap is portable
selection and reproducible recovery across boards. Keep independent UUIDs
and PARTUUIDs for coexisting media, check labels for ambiguity and bind
cmdline and fstab to the actual restored partitions. The two-partition
matcher neither repartitions nor resizes. Defer split boot/root on USB,
SSD or NVMe, selective partition restore and different target layouts until
each boot device can be protected, references rewritten offline and free
space, firmware compatibility and rollback rehearsed together. Never infer
device identity from the source node's USB letter.

Retain rsync and native SQLite online backup and PostgreSQL logical export.
A repository snapshot cannot make a live database coherent or establish
which card may be replaced. Keep previous-generation provenance and the
separate optional read-only comparison of #160. The matrix is a documentation
review, not a benchmark. The new fixture exercises SQLite WAL backup and
isolated restore. Do not claim Borg, restic, Kopia or ReaR field acceptance.
Before adding an archive backend, test a common disposable tree with hard
links, sparse files, symlinks, ACLs and xattrs, encrypted offline restore,
tamper rejection and lost-key behavior. Measure peak RSS, index/cache writes
and cold restore time on the target architecture.

## First field rehearsal after integration

1. Finish the profile-aware installed dispatch and baseline coverage checks.
   Validate that exclusions map to actual copy boundaries and that every
   enabled application has a working owner adapter. Do not lift the 001
   installer guard or deploy the synthetic 004 profile.
2. Review the local 004 inventory independently. Determine whether CSMS
   requires PostgreSQL or other durable data and include the owner's online
   snapshot and isolated verifier. Inventory Discover and persisted inactive
   services. Defer if a provider requires stopping charging or changing units.
3. Allow 10–15 minutes for read-only preflight. Record MemAvailable, swap,
   pressure, available bytes and inodes, service state and charger continuity
   before and after. Confirm 004 identity, boot disk and distinct approved
   unmounted disposable target with the operator. Never assume 001 media.
4. Estimate copy time from selected bytes divided by measured sustained
   throughput plus native snapshot and sync time. For example 10 GiB at
   5 MiB/s takes 34 minutes before overhead. Reserve 15–30 minutes for
   offline checks and cleanup, adjust to measured rates. Unknown throughput
   means unknown ETA. Use #160 default fast copy and separate comparison.
5. Keep the charger on its original OS. Restore in an isolated fixture with
   network and service effects disabled. Check DB integrity, application
   invariants, boot references, file ownership and target closure. Reject
   cross-node substitution, changed pins and wrong roots. Check interruption
   before publication, after transfer and during optional verification.
   No physical reboot or media reuse without separate authorization.
6. Confirm source health and USB release, compare before/after counters and
   separately report copy, verification and restore. Review 004 before 001.
