# Installed autonomous base capture (#116)

An installed, root-authenticated v2 assembly plan may opt into an internal
base-generation phase. Existing prebuilt-base plans remain unchanged. An
autonomous plan has `base_transfer: "single-use-private-v1"`,
`base_sha256: null` and the following reviewed `base_capture` object:

```json
{
  "schema_version": 1,
  "strategy": "local-system-v1",
  "native_sqlite": [],
  "raw_sqlite_archives": [],
  "mutable_files": [],
  "runtime_ipc": [],
  "swap": [],
  "retries": 2,
  "max_bytes": 53687091200,
  "max_inodes": 2000000
}
```

These illustrative limits and empty lists are not field approval. The
operator's local policy may explicitly declare additional native SQLite
paths, byte-preserved historical SQLite archives, small mutable file sets,
runtime IPC and swap. A base traversal detects healthy SQLite headers in
otherwise ordinary files, including filenames without a database extension;
new databases are captured natively. Selected database sidecars are omitted
with the database overlay rather than copied as stale auxiliary state. Selected owner overlay
paths and reviewed disposable paths are derived from the authenticated
selection, mapping and policy; extra resource paths are literal and not
glob expressions. Unexpected special files fail rather than disappear.
The generator uses a new private base, validates source/target identity
through the same admitted coordinator, holds the deployment/owner lease,
and monitors the reviewed resource bounds. It uses a bounded copy and
checksum reconciliation pass; additional SQLite files are captured with
stable RAM shadows and verified SQLite backups. No source auxiliary or
device writes are needed. Mutable files are captured as a stable set.

Only the staged fstab and boot command line are rewritten, using the
verified source identity and enrolled candidate identity. The actual
manifest is calculated by the coordinator, recorded in
`generated-base.json`, and verified again during assembly. The original
private base is moved into assembly, not copied. The final writer and
offline candidate verification are unchanged and still mandatory. When the
policy excludes reviewed disposable paths, the generated assembled candidate
rechecks exact dpkg status and package ownership lists and rejects an
excluded package-owned path or retained symlink that depends on it. This
is actual staged closure, not an externally predicted base hash.

The dispatch review uses `base: null` with the same `base_capture`
object. The review still has an explicit policy, selection, generation
baseline, enrolled target and schedule. It is not a permission to choose
arbitrary cards, bypass prior-generation checks, or turn a failed
generation into a last-good recovery.

This change removes the externally materialized base requirement from the
installed execution path. Field-specific owner proofs and independently
reviewed selection/capacity/target policy still need to be configured and
validated. A failed or interrupted partial base is retained privately. Re-executing the
exact same approved manual request before any reservation/effect can resume
its own inode-bound base checkpoint with a checksum reconciliation pass;
a different review or unowned partial is rejected. Existing ledger entries
and scheduled opportunity claims are never replayed. Repeatable
per-opportunity dispatch/baseline generation and scheduled crash recovery
require further acceptance before this is considered a fully autonomous
repeating schedule. No
physical boot is claimed by offline tests.

A selected Kindle archive-only binding requires the admitted owner to preserve
the original importer unit/configuration bytes and mask its four importer
units in the private generated base before the manifest is sealed. This is a
fixed, pinned owner hook; missing evidence, wrong base path, or lost custody
defer the transaction. The hook never runs on a normal replay binding or on
the live system. Existing candidate verification still independently checks
the saved bytes and disabled import routes. Generation custody uses the same
normalized machine identifier as generation evidence, including systems
whose machine-id file ends in a newline; pre-generation raw pins are unchanged.

For an explicitly authorized obsolete root volume, the replacement fingerprint
also records historical FIFO, socket and device-node inode metadata without
opening or copying those objects. Only the exact enrolled replacement target
may be cleared, after the matching fingerprint and replacement intent. The
new candidate's ordinary manifest remains strict and rejects special objects.
Custody checks an as-yet nonexistent private autonomous base via its canonical
same-filesystem staging parent; it does not materialize a base. Reviewed IPC
omissions are rechecked during capture and at the later custody boundaries.
A missing task namespace is ignored only for a positively exited task, not
for living tasks that are unreadable or uncertain.

### Explicit disposable target (no prior backup required)

A complete independent backup must be possible on first use, or after a former
backup is lost. The reviewed instance may set custody `prior_format` to
`disposable-target-v1`, with null `prior_mount` and `prior_enrollment`,
single-reader policy (no previous-generation preservation), and a null
`prior_generation_sha256`. The composer binds `disposable_target: true` to the
exact run and enrollment. Other modes retain their existing prior/replacement
proof requirements. No prior hash is fabricated and no prior is preserved or
promoted in this mode.

The target identity, device/partition numbers, protected boot disks, disk
sequence, all mount namespaces, health checks, capacity, and operator
authorization are checked in the held boundary. Capacity is assessed without
opening, hashing or traversing old files. Only after the durable writer intent
may the held owner clear the explicitly disposable volume, using no-follow
directory-relative unlink operations; actual empty capacity is then verified
before copying. New-candidate byte and metadata manifests, owner recovery
checks, offline verification and lack of physical boot evidence are unchanged.
An interrupted clear or write retains the intent and will not be retried
automatically.
