# Recovery completeness audit (#97)

The recovery verdict is not the copy command's exit code. A verified copy,
a verified unmounted card, a successfully running restored node and a node
capable of making its next backup are different assertions.

Use the local operation (no service changes, no backup/restore, no writes to
the candidate media):

```sh
python3 -B /opt/gway-box/scripts/gway-box.py backup audit \
    --baseline /private/backup-baseline.json --baseline-sha256 BASELINE_FILE_SHA256 \
    --evidence /private/candidate-evidence.json --evidence-sha256 EVIDENCE_FILE_SHA256
```

Pretty output is the default. Add `-j` or `--json` for a single JSON result;
`--progress` emits only resource counts to stderr. Exit 0 = PERFECT, 3 =
INCOMPLETE (known discrepancy), 4 = UNVERIFIED (missing independent evidence,
unavailable/unsafe probe or incomplete source scope). The live result also
reports recovered-data and next-backup readiness separately; a missing
required backup helper or elapsed timer makes the overall live verdict
INCOMPLETE even if all restored application data is otherwise verified.

## Capture the independent source baseline, before a write

The operator/owner selects concrete resource selectors from the reviewed
recovery inventory, not a blanket recursive scan. Use a private, versioned
spec with an intended generation (32 lowercase hex characters) and a source
node ID. Capture *before* writing media, under the separate source
consistency/owner boundary. Supply the independently recorded spec file
digest. Output is a **private** baseline containing selectors and comparison
values; do not log it in CI or send it to an external service.

```sh
umask 077
python3 -B /opt/gway-box/scripts/gway-box.py backup audit \
    --capture-spec /private/reviewed-audit-spec.json \
    --spec-sha256 SPEC_FILE_SHA256 > /private/backup-baseline.json
sha256sum /private/backup-baseline.json
```

Retain the immutable file and its digest independently of the target medium,
and include the exact baseline and corresponding owner receipts in the
generation's reviewed evidence before the write. The audit itself does not
copy the baseline to media or declare a backup admitted. The scheduled
integration and installed site adapters remain separate owner work (#98).
A partial or legacy inventory can never produce PERFECT. Missing source
observations remain unknown, not silently approved.

A spec has exactly these fields:

```json
{
  "schema_version": 1,
  "source_node": "gway-001",
  "generation": "11111111111111111111111111111111",
  "scope": "partial",
  "resources": [
    {"id":"snapshot-helper","owner":"gway-box","category":"backup-tools",
     "stage":"next-backup","kind":"file-hash","selector":{"path":"opt/gway-box/scripts/snapshot-sqlite.py"},"disposition":"required"},
    {"id":"backup-timer","owner":"gway-box","category":"schedule",
     "stage":"next-backup","kind":"timer","selector":{"name":"gway-box-backup.timer","manager":"system"},"disposition":"required"}
  ]
}
```

Scopes: `complete` (independently reviewed complete intended resource set,
including all mandatory categories and proof roles), `partial`, `legacy`.
Stages: `offline`, `live`, `next-backup`. A complete offline result does not
assert that the physical card has booted. Live physical boot and Remote
registration evidence must be separately supplied. Include explicit selected
paths and dispositions for all resources (not just example paths).

Kinds:

* `path`: type, UID/GID/mode (except FAT), symlink target digest;
  `file-hash`: additionally bounded content digest. A path match alone is
  not proof of contents.
* `packages`: normalized installed package/arch/version set from reviewed
  dpkg status file; `git-head`: reviewed Git directory with HEAD and loose
  object or pack index membership, optionally reviewed common Git directory
  and worktree pointer (`path`, `companion`, `worktree`). Does not claim
  complete Git history, index or untracked content; owner proof is required.
* `sqlite`: bounded in-memory standalone database integrity check.
  The audit never opens a live path with SQLite, never creates sidecars and
  refuses WAL/SHM/journal files or a database outside its budget. An
  independent owner snapshot/restore proof, including observed check digest,
  is required; live copy alone is present-unverified. Large or actively
  changing stores need a separately reviewed read-only snapshot receipt,
  not a false success. No raw database rows are emitted.
* `unit` and `timer`: exact named system/user manager read-only `show`,
  no start/stop or user identity switch; missing/failed, settling and no
  future timer invocation are different findings. User units require the
  appropriate existing user manager (otherwise unknown).
* `owner-evidence`: independently validated evidence of consistent
  snapshot, PostgreSQL logical recovery, owner restore, fault continuity,
  release pin, authenticated Remote registration, physical boot, safe
  removal and offline integrity. External owner tools remain authoritative.
* `exclusion`: explicit reviewed ephemeral, generated or PostgreSQL
  relation cache. Only a `pg_internal.init` in a recognized actual
  PostgreSQL cluster with matching PG_VERSION may use the cache exception.
  WAL/durable PostgreSQL files cannot use this exception.

Installed package inventory, Git HEAD metadata, snapshot state, expected
paths, link target, ownership/mode and the recorded owner proof are compared
separately. Path selectors are relative to audited roots, no symlink parents
or unexpected mount crossings. File reads use noatime and bounded regular
file descriptors. No raw filenames, session identifiers, data or hashes of
private files appear in public audit output; use the resource ID as its safe
local locator in the private baseline.

## Candidate evidence

Evidence is a private independently pinned summary of **already verified**
owner receipts, not an input generated by the audit to self-approve. Its
canonical baseline binding is SHA256 of the baseline object serialized as
sorted-key, compact, ASCII JSON (no trailing newline). The CLI's separately
required file pin hashes the exact stored bytes. Candidate identity includes
a machine-id hash and root/boot UUID and PARTUUID, obtained independently
during the media verification/recovery transaction. An evidence file for one
generation cannot be used for another.

```json
{
  "schema_version": 1,
  "source_node": "gway-001",
  "generation": "11111111111111111111111111111111",
  "baseline_sha256": "<canonical baseline SHA-256>",
  "candidate_identity": {
    "machine_sha256": "<SHA-256 of stripped machine-id>",
    "root_uuid": "<UUID>", "root_partuuid": "<PARTUUID>",
    "boot_uuid": "<UUID>", "boot_partuuid": "<PARTUUID>"
  },
  "observations": {
    "owner-proof": {
      "status": "verified",
      "proof": "owner-restore",
      "receipt_sha256": "<independent owner receipt SHA-256>",
      "observed_sha256": null
    }
  }
}
```

Statuses: verified, failed, live-copy-only, changed-after-restore. A
post-boot change needs the independently reviewed proof with matching
canonical observed value digest; it never excuses a missing resource.
A physical-boot proof must bind the actual live boot ID hash. SQLite proof
must bind the integrity observation and the exact snapshot content hash.
The receipt summaries and their independent pins are the trust boundary;
the command cannot authenticate a bare assertion with an untrusted pin.
The owner/assembler must verify the native underlying owner receipts; this
operation does not replace their source-owned contracts.

## Offline candidate: no journal replay

For an explicitly reviewed candidate disk already marked kernel read-only,
not mounted or held, with separate candidate identity proof, use:

```sh
sudo python3 -B /opt/gway-box/scripts/gway-box.py backup audit \
    --stage offline --device /dev/REVIEWED_DISK \
    --baseline /private/backup-baseline.json --baseline-sha256 BASELINE_FILE_SHA256 \
    --evidence /private/candidate-evidence.json --evidence-sha256 EVIDENCE_FILE_SHA256
```

This starts a private mount namespace, requires the exact two partitions
matching the independent identity, and checks kernel read-only on the
disk and partitions. Mountpoints are temporary in RAM. ext4 is mounted
`ro,noload,nosuid,nodev,noexec,noatime` (reported as norecovery by some
kernels), FAT read-only. No format, fsck, setrw, journal replay, normal
mount outside this namespace, or reader activation. Normal unmount precedes
reporting. An unclean journal yields UNVERIFIED (or INCOMPLETE if a distinct
failure is known); inspect a separate disposable copy after isolated replay,
never repair the original. An existing independently mounted read-only
candidate can instead use `--root` and `--firmware`, with the same mount
and kernel RO checks.

`--seconds` bounds the observation budget (default 30, max 900), so a probe
that cannot finish remains unknown. There is no broad recursive scan or
heavy whole-card hash by default.

## Historical copy receipt

A prior full-copy aggregate receipt can be imported via
`backup audit --legacy-receipt ... --legacy-sha256 ...`. The v1 aggregate
contains schema_version, source_node, generation, copy_exit_code,
copied_entries, verified_file_checksums and verified_symlinks. A successful
import never proves source completeness or physical boot. It reports
UNVERIFIED (or INCOMPLETE when the copy failed). The restored 001 trial's
known helper omission, snapshot coverage and elapsed timer are regression
fixtures; this does not certify the historical card as perfect.

See #98 for automatically preserving the independent baseline and evidence
in the next scheduled generation, reconciling missing helper and timer,
and the separately authorized physical rotation.
