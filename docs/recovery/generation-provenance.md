# Self-contained generation evidence (#98, first phase)

The legacy full-copy trial booted but its historical receipt was about 59 MB
and the SQLite supplement lived under the state directory that was excluded.
The stable GWay Box runtime lives under `/opt/gway-box`, not in backup
history. Retain the exact independently reviewed runtime closure/tools in the
staged root; missing or changed snapshot helper fails closed. Do not copy or
execute the inert historical runner in `reference/`.

Read the currently running card without modifying it:

```sh
sudo python3 -B /opt/gway-box/scripts/gway-box.py backup provenance -j
```

The fixed small, private marker is at
`/var/lib/gway-box/recovery/provenance.json`. It binds source and candidate
root/boot partition identities, machine identity hash, source node,
generation, parent generation (when independently established), UTC
creation date, source baseline digest, and installed runtime manifest digest.
The marker must match the actual running root and boot partitions. An old
marker copied onto a different card cannot report a verified origin. Absent
or invalid evidence means **unknown**, not original. A verified provision
marker from an independent provisioning transaction identifies a provisioned
card; a generation marker identifies a restore-derived card. A legacy large
receipt is only a hint, never an original or verified restore claim.

Supply `--marker-sha256` from the independent evidence retained outside the
card for provenance verification. Without it, a valid local marker reports
its claimed origin and generation but remains unverified (exit 4). The
prepared runtime manifest is separately compared with current bytes; normal
updates after physical boot may legitimately change it. This check does not
assert offline or physical boot acceptance, source completeness, or backup
admission.

## Prepare the next generation in reviewed staging only

This new operation is a **staging mutator**, not a backup launch. The separate
read-only provenance operation cannot perform it. Use the previously captured
#97 private baseline file and the exact installed-runtime manifest, reviewed
candidate/source identities, and independently pinned review. Run it before
sealing the assembled tree manifest and performing any media write; never
run it on a mounted source or candidate card.

```sh
python3 -B scripts/gway-box.py backup prepare-generation \
  --review /private/generation-review.json --review-sha256 REVIEW_FILE_SHA256 \
  --baseline /private/backup-baseline.json \
  --root /private/staging/root --firmware /private/staging/firmware
```

The review is a private JSON object with these exact fields:

- schema_version = 1, source_node, generation (32 lowercase hex characters);
- parent_generation and parent_marker_sha256 (both null if not independently
  established; otherwise supply the reviewed parent's exact file with
  `--parent-marker` and match its recorded candidate identity to this source);
- staging_root, staging_firmware: exact canonical private staging directories,
  not live mountpoints;
- source_identity, candidate_identity: the five-field identity objects from
  #97 (machine_sha256, root_uuid, root_partuuid, boot_uuid, boot_partuuid).
  Preserve the node identity; media partition identities must be disjoint.
- baseline_sha256: exact source baseline **file** digest; the baseline's
  generation, source node, and source media identity must match this review.
- runtime_manifest: independently reviewed path-to-SHA256 mapping for the
  stable runtime closure relative to `/opt/gway-box` (including snapshot,
  restore, coordinator, installed timer, audit and provenance tools).
  The minimum set is required; supply the entire package manifest from the
  runtime installation review, not a subset or a digest computed from the
  untrusted candidate. runtime_manifest_sha256: SHA256 of its compact,
  sorted-key canonical JSON.

The staging root must already contain the exact reviewed code and must refer
to the expected new boot/root media in fstab/cmdline. The preparation never
automatically installs missing tools or reads arbitrary source code from the
running SD. The reviewed candidate root and firmware must be separate
canonical owner-private directories, not mountpoints. The operation refuses
a missing helper, mismatched baseline, changed runtime or destination
identity, reused partition ID, existing generation evidence directory, or
unsafe path.

It creates a private reserved directory in the staged root and writes the
exact independent baseline, runtime manifest, then the small provenance
marker, exclusively and durably. An interrupted preparation never overwrites
an earlier generation. A partial baseline remains explicitly partial; a
successful preparation emits a marker digest, not an admission, verified
backup, or boot claim. Retain the marker digest with the independent
generation completion evidence. Subsequent assembly must include these
bytes in its final candidate manifest, not append them after hashing.

## Scheduled coordinator integration

The offline private dispatch composer accepts review schema 2, with one
additional `generation_evidence` object. The object contains the reviewed
baseline JSON object and SHA256 of compact sorted canonical JSON, exact
runtime manifest and canonical digest, and `parent_marker` (the exact UTF-8
marker text) and `parent_marker_sha256` (both null if unavailable). The
baseline's generation must equal the reviewed request ID, derived from the
scheduled opportunity or explicit manual run, and bind the source node and
root/boot identity. The runtime digest must equal the independent owner
custody digest. Budget both the staged metadata and the assembled root
projection. Legacy review/assembly schema 1 continues to operate without a
new provenance claim; for the next verified generation, prepare a new schema
2 review rather than reusing the elapsed one-shot dispatch.

Before reservation and during custody checks, the coordinator compares the
source baseline identities against uniquely mounted root and firmware on the
same physical disk and the current machine ID. The actual source marker must
match the reviewed exact digest if present; a missing, unreviewed or copied
parent fails closed. The target is derived only from its existing enrolled
partition IDs. The staged baseline and marker are written only after reviewed
selected outputs are validated, before computing the assembled-tree hash.
The assembly and completion receipts carry the resulting marker digest; the
writer's normal exact manifest checks cover those bytes. These records are
not proof of a physical boot. No scheduler is activated by composing a draft.

## Remaining #98 integration

- The public inventory now requires a separate `remote-fault-history` native
  SQLite resource (23 resources across nine groups). The previous 22-resource
  private selection, site, approval and capacity evidence must be reconciled,
  not re-pinned mechanically. The schema 2 installed dispatch checks every
  explicitly selected standalone SQLite against a required baseline row and
  exact root restore destination. Baseline Codex/fault SQLite paths missing
  from the snapshot set defer. Final group verification covers each Codex
  snapshot and the fault database, rejecting changed bytes or leftover SQLite
  sidecars. Discovery remains owner-reviewed; `.db` (including codex-dev.db),
  `.sqlite` and `.sqlite3` are supported by the existing snapshot mechanism.
  Actual current private selected sets, reservations, owner commitments and
  capacity still require live readiness evidence. Native snapshot integrity
  does not certify historical journal coverage or boot.
- Ensure the installed timer plan is regenerated for the explicit next
  maintenance window and verified future occurrence; an elapsed one-shot
  timer is not readiness. The legacy supplement in backup history is not
  the repository-owned snapshot primitive and must not be made an alias
  that bypasses existing custody and owner-scoped capture.
- Verify the new generation's provenance and #97 audit after offline
  verification and after the real boot. Apply the separately reviewed
  exclusion/retention policy; historical journal missing retained faults
  prevents purge. No cleanup, media format, timer activation or backup is
  performed by this phase.

## Architecture and acceptance for #1262

Remote transports authorized operations and reports the observed result.
It does not decide application consistency, inspect private provider models,
grant ownership or serialize unrelated publications. Each application owns
its receipts, publication, rollback, recovery and resource transactions.
A shared lock, reservation, lease or equivalent global approval is obsolete.
Keep authentication, authorization, capacity limits, resource identity,
consistent capture, service recovery and media integrity checks.

* A provider schema change behind the same interface needs no Remote change.
  Transport success alone cannot certify capture. Poll by the returned
  identity. If correlation is lost, report unknown without resubmitting.
* Cut over dispatch on install, upgrade and requested same-SHA reinstall.
  Discard pending requests and dispatch history. Rollback must not resurrect
  them. A deliberate authorized resend after the cut is new. Test immediate
  dispatch without tombstones, independent inventory or manual reconciliation.
* Exercise independent publications concurrently and interrupt publication
  and rollback. Check native receipts and keep unrelated resources available.
  Exercise manual and scheduled backup, reject incomplete or changing evidence,
  and verify restoration and destination checks. An unsupported provider is a
  rollout blocker, never permission to certify an inconsistent backup.

These criteria supersede contrary legacy descriptions. They specify the
target architecture, not an assertion of rollout readiness.

## Application publications for full capture

Manual and scheduled full capture read each enrolled group's authenticated
site adapter. Its admission object implements
`generation_receipts(read_only_group_pins, monotonic_deadline)`. Return a
dictionary keyed by the exact approved resource names. Each value contains
only group, resource, review_sha256, selected_user, status ("committed"),
generation_sha256 and receipt_sha256. The last two fields are SHA-256 digests
of the unique published generation and the application-verified native
receipt. The trusted site adapter must authenticate and bind both to the
resource and review before returning them. Digest syntax alone proves nothing.

The producer must invalidate its current observation before the first
mutation, cover every writer, and publish after the last durable effect.
Reinstalling the same revision and rollback both require fresh generations.
An uncertain effect, missing writer coverage or an unverified receipt must
fail observation. No queue history is needed. Box compares observations
through verification and keeps the existing resource-specific snapshot,
package, service restoration, media and interrupted-operation controls.

Rollout requires matching authenticated site implementations for every
selected group. They are external to this source tree. Older adapters fail
before maintenance.

## Restoring paused services

A publication change invalidates capture. Service compensation does not
query publication receipts or compare generations. It requires the exact
active local attempt, package protection, bounded restoration time and the
affected group's own restoration authorization for the reviewed units.
Missing group authority leaves the journal pending. Restarting units cannot
authorize writing media, certify a backup or resume capture.

Interrupted-service recovery still requires
the existing independent restoration authority. Do not activate until the
provider and recovery paths have been qualified together.
