# Local backup progress and lifecycle cues

Design for [Box #95](https://github.com/arthexis/gway-box/issues/95).
No runtime changes. [LCD/Sound #137](https://github.com/arthexis/gway-lcd-sound/issues/137)
is the receiver dependency. The current strict validator rejects backup notices.
Keep publication disabled until the local receiver, mappings, user identity and
volatile storage are validated together.

## Episode boundaries

Use one observer around the installed coordinator for both manual and scheduled
runs. Keep the CLI, timer and opportunity ledger silent. Derive a stable opaque
episode ID from the admitted request (SHA-256 of a domain prefix and request ID,
first 32 hex characters). Use the reviewed box ID for both nodes.

| Existing boundary | Action |
| --- | --- |
| Preview, claim, preflight, failed reservation, replay, reconciliation | No episode or cue |
| recovery-coordinator.py, first successful held.recheck() in admit before yielding to staging | Start prepare once, after the durable maintenance reservation and live owner admission |
| recovery-supervisor.py, staging members | capture, temporarily database around actual database adapters, then restore capture even on exception |
| Coordinator invokes assemble | assemble |
| recovery-card-writer.py, actual root and firmware copy loop | copy, including sync |
| Destination manifest pass | check with measured bytes as described below |
| Coordinator invokes offline after validating the candidate receipt | offline |
| Normal return with candidate-offline-verified and offline_fs_check_verified true | completed / verified |
| Error or cooperative cancellation after start | failed / failed or interrupted / interrupted, preserve original exception and exit status |

Wait for owner scope exit, deadline checks, ledger completion and the final
completion receipt before announcing success. A successful rsync, writer
receipt or even verification.json alone cannot authorize it. VERIFIED means
offline candidate verification only. It grants neither boot-tested nor
production-last-good status.

## Measurement

For the initial implementation leave copy indeterminate. The current rsync
discards stdout. Incremental single-reader reuse, hard links and filesystem
allocation make target space and logical source size unsuitable transfer
counters. Keep the existing subprocess, pinned descriptors and timeout intact.

For **check**, sum expected root and firmware manifest bytes already held by
the writer. Count the bytes read by the existing destination _file_hash loop
across both partitions, using the same per-file counting rules as the manifest.
Exclude the subsequent source recheck and reset to indeterminate for that
subphase. Never add scans. Discard invalid samples, retain a monotonic high
water mark within the measured pass, and drop the denominator on overrun.
For positive matching totals show min(99, floor(100 × done / total)).
Zero or uncertain totals show an activity indicator. Clear counters at phase
changes. Any future copy percentage needs equivalent measured transfer units.

## Local publication

Proposed input to the installed lcd notice command during a destination check.
The fixture uses synthetic counters.

```json
{
  "schema": "gway-notification/v1",
  "system": "backup",
  "origin_node": "gway-001",
  "target_node": "gway-001",
  "subject": {
    "type": "service",
    "name": "gway-box",
    "phase": "check",
    "elapsed_seconds": 1500,
    "done_bytes": 18000000000,
    "total_bytes": 78000000000
  },
  "state": "active",
  "severity": "important",
  "reason_code": "BACKUP_CHECK",
  "episode_id": "0123456789abcdef0123456789abcdef",
  "expires_in": 90
}
```

Keep subject type and name fixed. The receiver owns paging and arbitration.
Example pages are `001 CHECK 23%` / `18/78 GB 00:25` and
`001 COPY ...` / `BACKUP 00:25`. Send null counters when unknown.
Allow only enumerated phase-derived reason codes and numeric samples.
Never pass resource names, paths, logs, exception messages or credentials.

| Transition | Severity | sound --source gway-box --event | Default |
| --- | --- | --- | --- |
| First active | important | backup-started | busy |
| Phase or periodic refresh | important | none | silent |
| completed | important | backup-completed | ok |
| failed or interrupted | error | backup-failed | warning |

Use a single serialized, bounded publisher with one start slot, one replaceable
latest snapshot and one terminal slot. Latch transitions before attempting
delivery. Terminal drops queued refreshes and rejects later samples. Do not
retry uncertain cues or reconstruct them from receipts. The reservation
prevents replay across dispatches. A hard kill may lose a cue.

Use monotonic time, a configurable 10–90 second refresh interval (default
30), active TTL three intervals and terminal TTL 30 seconds. Coalesce phase
changes to at most one active update per second. Terminal bypasses throttling.
On parent death stop renewing immediately. Require a volatile receiver lock
directory so reboot clears state. Never delete other owners' notices.

Keep all peripheral I/O off the recovery path. Use fixed installed commands
under the authorized LCD user, a clean environment, closed inherited handles,
no shell and a one-second timeout per call. Never execute user-owned code as
the root supervisor. Skip publication if that boundary cannot be established.
Isolate publisher startup and delivery failures. No waiting in owner scopes,
new persistent diagnostics, journal samples or changes to backup receipts.

## Implementation and acceptance order

1. Land receiver validation, rendering and existing earcon mappings in #137.
   Test a critical overlay and undervoltage preempting both active and failed
   episodes, then expiry restoring normal rotation.
2. Add a fake clock and recording provider in Box. Assert identical manual and
   scheduled traces, silent deferral, one start and one terminal attempt,
   duplicate suppression, cancellation, late samples and expiry after kill.
   Test decreasing counts, empty volumes, overruns and failure writing
   completion.json after a successful offline check.
3. Wire the observer into installed execution behind local opt-in. Compare
   outcomes and receipt fields with disabled, missing, muted, hanging and
   throwing providers. Check that repeated refreshes add no durable writes.
4. In a separately authorized maintenance window with no active recovery,
   observe one real backup, compare phases to receipts and confirm rotation
   returns. Do not interrupt a backup to test failure. Disable the producer
   first for rollback and let its lease expire.
