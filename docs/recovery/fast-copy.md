# Disposable media copy and optional comparison

Manual and scheduled installed backups use the same fast path on a fresh,
explicitly disposable destination. Existing rotation and sealed staging
contracts remain separate. Run the usual preflight and keep exclusive custody.
A single live transfer per volume can miss concurrent changes, silent media
damage and source inconsistencies. It provides no point-in-time guarantee.

1. Require successful root and firmware transfers, including zero rsync exit
   codes. Retain native database capture and provider checks, selected owner
   handoffs, Git publication and boot reference checks. Metadata projections
   support structural checks only. They cannot prove content equality.
2. Flush both volumes after the final changes, unmount normally and check
   clean shutdown flags. Failure blocks completion. Only after custody ends
   can the private attempt directory contain a completed `copy-status.json`.
   This small operational state binds the generation, provenance marker and
   volume identities. No additional payload, diagnostic database or reserve
   is required.
3. Treat `copy-completed-pending-boot` as pending a physical boot test.
   A successful boot tests startup only. Preserve the prior recovery medium.

## Independent review

After closure, use a trusted host with the disk and both partitions already
kernel read-only, unmounted and protected from automount. In a private mount
namespace as root, invoke the installed CLI with these arguments

    backup verify-copy --device DEVICE --status-file ATTEMPT/copy-status.json \
      --reference-root FROZEN_ROOT --reference-firmware FROZEN_FIRMWARE

Supply independent read-only reference trees of the expected final layout
including boot adjustments and provenance. The changing live source is
unsuitable. Fast copying does not create these trees. Comparison reads the
full file manifests and reports equality only within that scope (exit 0).
Without both references supplied together, omit both for a readability
scan (exit 3). Differences and failed checks never certify integrity.

The review mounts ext4 with journal replay disabled and refuses dirty media.
It treats SQLite and WAL files as bytes without opening a database connection.
SIGINT or SIGTERM requests cancellation at a safe boundary (exit 130).
Wait for normal unmount. Retry the review independently with the same copy
status. Cancellation cannot authorize reuse or invalidate the original copy.

## Interruption boundaries

During a live copy the process can wait at stage boundaries and continue
without repeating a completed transfer. It retains mount descriptors, package
locks and owner scopes. Check media identity, capacity, power, IPC and the
resource budget before continuing. The original deadline still applies and
provider waits have a six-second cap while services may be stopped.
Do not delay unmount after the final flush.

After clean closure and all owner exits, the coordinator stages the final
status in a single private inode named closed-<digest>.json, commits the
existing maintenance reservation, then renames the inode to copy-status.json.
If interrupted after the private status is durable, including just before
journal commit, run

    backup resume-closed --dispatch-sha256 PIN --request-id REQUEST

The command checks the approved dispatch, request, enrollment and candidate
identity under the exclusive transfer lock. For an active maintenance row it
requires the original process to be gone, the same boot, a complete canonical
private status and its binding to the final flush cursor and exact reservation.
Only after all checks pass can it commit the interrupted row and publish.
A flush notice or an incomplete status alone cannot establish closure.
An already committed row still permits publication of the original status. Repetition returns the same historical outcome.
It cannot assert that the device is still attached or unchanged. No new
opportunity, media access, transfer or exhaustive review occurs.

### Restart after loss of a process before closure

Use the installed recurring dispatch with a **fresh** eligible opportunity
and the previous request ID recorded in private state/transfer.json. For
example, when manual mode is authorized, the installed CLI arguments are

    backup run-installed --mode manual --dispatch-sha256 PIN --resume-from OLD_REQUEST

Scheduled mode uses the same option and requires a new eligible slot. A
fixed one-shot request cannot authorize its own replay. A run without the
option starts from scratch subject to normal admission and reservation checks.
Neither path starts verification.

The cursor is one checksummed operational record, atomically replaced and
removed after commit. It contains no file inventory or reservation secret.
It binds the dispatch, policy, source and destination identities, current
boot and PID namespace, kernel disk sequence, transfer interval and original
request. The prior PID must be absent. An exclusive directory lock, new
package and provider admission, clean filesystem preflight, renewed media
custody, capacity and resource checks are mandatory. Reboot, reinsertion,
a different dispatch or an unrelated active reservation block adoption.

| Interrupted point | Permitted recovery |
| --- | --- |
| Before the first successful root transfer and sync | No reusable checkpoint. A fresh attempt must rebuild the incomplete root. |
| Root synced, firmware, native capture or base preparation | Retain eligible static root files and reconcile the current namespace. |
| Inside a provider scope or with uncertain restoration | Refuse automatic takeover. Reconcile services and the reservation separately. |
| Between restored groups, after provider exit, during assembly, Git, boot or final flush | Under fresh custody, retire only the exact abandoned maintenance row as failed. Reuse the static root interval. Repeat the consistency-dependent stages. |
| After durable status preparation, before or after journal commit | Use resume-closed for publication only. |

A phase label never certifies the named operation. The restart walk uses
held directory descriptors. It prunes excluded, stale, linked, changed,
partial and special entries. Only single-link regular files whose source
predates the transfer, destination change time falls inside its interval
and size and nanosecond mtime still agree are candidates for rsync reuse.
A repeated restart cannot widen the interval. Rsync still checks names and
metadata, reconciles omissions and must exit zero. This assumes a trusted
clock and custody. Timestamp checks cannot detect latent byte corruption.

Firmware on FAT lacks the required change-time guarantee. Recapture it and
all mutable files, SQLite families, selected providers and direct Git under
the fresh generation. Rebuild boot references and require both final syncs
and normal clean unmount. No pre-closure cursor certifies a usable copy.
Earlier private attempt material is left to the existing retention policy.

Run the disposable restart benchmark with rsync installed using
`PYTHONPATH=tests python3 -B tests/integration/benchmark_restart.py`.
It reports median root transfer time, literal bytes and retry CLI time
after one warmup. These are synthetic measurements, excluding physical
card latency and system admission delays.
