# Live backup failure policy and boundary audit

[Remote #1262](https://github.com/arthexis/gway-remote/issues/1262) assigns consistency to the application. Box owns the backup attempt. A retry below means a new observation inside that attempt, never a new dispatch or renewed deadline. [Box #152](https://github.com/arthexis/gway-box/pull/152) follows the manual-08 base deferral. The receipt established ENOENT in the mount namespace observer. It did not establish which syscall or PID failed.

| Boundary and operation | Disposition | Evidence and regression coverage |
| --- | --- | --- |
| Installed dispatch, admission and coordinator checkpoints | Re-sample transient CPU, disk queue, swap and page faults under the original window. Pause the copy group when necessary. Stop for lost authority, deadline, hard RAM floor, capacity or inode exhaustion, unsafe device, OOM or cancellation. | Typed wait and clearance events. Coordinator and system admission tests include window expiry and changed workspace. |
| Media custody, Linux task enumeration | Skip proven exits. Rebuild the complete proof up to three scans for numeric task ENOENT/ESRCH after ambiguous exit. No retry of anchor loss, hidden process list, access denial, mount conflict, holders, swap use or changed device sequence. | Retry without retaining task details. Custody tests cover churn, persistent failure, permissions, mount guards and unwind. |
| Source scan, IPC, links and directory metadata | Absence of reviewed runtime IPC is normal. For vanished live entries confirm absence beneath unchanged ancestors, re-walking a raced lookup. Require checksum convergence. A false absence, required subtree loss, redirected ancestor, unreadable unclassified data, observed unclassified special file or lost source root invalidates the prerequisite. | Count confirmed disappearances in memory. Base tests cover ancestor substitution, required subtree, missing candidate and IPC becoming durable. |
| Base rsync | Exit 24 requires clean verification. Retry drift within the approved pass count. Other copy exits including 23, timeout, signal or verification that never converges cannot establish a usable base. Do not infer harmless absence from mixed I/O errors. | Count rsync change codes in a pipe and discard stderr. Preserve the 16 MiB verification output limit. |
| Live mutable files and SQLite | Isolate missing mutable input and denied or missing database family members. Keep independent database results and mark partial. Never substitute a flat copy. SQLite backup progresses in pages against a shadow under guard. Changed snapshots are omissions when isolated. Corruption, unsafe links, unexpected I/O, torn mutable sets and uncertain cleanup stop publication. | Return counts only. Base tests inject simultaneous omissions, WAL loss, access denial and hard failures. Partial excludes selected stage, assembly, media and restore. |
| Selected stage and service scopes | After base sealing, require the selected graph and owner checks. Unwind service contexts on failure. Never retry effects or leave a stopped group waiting indefinitely. Failure to restore services or verify custody blocks further work. | Coordinator and installed tests exercise scope failures and reconciliation. |
| Assembly, private staging and manifests | ENOENT, permission changes, changed checksums or failed fsync here concern controlled outputs or sealed inputs. Stop on failed handoff or accounting. Never adopt an unrelated partial pair or release it as verified. | Checkpoint device/inode and review digest, then rehash actual outputs. |
| Writer, unmount and offline verification | Recheck identity, mounts and authority before effects. Do not repeat an uncertain write. Preserve intent on copy failure. Require verified contents, clean scope exit and offline checks before completion. | Card writer tests inject missing sealed input after intent, interruption and corruption. Custody tests cover second mount failure and cleanup. |

Discovery is a live walk. A FIFO created afterwards may never be observed because both rsync passes exclude special files. This is not a point-in-time snapshot or a guarantee that every transient object was observed.

## Installed manual and scheduled contract (#153)

No path samples, exception inventories, duplicate verification reports, staging
telemetry or automatic failure dumps. The CLI returns partial (exit 4) with
omission counts, or a redacted deferral (exit 3). Preserve interruptions.
A verified candidate still needs offline checks and normal owner exit.
It does not establish boot success.

* Preserve provider-owned application history, delivery records and native
  snapshots. Stable-tree capture metadata maps payload objects back to paths,
  owners, links and attributes for restore-worktree. Never prune that data as logs.
* Check actual captures, restored trees, boot references, target identity,
  capacity and offline filesystems. Keep group, execution, assembly and writer
  results in memory. Existing completion hash fields identify the results
  without requiring a second file. The prior-media reader consumes completion.json.
* Keep existing replay protection, interrupted-service binding, attempt and
  quiescence state, base checkpoint and destructive-operation intents. These
  protect against repeated effects and permit compensation after interruption.
  Generation provenance, runtime manifest and baseline travel on the candidate
  for recovery identity and comparison. No new lock, reservation or database.
* Offline fixture reports and separately invoked audit tools are outside this
  path. This change performs no historical cleanup.
