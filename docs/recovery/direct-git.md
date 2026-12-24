# Direct Git recovery and host review

This is an opt-in change to the installed coordinator. No example enables a timer.
Never reuse a historical receipt as approval for a new selection.

## Compose the private inputs

Call `recovery-selected-stage.py:reconcile_host` with a validated inventory,
dependency graph, selection, policy and capacity projection. Supply the complete
owner-reviewed list of home directories (including root and nonstandard homes),
a SHA-256 evidence pin covering home discovery and offline dependency closure,
and additional exact dispositions. Each disposition needs an absolute path,
reason and evidence_sha256. The returned documents are proposals. Rebuild the
assembly mappings, group reviews, audit spec and independent approvals from them.
Use the returned audit_rows in the fresh #97 baseline. Reconcile any stale
registrations explicitly, including the hash of [absolute admin path, absolute
gitfile path] in git_layout.inactive for a discarded registration. Shared refs
and admin metadata stay in the selected repository. No live Git prune or reset.

For each home omit all of .local/share/Trash, .cache/uv and .cache/pip.
Keep installed environments, lockfiles, extensions, active binaries, offline
archives and durable receipts. Narrow conflicting owner selectors. A remaining
link into an omitted cache or Git alternate outside the selected closure blocks
the transfer. Never delete anything on the source. Reviewed exceptions include
retired archives, obsolete toolchains and SDK caches, inactive Codex, voice and
VS Code releases, runner updates and installers, and incomplete downloads.
Prove inactivity, reinstallability and owner approval at exact path granularity.
Do not classify whole application roots. Keep runner diagnostics until errors
and execution receipts are retained, historical journals until checkpointed
fault continuity is proven, and guestfs caches until cold offline regeneration
is demonstrated. Require offline dependency closure for APT and pip. Unknown
temporary data stays selected. The installed root authority must independently
verify every evidence pin and assert disposition_evidence_verified throughout.

For obsolete kernels supply content.boot_closure with release, package, version,
initramfs and firmware filenames. Pin the complete reviewed base with kernel8.img,
firmware, initramfs, module tree and package inventory for that exact release.
The base and assembly must pass the closure check. Do not infer boot success.

Only after explicit retirement use client_only=True and, independently,
retire_arthexis=True. The control-client ARM64 base requests postgresql-client-15.
Require postgres_client_only_verified from the owner after checking all custom
data locations, services and consumers. Use the postgres-client offline probe
in place of the server dump proof. Remove retired selectors, units and probes
from the new private inputs. Retain the server recovery profile on server hosts.
SQLite snapshots, durable fault evidence and independent integrity proofs remain
mandatory. No blanket change to historical inventory or installed applications.

## Execution and checks

Set git_layout.transfer to direct-v1 only on an exact reviewed Git set. The root
scope must hold git_source_reservation_held through the transaction. The normal
group verifier checks the staged per-label seals and dependent resources. The
deployment lease is reacquired for the write. The assembled verifier must also
support a second read-only call with the actual target root and status
direct-candidate, with firmware in the metadata. It must check restored owner
invariants there. A missing provider or any failed check defers acceptance.

The writer verifies the assembly including seals, then streams to a private
directory through the open enrolled mount descriptor. It moves delegated Kindle
state without recopying it, checks its manifest, compares the rest of the tree,
checks Git HEAD objects using #97 and rehashes source and destination. Only
an independently held target may receive bytes. Failures leave the attempt and
intent for reconciliation. A crash can leave only intent. Never retry a partial
candidate as a successful generation. Run the [full audit](completeness-audit.md)
after offline checks and again after a separately authorized physical boot.

## Capacity

The former Git projection counted capture plus two restored trees. For N labels
the new proposal budgets three sets of N small seals and directories plus a
temporary receipt. Keep the full target projection and the unchanged non-Git
and owner temporary budgets. Recompute required_bytes and required_inodes with
ResourceBudget.verify_projection and the real allocation unit before approval.
No production bounds have changed. staging-before-write.json and staging-peaks.json
record sampled high-water deltas in allocated bytes and inodes since attempt
creation at capture, assembly and candidate guard checks. Concurrent allocations
and short-lived peaks between samples can affect these measurements.

Run `python3 -B -m unittest discover -s tests -v`. The two-worktree disposable
fixture with a 1 MiB hardlinked untracked file measured 3,674,112 allocated bytes
and 204 inodes across three copies versus 24,576 bytes and 15 inodes for seals
including staging directories. Allocation varies by filesystem. This measures
only Git staging. Physical admission, power loss, offline checks on actual
media, boot and live service recovery require separate evidence.
