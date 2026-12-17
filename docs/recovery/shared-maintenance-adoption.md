# Canonical maintenance exclusion — adoption boundary

The Box adapter reuses the proposed [GWay Remote maintenance-lock V1](https://github.com/arthexis/gway-remote/blob/main/docs/maintenance-lock-v1.md) pathname, effective UID identity, flock lifetime and uncertainty gate. It creates no second namespace and never uses the reference SQLite journal as production admission authority. It is not wired to a live caller.

The upstream document is still a proposal. The lock only excludes cooperating installers; it does not exclude active Codex/operator work, charging, deployments or other uninstrumented producers. The upstream GWay Reserve repository was unavailable (404) to the current connection; its pinned source in the existing consumer was previously reviewed, but a canonical global backup resource and bilateral coverage were not demonstrated. Do not create one unilaterally.

Before live adoption: confirm actual host/UID and incompatible overlapping entrypoints in their owning repositories, reuse the reviewed owner admission contracts for conflicting work versus backup, recheck protected workload state under the shared authority, prove supervisor lifetime and durable uncertainty after abnormal exit, and add independent runtime acceptance. Box does not expose claim, execution, uncertainty clearing or forced unlock CLI. The lock module alone does not certify crash reconciliation or permission to perform backup effects.

The resource-scoped acceptance criteria in [resource-consistency.md](resource-consistency.md)
supersede any interpretation that requires a global backup resource or mandatory
exclusion of arbitrary writers. Compatible writes may continue when consistency
and bounded impact are established per resource. Unknown critical evidence for
an incompatible operation or required capture still defers; the Box adapter
never grants admission by itself.

Tests use only disposable state directories. No node, media, timer or production lock has been accessed.

## Exact owner integration in Box CI

The new disposable Box acceptance imports the reviewed Remote #1085, AgentOps
#227 and CSMS #418 source revisions, not local duplicate lock implementations.
It holds the existing Remote SQLite admission gate and owner dispatch/background
contexts through a real Box coupled SQLite capture/restore, verifies that the
cooperating workspace and background entrypoints cannot enter, and checks the
existing CSMS active-schema snapshot adapter. A fresh owner scope observation
before the context exits is required before the Box fixture receipt is sealed.
A deliberately changed observation leaves no receipt. Runtime manager/process
observations are simulated, no owner executor runs, and no global writer fence
or production admission is claimed. Owner candidates remain unmerged; exact
same-owner live adoption, abnormal-exit reconciliation and runtime acceptance
are separate. No new permissions or locks are introduced.

The exact owner fixture now exits abruptly in a child process during a private
capture. On reopening the existing Jobs ledger, the owned admission gate
survives despite process-scoped lock release, takeover and foreign thaw are
rejected, and the unsealed partial capture is preserved. The disposable owner
explicitly checks the retained gate and incomplete capture before using the
existing exact-owner thaw. This is a real process exit, not proof of installed
supervisor/cgroup cleanup or production recovery authority.

After abrupt exit the disposable reconciliation test reacquires the existing
owner contexts under the retained exact gate, rejects a newly held background
registry lock, then checks the preserved unsealed snapshot and uses the
existing exact-owner thaw while the contexts are held. No installed supervisor
or real cgroup cleanup proof is inferred.

The disposable owner fixture also denies a fresh exact-token reconciliation
when the existing supervisor observation returns not drained. It retains the
owned gate and retries only after the fixture observation is restored. This
is a hermetic negative-path check, not real installed cgroup acceptance.

## Supervisor observation parser acceptance

The disposable owner-boundary job exercises the actual Remote maintenance_scope_status,
units_drained and legacy_dispatchers_drained implementations. Only the manager
command responses, cgroup-root/identity and user-bus environment are substituted;
a private filesystem represents the cgroup event files. An empty manager listing
cannot override populated, missing or malformed kernel event evidence. Active
units, legacy processes, manager timeout and failed process enumeration also
defer while the existing exact owner gate remains held. No real systemd service,
installed cgroup or production supervisor is tested or changed. A positive
fixture observation is not production admission. The existing owner release
path remains unchanged.

## Reconciled Remote owner candidate

The disposable owner boundary now pins Remote #1085 at `652a482b84e59675c94eb0c17b67d2462db480e7`,
reconciled with owner main `dc1f96e011c225a0fae8ed5e8f2c24e92b985132`.
Owner [CI 49983921930](https://github.com/arthexis/gway-remote/actions/runs/49983921930)
passed all 14 jobs, including the isolated exact-owner integration. The prior
pin `a7f7a038314e78be6371b43290d66d2d6015cc16` and its historical evidence remain in Git.
AgentOps #227 and CSMS #418 pins are unchanged. The Box workflow independently
checks the exact new checkout and exercises the existing owner contracts without
network or execution of AgentOps tasks. This is a draft source candidate, not an
installed revision, production authority, or approval to merge/deploy any owner
repository. Live supervisor and private inputs remain separate acceptance gaps.
