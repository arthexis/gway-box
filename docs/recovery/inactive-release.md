# Inactive recovery runtime handoff

Only an existing authorized deployment operator may use this procedure.
It does not register a Remote destination, grant privileges or supply credentials.
Use a trusted, isolated root-owned checkout with its reviewed Ansible configuration
and no untracked plugins. Obtain the full reviewed commit from independent CI.
The verifier runs from separately reviewed tooling and compares tracked bytes,
not GitHub approvals, service status, private adapters or the entire checkout.

For the approved node only, establish identity and exclude an active backup,
maintenance or competing deployment. Keep all scheduling inactive. Preserve the
previous trusted release for rollback. From the release root, use the existing
local operator context and stop on any failure. Set TOOL to the absolute verifier
path and SHA to the approved release commit. The example targets gway-001.

```sh
set -eu
test "$(hostname -s)" = gway-001
test "$(git rev-parse HEAD)" = "$SHA"
python3 -IB "$TOOL" "$PWD" "$SHA"
ansible-playbook -i localhost, packaging/ansible/install-recovery-runtime.yml \
  -e '{"box_timer_install":true,"box_profile_tools":true}'
python3 -IB "$TOOL" "$PWD" "$SHA" --installed-on gway-001
```

The existing playbook copies individual files. Interrupted installs may be
mixed. Keep execution disabled until the full expected closure matches.
Repeat the reviewed installation or reinstall the previous reviewed closure
using its own supported flags. Check for extra files separately. The verifier
does not remove files or assert that previous policy bindings remain valid.

Only the local owner should inspect private decisions. With an existing node
profile preview `profile update -M -j` through the installed gway-box.py.
Otherwise review the prior dispatch locally and prepare its separately pinned
private profile-import.json before `profile init --from-dispatch SHA256 -M -j`.
Do not substitute an empty profile for inaccessible configuration. Compare
inclusions, exclusions, regeneration choices, local Collector coverage, provider
dependencies and pending items before any explicit application. Keep proposal
details private. Rebind private provider and release pins separately. No timer,
media operation, backup, automatic profile mutation or permission change is part
of this handoff.

## Choose the authorized delivery path

The Remote owner workflow (gway-remote #1294) uses the existing 001
Actions runner and local installation operator. It accepts the current Box
main SHA and associated merged PR only when the full tree matches the
successful tested head, including all 13 offline jobs. Keep the branch
current before review. If main advances and changes the tree, update the
branch and repeat CI. Compare the merged tree before dispatch.

The owner workflow invokes only install-recovery-runtime.yml with
box_timer_install and box_profile_tools true. Its receipt covers 37 files.
The workflow neither registers a provider nor grants access. Verify the
existing managed policy for the fixed command separately. The hosted CI
job checks the source contract and disposable local stage only.

The [dedicated broker candidate](box-deploy-001.md) has a separate
revision, isolated identity and enrollment procedure. Its policy test
does not authorize the owner workflow. Neither path initializes a profile
or authorizes a backup. An unresolved broker outcome remains with its owner.

## Owner-only preview on 001

The owner-dispatched runtime installation delivers the profile commands.
It does not give the runner access to private profile data. The deployment
broker's no-argument grant cannot run this operation.

The proposed owner entry point is `packaging/preview-owner-profile.py` under
the isolated Python interpreter with bytecode writes disabled (-IB).
It is separate from the 37 installed files. Only a separately reviewed,
root-controlled copy and the verified installed runtime may be used.
This change registers no command, changes no privileges and dispatches
no workflow. Do not execute from a runner-writable checkout. The owner
channel must keep arguments, stderr and private inputs out of public logs.

With no arguments it compares existing node-profile.json choices against
current declarations, or previews discovery if there is no profile.
An invalid or inaccessible local profile fails closed. Discovery-only
does not recover past decisions. The sole optional input is
`--from-dispatch SHA256` for initial import from a previously provisioned,
independently reviewed private profile-import.json. The owner must review
the prior resource memberships before pinning that copy. No live dispatch,
media or previous backup is opened by the adapter. Existing declarations
can only supply resource marker metadata through the normal proposal code.

Import represents included resources only. Review missing declarations,
exclusions and regeneration choices separately. A proposal digest binds
the candidate and prior profile. It grants no authority to apply, dispatch,
resume or write a medium. Only identifiers, dispositions, presence changes,
counts and the proposal digest may leave the owner boundary. Keep output
within the authorized operator session. A failed preview supplies no pin.
