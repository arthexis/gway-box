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
