# Installed direct recovery with a local fleet release

This is the installed continuation of [offline profile compilation](fleet-profiles.md).
Use an authenticated local release for each machine. A provisioned role can seed a
release but cannot decide the next backup. The 001 private adapter retains the
nine groups only where that adapter is explicitly selected. Other machines use
the existing standalone group builder interface. Neither the inventory nor the
policy selects executable paths.

## Review before activation

1. Start from the machine's **own** owner-reviewed inventory, dependency graph,
   selections, policy, media enrollment and local generation. Identify every
   installed service and persistent store. Obtain a package and reviewed method
   for each required provider. Treat unidentified private data as unreviewed.
   The minimal synthetic 004 fixture has no authority over any actual CSMS
   installation. Never infer database ownership from a running service.
2. Prepare a private release offline as in #162. Include an explicit `direct`
   object in profile.json for the installed writer. Its `scope` is
   `root-and-firmware`, its `base_capture_sha256` is the Box canonical digest
   of the actual plan's base_capture, and `paths` maps every exclusion ID to
   exactly one approved policy disposition path. Even an empty mapping must be
   explicit. The scope opts into the full local filesystem baseline including
   private content outside the exclusions. A list of application claims alone
   does not opt in. Never use a wildcard policy pattern as proof of exclusion.
   Box applies reviewed dispositions to the real copy filters. If the current
   policy cannot express a required exclusion, do not authorize the profile.
3. The stage pins are the exact enabled policy byte digest and private approval
   digest. The latter covers resource bindings and selectors. The source
   machine ID and root PARTUUID must agree with the generation baseline.
   Bind each installed group component to the corresponding reviewed provider
   package digest. Keep the group's owner implementation and restore verifier
   separate from the claims manifest. Discovery never imports package bytes.
4. Provision the reviewed release under /etc/gway-box/fleet (root, 0700,
   profile.json 0600). Keep the previous release and pins separately. Do
   this only after approval, with no in-flight work. A profile present at
   this location disables unbound new launches, including on 001.
5. For an explicitly authorized inactive installation the runtime playbook
   accepts box_fleet_profile_sha256. The target checker verifies the independent
   local profile and machine before enumerating the 34 base files plus the
   three fixed profile helpers. Without that option the previous allowlist
   and host restriction remain. The Remote legacy installer is not a deployment
   path for the extended package. The playbook installs no profile, approvals,
   owner components or scheduled jobs. Stage owner code separately under the
   existing reviewed owner installation procedure.
6. Include all 37 runtime files in the generation manifest and custody digest.
   Generate the `fleet` member of the v2 private bundle with
   `dispatch_binding(profile_bytes, independent_profile_pin, reviewed_paths)`
   from recovery-fleet.py at the matching revision. Bind it **before**
   computing owner_runtime_sha256, the final dispatch digest and any fresh
   run grant. For recurring v3 put this bundle in template. Reuse neither
   dispatch authorizations nor enrollment from another machine. Release
   matching never grants media or service privileges.
7. Both modes use `backup run-installed` and the same installed owner checks.
   A successful profile compile is not a device check. The kernel observation
   must independently match the source partition and the entire enrolled
   target, including protection of any mounted unlock volume. Namespace,
   custody, generation, owner and capacity checks still apply. No global lock.

## Interruption and rollback

Compare the installed payload with the approved sources before enabling a
schedule. Interrupted install, missing tools, changed local package or pin,
an unbound legacy invocation after cutover, and unapproved node identities
must fail before target preparation. Roll back a whole reviewed set while
inactive, including the profile directory, dispatch and runtime pins.
Never roll back just the executable. Keep the run authority disabled until
a new window is approved. The previous 001 setup remains valid when there
is no fleet release and its own runtime hashes are correct.

The candidate must contain the approved profile and inventory under the
same private path. Verify both digests after overlay assembly. Publication recovery requires the exact original request and closed
checkpoint. Under #164 a matching durable closure may finish an interrupted
maintenance commit after all owners exit. Otherwise the journal must already
show completion. This recovery never reopens media. An incomplete root copy cannot be published as closed.
For transfer recovery use a recurring v3 dispatch and a fresh authorized
request under the same dispatch pin with `run-installed --resume-from OLD_ID`.
A one-shot v2 dispatch cannot produce a new request under that same pin.
The exact prior cursor must be eligible under the [transfer rules](fast-copy.md).
Changing the profile, machine, boot, target or installed pins invalidates reuse.
Keep the same enrolled target under custody. Recapture mutable resources and
never adopt an active provider's unfinished work. The optional comparison and
physical boot acceptance remain distinct from successful copy publication.

Follow the [004-first rehearsal plan](fleet-profiles.md#first-field-rehearsal-after-integration).
This change does not provision 004, change CSMS, stop charging or certify
that a particular card is disposable.
