# Local profile choices (#107)

The inactive recovery installer installs the profile tools on gway-NNN satellites.
Use box_profile_tools=true to include them on gway-001. Installation never creates
a profile, starts a timer or authorizes a medium. Run the following as local root.

```
/usr/bin/python3 -IB /opt/gway-box/scripts/gway-box.py profile init -j
/usr/bin/python3 -IB /opt/gway-box/scripts/gway-box.py profile init --include boot-root --exclude cache -j
/usr/bin/python3 -IB /opt/gway-box/scripts/gway-box.py profile init --include boot-root --exclude cache --apply REVIEWED_PROPOSAL_SHA256
/usr/bin/python3 -IB /opt/gway-box/scripts/gway-box.py profile update -M -j
```

Use only resource names shown by the first preview. Repeat the exact reviewed
options for apply. The proposal hash binds both previous bytes and proposed
bytes. -M suppresses writes even with --apply. -t reports timing to stderr.
JSON v1 reports resources, providers, diff, provider_diff, status and both
hashes. Error status exits 2. A refresh with no changes preserves file identity.
A provider may install a root-owned, non-writable-by-others declaration in
/etc/gway-box/providers.d/meter.json such as

```json
{"version":1,"id":"meter","requires":["system-rebuild"],"resources":{"events":{"method":"sqlite","marker":"var/lib/meter/events.db"}}}
```

Discovery uses local identity and metadata on the root filesystem. No plugins
are run. Newly discovered resources start pending. Absent resources keep their
choice and report present=false. Owner or method drift requires review.
Use --include, --exclude, --regenerable or --pending with a resource ID.
The private /etc/gway-box/node-profile.json is the durable decision set.
Applying it invalidates incompatible execution releases. Bind node_profile_sha256
in the separately approved fleet/profile.json and regenerate its release pin.
The writer checks exact selected claims and dispositions and rejects unresolved
resources even if they were absent during discovery. Keep declarations distinct from operational provider packages.
An approved profile alone cannot authorize a backup.

For legacy migration, provision the private, root-only dispatch copy as
/etc/gway-box/profile-import.json and preview profile init --from-dispatch SHA256
with its independently reviewed digest. This imports inventory group membership
only. Review exclusions explicitly before applying. It never transfers media
grants, runtime code or dispatch authority. Coordinate release replacement before
applying on an existing scheduled installation.

## Offline recurring release

The compose_node API in scripts/compose-recovery-dispatch.py consumes a
site-reviewed direct schema 2 plan, the approved local decision bytes, pinned
profile and inventory, opened system and release directories, policy, provider
and exact standalone component bytes. It checks both modes when requested
and returns a new schema 3 document for independent approval. It never
issues a run authorization. The legacy composer remains specific to 001.

## Codex operational homes

Declare nonstandard local Codex homes in the private recovery policy. Use the [operational-state policy](codex-operational-state.md) for worktrees, explicitly persistent files and reproducible provisioning.
