# [On-demand recovery](docs/recovery/on-demand.md)

# gway-box

`gway-box` is the offline deployment, provisioning, backup and recovery assembler for a complete GWAY device such as `gway-001`. GWay Remote owns online delivery, admission and remote management.

This repository should not own feature implementations. It owns the box-level
composition: which source repositories are required, which host packages,
services, profiles, and verification gates make a rebuilt box equivalent to the
current node, and which local choices remain explicit customizations.

## Scope

- Assemble a GWAY box from split GWAY repositories and Arthexis.
- Define rebuild order, install gates, service enablement, and validation.
- Track source ownership so loose host-local tools are either moved to a repo or
  classified as local customization.
- Keep secrets, live card identities, Wi-Fi credentials, tokens, private keys,
  logs, captures, and generated state out of source.

## Non-Scope

- Do not vendor `gway-ap-kiosk`, `gway-lcd-sound`, `gway-field-usb`,
  `gway-bastion-security`, `gway-jabra-recorder`, `gway-rpi-ops`,
  `gway-agent-ops`, `gway-boot-stagger`, `gway-guide`, `kindle-postbox`, or
  Arthexis application code here.
- Do not store NetworkManager profile contents, RFID card IDs, OCPP identities,
  AP passwords, bastion keys, USB unlock material, or mailbox credentials.
- Do not treat current dirty worktrees as release pins.

## Layout

- `manifests/sources.yaml` maps each box component to its owning repo.
- `manifests/gway-001.yaml` is the current rebuild target manifest.
- `docs/gway-001-rebuild-plan.md` is the detailed rebuild plan and gap list.
- `scripts/host-inventory.sh` captures source-safe live host inventory.
- `scripts/check-source-ownership.sh` checks known installed commands against
  the manifest ownership map.

## First Use

```bash
scripts/host-inventory.sh
scripts/check-source-ownership.sh
```

Before rebuilding real media, update `manifests/gway-001.yaml` with clean,
chosen source refs and then run the image workflow from `gway-rpi-ops`.

## Operational recovery (design only)

New recovery policies default to `single-reader`. The example stays disabled.
Set `preserve_last_good` explicitly to `false` for this mode. The composer
defaults omitted prior-media fields to single-reader custody. An approved
digest of the existing target is still required. An interrupted update can
leave the only backup incomplete. For rotation, select `independent-media`
with `preserve_last_good` set to `true` and supply the independent prior archive.

See [P0 recovery design and inventory](docs/recovery/p0-design.md), [proposed policy schema v1](docs/recovery/policy-v1.schema.json), and the [gway-001 example](docs/recovery/gway-001.example.json). GWay Box owns box-level recovery coordination; GWay RPi Ops owns media preparation/inspection. Historical scripts under `docs/recovery/reference/` are inert review material and must not be installed or executed. The [local systemd timer plan](docs/recovery/local-timer.md) renders one-shot or daily scheduling opportunities without installing or enabling units. No live backup scheduling or media changes are enabled by these documents.

## Recovery completeness audit

Use [backup audit](docs/recovery/completeness-audit.md) to compare a pinned pre-backup baseline with an offline candidate or live restored system. Separate PERFECT, INCOMPLETE and UNVERIFIED from copy/boot success; inspect media read-only without journal replay.

See [generation provenance and self-contained staging](docs/recovery/generation-provenance.md) for media origin, baseline preservation and the runtime closure check.

## Offline-first boundary

A prepared Box must be able to provision a fresh device or recover an existing
one with no Internet, DNS, GitHub, Watchtower, OAuth or remote registry access.
GWay Remote may acquire or transport release artifacts while online, but is not
a runtime dependency of offline workflows. GWay RPi Ops remains the owner of
reviewed image/media primitives; Box owns composition, policy and acceptance.
Local maintenance reservations must function without a remote connection.
Unknown local work/lease state still defers backups; offline is not a bypass.

Two different contracts:
- **Provision:** fresh device, pinned base image and local installation plan;
  generate unique identities locally, never clone production credentials.
  Remote enrollment is a separate optional online step.
- **Recover:** original device identity, protected operational data and recovery
  plan; never allow the source and restored identity to run concurrently online.

Future bundle preparation must capture exact release refs, OS packages and
transitive dependencies, Python wheels, component installers, base images and
offline trust material. Missing dependencies fail closed; no download fallback.
Secrets and recovery payloads are private media content, never Git artifacts.
Build/transport may be online; verification, installation and recovery must
pass with networking disabled. Installation must be separately authorized,
idempotent, and preserve the last known good generation.

### Implemented: bundle integrity preflight v1

On Linux, using only Python 3 standard library, verify a quiescent, trusted,
read-only staging directory:

```sh
python3 -B scripts/verify-offline-bundle.py /path/to/bundle \
  --manifest-sha256 TRUSTED_SHA256 --mode provision --architecture arm64
```

Recovery uses `--mode recover --source-node gway-001`. The expected manifest
SHA-256 must come from independently authenticated release metadata or a trusted
offline channel, never from an untrusted adjacent file. Signature/key lifecycle
and dependency closure are subsequent work. The verifier does not mount disks,
run installers, validate image bootability or grant write authorization.

The directory contains manifest.json and exactly the listed payload files.
The manifest v1 fields are schema_version (1), mode (provision or recover),
architecture (arm64 or amd64), source_node (null for provision, original node
for recover), and artifacts (list of path, role, size in bytes, sha256).
Required roles: base-image and install-plan for provision; recovery-image and
restore-plan for recover. Optional roles: component, os-package, python-wheel,
configuration, metadata. All payloads must be nonempty regular files;
symlinks, hard links, unknown fields and undeclared files are rejected.
Treat integrity verification as distinct from dependency closure, installation,
restore and physical boot acceptance. Use immutable staging and reverify at
point of use before future execution; this is not a sandbox for hostile media.

```sh
python3 -B -m unittest discover -s tests -v
```

The CI test step runs in a Linux network namespace without Internet.

### Local development CLI

See [offline implementation and remaining gates](docs/recovery/offline-implementation.md).
The development CLI provides `bundle build`, `bundle verify`, read-only
`backup preview` and `backup timer-plan` via `python3 -B scripts/gway-box.py`. No live backup runner,
installer, or physical-media changes are enabled by default. A separately
reviewed installed-owner dispatch can use the explicit
`backup run-installed` and `backup installed-timer-plan` entrypoints; they
require independently approved private inputs and do not authorize activation.
The SQLite snapshot helper
is a staging primitive, not a complete recovery guarantee.

### System snapshot limits

The opt-in `system_snapshot_v1` adapter accepts individual regular-file
selectors up to **64 MiB (67,108,864 bytes)** inclusive. Larger files stop
the attempt before copying. Directory selectors use the separate stable-tree
limits. A single-file copy checks the held reservation between 1 MiB chunks,
syncs data and metadata, and publishes the completed file exclusively.
An interrupted attempt must be reconciled before starting a fresh attempt.
A partial capture is never proof of a usable recovery card.

### Reduced Bookworm ARM64 candidate and restore acceptance

The [Reduced Bookworm base workflow](.github/workflows/reduced-base.yml)
builds a source-node-independent root filesystem on a disposable hosted ARM64
runner. Its `bookworm-arm64-control-candidate` artifact contains
`root.tar.zst`, `packages.tsv`, `size.txt`, `profile.txt`, and `SHA256SUMS`.
The builder's default `minimal` profile remains available; the CI `control`
profile adds explicit OS package roots for Bluetooth, discovery, scheduling,
Android, desktop, HTTP, time synchronization, disk management and FTP.
The build verifies that every requested package root is installed. This is
not a substitute for owner-specific application installers or transitive
service acceptance on the recovered node.
It does not contain source-node data, enrollment, or a partitioned boot image.
The five-day artifact retention is not a recovery archive; preserve the
reviewed artifact and authenticated digest outside the source node before
taking the node offline. Do not rebuild on a degraded source SD.

Before an offline recovery rehearsal:

1. Bind the artifact to its successful build run and exact source revision.
   Verify the downloaded artifact digest against authenticated GitHub metadata,
   then validate the extracted files with `sha256sum -c SHA256SUMS` and
   `zstd -t root.tar.zst`. Preserve the manifest and package inventory.
   Rebuilding against signed repositories may resolve newer packages; it is
   not a substitute for the reviewed artifact.
2. Keep the verified backup and original boot media intact. Record changes
   made after the backup separately. Resolve the approved private selectors,
   capacity and complete dependencies and verify the assembly before selecting
   a separate, positively identified destination medium.
3. Prepare the enrolled boot references in the immutable base before assembly;
   use a coherent candidate kernel, initramfs and matching modules. Never overlay
   an older source firmware tree or `/var/lib/dpkg/status` onto a newer reduced
   base. Review configured device-tree overlays against that base. Review
   ownership, permissions, databases and Git restore projections,
   including any separately pinned worktree
   exception evidence. Confirm that every required resource is covered.
   A successful base build alone proves none of these conditions.
4. Plan independent console/recovery access, pause incompatible deployments
   and work, and never bring the original and restored identities online
   concurrently. A physical boot, identity reconciliation and acceptance of
   restored services require a separate operator-authorized test.

For the current GWay Remote inactive-runtime delivery workflow, merge the
reviewed same-repository PR with a **merge commit**, not squash or rebase.
The workflow verifies that current main has the tested head as its second
parent, the identical tree, the fixed required offline CI jobs and the
existing operation lock. Installation is not activation, a backup run, or
permission to write a recovery medium. Recheck the corresponding deployment
contract before relying on it during an outage.
