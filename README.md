# gway-box

`gway-box` is the rebuild assembler for a complete GWAY node such as
`gway-001`.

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


## Node Role Ownership

The Box manifest is the authoritative source of the assembled node's identity and
role. Roles such as Terminal, Control, Satellite, and Watchtower describe the
host composition, not any one application installed on it.

Box provisioning is responsible for exposing the selected role to GWAY semantic
context. Generic role-aware operations such as `node status`, `node diagnose`,
and `node security audit` are Box-level composition surfaces: they may call
component-owned checks, but they do not belong to Arthexis or another individual
application.

Applications consume the active role only when it changes their own product
behavior. For example, Arthexis may distinguish charger-adjacent Satellites from
Watchtowers that receive replicated information, while remaining uninvolved in
how the host role is assigned or how box-level services are diagnosed.
