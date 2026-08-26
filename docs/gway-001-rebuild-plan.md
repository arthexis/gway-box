# gway-001 Rebuild Plan

This plan defines a repo-backed rebuild for `gway-001` without hiding live
machine drift as source. The target is a repeatable GWAY Control node assembled
from owned split repositories plus explicit private customization inputs.

## Current Principle

`gway-box` is the box assembler. It does not own AP, LCD, USB, bastion, Jabra,
RFID, Kindle, or image-builder feature code. Those stay in their owning repos.
Anything installed on `gway-001` must be one of:

1. Source-owned by a repo listed in `manifests/sources.yaml`.
2. Product-owned by Arthexis.
3. Private per-box customization, restored from an operator-controlled private
   profile or entered during provisioning.
4. Generated runtime state, not restored except from explicit backups.
5. A gap that must be moved into a repo or deliberately removed.

## Phase 0: Freeze The Rebuild Inputs

Before creating media:

- Pick clean source refs for every required repo.
- Record each repo SHA in a private build receipt.
- Reject dirty worktrees as release pins.
- Verify the Raspberry Pi OS base image checksum.
- Verify the `gway-001` private profile is mode `0600`.
- Confirm no secrets, live RFID values, AP credentials, pcap files, or logs are
  added to `gway-box`.

Required source repos:

| Area | Owner Repo | Rebuild Role |
| --- | --- | --- |
| Suite app | `arthexis` | Product application, migrations, OCPP/energy models |
| AP/kiosk/RFID/Wi-Fi | `gway-ap-kiosk` | AP helpers, kiosk status, RFID runner/publisher, Wi-Fi role |
| LCD/sound/GPIO | `gway-lcd-sound` | LCD services, event sound, mute, GPIO audio |
| Field USB/EV/examine | `gway-field-usb` | `examine`, USB gadget tools, EV Ethernet helpers |
| Bastion/security | `gway-bastion-security` | bastion guard, USB unlock, guarded GitHub/token helpers |
| Jabra/noise | `gway-jabra-recorder` | rolling recorder, noise watch/listen/alarm |
| RPi/image ops | `gway-rpi-ops` | image build, burn, progress, remote validate |
| Agent ops | `gway-agent-ops` | Codex/operator automation helpers and operator interaction logging |
| Boot stagger | `gway-boot-stagger` | Shared startup-delay helper for systemd units |
| Guide | `gway-guide` | Host-local command discovery |
| Kindle docs | `kindle-postbox` | Kindle delivery and postbox units |

Transition/optional:

| Area | Owner Repo | Decision |
| --- | --- | --- |
| Mail/TODO | `gway-mail-todo` | Keep only if still intentionally local; otherwise retire or move server-side |
| Unrelated loose tools | `local-standalone-tools` | Not part of `gway-001` rebuild unless a tool is reclassified |

## Phase 1: Build The Base Box

Use `gway-rpi-ops` for the image workflow:

1. Select verified Raspberry Pi OS arm64 base.
2. Apply host identity: hostname `gway-001`, role `Control`, node features.
3. Install base packages:
   - Python, venv, build essentials required by the suite and split tools.
   - NetworkManager, nftables, nginx, vsftpd if AP/FTP surfaces remain enabled.
   - I2C/SPI/GPIO/RFID/LCD/audio dependencies.
   - Chromium/VNC/kiosk dependencies when HDMI/VNC kiosk remains enabled.
   - USB gadget and field capture dependencies.
   - CUPS/printing only if physical label printing remains a box function.
4. Install Arthexis at the selected product ref.
5. Apply migrations during image customization, then restore check-only runtime
   migration policy.
6. Install split repo tools from their selected refs.
7. Install systemd system units and user units.
8. Enable only the units in `manifests/gway-001.yaml`.
9. Write a build receipt with source refs and install versions.

## Phase 2: Private Box Profile

The private profile is not committed to `gway-box`. It must restore or prompt
for:

| Customization | Handling |
| --- | --- |
| NetworkManager uplink profiles | Private profile, mode `0600`, never printed |
| PRODIGY AP SSID/password | Private profile or generated locally, never logged |
| AP authorized client state | Private state, not source |
| Bastion key and USB unlock policy | Private provisioning step |
| GitHub/token bootstrap material | Private provisioning step through bastion guard |
| RFID card registry and labels | Private state restore or local re-registration |
| RFID raw values/card UIDs | Private only, never source or public logs |
| Customer/OCPP/energy account data | Product database/profile, private |
| Mail credentials | Private only; reconsider local ownership |
| Kindle device identity/postbox credentials | Private profile if Kindle remains enabled |
| Printer names and queues | Private/local configuration, validate live |
| HDMI/VNC display selection | Box customization, source templates in owner repo |

## Phase 3: System Services

Install and enable from owner repos:

| Service | Source Owner | Classification |
| --- | --- | --- |
| `arthexis.service` | Arthexis | Product runtime with box env |
| `arthexis-ap-portal.service` | Arthexis + `gway-ap-kiosk` config | Product/AP integration |
| `arthexis-vnc-kiosk.service` | Arthexis/kiosk templates | Box UI customization |
| `gway-kiosk-status.service` | `gway-ap-kiosk` | Source-owned |
| `rfid-scan-publisher.service` | `gway-ap-kiosk` | Source-owned hardware service |
| `rfid-mode-runner.service` | `gway-ap-kiosk` | Source-owned user service, private card tree |
| `lcd-arthexis.service` | `gway-lcd-sound` | Source-owned |
| `lcd-lockfile.service` | `gway-lcd-sound` | Source-owned user service |
| `gway-event-sound.service` | `gway-lcd-sound` | Source-owned |
| `gway-eth0-node-lcd.service` | `gway-lcd-sound` | Source-owned |
| `gway-gadget-*` units | `gway-field-usb` | Source-owned |
| `arthexis-usb-inventory.timer` | `gway-field-usb` or Arthexis legacy | Confirm owner before pin |
| `bastion-*` units | `gway-bastion-security` | Source-owned |
| `gway-jabra-rolling-recorder.service` | `gway-jabra-recorder` | Source-owned, private recordings excluded |
| `jabra-noise-watch.timer` | `gway-jabra-recorder` | Source-owned |
| `kindle-postbox` units | `kindle-postbox` | Optional source-owned |
| `arthexis-deterministic-lcd-summary.timer` | `gway-lcd-sound` | Source-owned deterministic LCD summary |

## Phase 4: Installed Commands

Every installed command must map to a repo or customization.

Source-owned examples:

| Command Group | Owner |
| --- | --- |
| `gway-kiosk-status`, AP reveal/reset helpers, `rfid-*` runner tools | `gway-ap-kiosk` |
| `lcd-*`, `gway-event-sound-*`, `gway-toggle-gpio-sound-mute` | `gway-lcd-sound` |
| `examine`, `gway-gadget-*`, `gway-ev-*`, `gway-ocpp-*` | `gway-field-usb` |
| `bastion-*`, `usb-git`, `usb-ssh`, `usb-unlock-*` | `gway-bastion-security` |
| `gway-jabra-*`, `jabra-*` | `gway-jabra-recorder` |
| `gway-image-*`, `gway-write-status`, `burn-rpi-image.sh`, `gwx`, `gway-nm-share`, `gway-node-validate` | `gway-rpi-ops` |
| `guide` | `gway-guide` | Source-owned command discovery surface |
| `gway-boot-stagger-until` | `gway-boot-stagger` | Source-owned shared startup delay |
| `arthexis` / `arx` shortcut | not bundled by default | Preserve in `gway-agent-ops` only if active use is proven; otherwise delete from rebuild target |

Immediate ownership checks still needed:

- `arthexis-usb-inventory`
- `arthexis-wifi-role`
- `gway-system-notify`
- `guide` legacy backups
- camera commands such as `rpicam-*` if not just OS packages

These must be either located in an owner repo, moved, documented as OS package
provided, or removed from the rebuild target.

## Phase 5: Verification Gates

Before burn:

```bash
scripts/check-source-ownership.sh
scripts/host-inventory.sh
```

Then, from `gway-rpi-ops`:

- Build image.
- Inspect image.
- Verify node id and role.
- Verify embedded private profile is present only in private build context.
- Verify final SHA-256.
- Burn only to the exact removable target.
- Verify device checksum matches.

After first boot:

- Confirm carrier, route, DNS, and default route.
- Confirm AP SSID and AP portal.
- Confirm `arthexis.service` active and HTTP reachable.
- Confirm migrations are applied and runtime policy is check-only.
- Confirm `gway-kiosk-status.service` on loopback.
- Confirm LCD lockfile rendering and event sound.
- Confirm RFID scan publisher and mode runner.
- Confirm RFID card tree exists but raw IDs remain private.
- Confirm bastion guard status.
- Confirm USB gadget and `/examine` helpers.
- Confirm Jabra/noise services if enabled.
- Confirm Kindle postbox if enabled.
- Confirm `systemctl --failed` and `systemctl --user --failed` are clean.

## Gap Closure Checklist

No rebuild should be called complete until every row below is closed.

| Gap | Required Resolution |
| --- | --- |
| Dirty split repos | Finish, commit, or explicitly exclude dirty changes before source pin |
| Legacy `arthexis-*` host helpers | Locate source owner or move to correct split repo |
| `guide` legacy backups | Exclude from rebuild; source lives in `gway-guide` |
| `arx` shortcut | Preserve in `gway-agent-ops` only if active use appears; otherwise remove from rebuild target |
| Legacy LCD summary naming | Retired; use `arthexis-deterministic-lcd-summary` from `gway-lcd-sound` |
| Mail/TODO local handling | Decide server-side move, archive-only, or source-owned local service |
| Camera/gallery host packages | Classify as OS package, remove, or create/source owner |
| RFID private registry | Define private backup/restore process without leaking IDs |
| NetworkManager profile restore | Define private profile schema and validation |
| Bastion/token bootstrap | Define guarded private restore step |
| Printer/CUPS labels | Decide whether label printing is part of `gway-001` rebuild |
| Manual/Kindle delivery | Decide required vs optional for control-node rebuild |

## Done Definition

`gway-box` is sufficient when a clean operator can:

1. Select clean refs for every required repo.
2. Provide a private profile without editing source.
3. Build and inspect a `gway-001` image.
4. Burn and verify media.
5. Boot the box.
6. Pass the post-boot validation gates.
7. Explain every installed non-OS command and unit as repo-owned,
   customization-owned, generated state, or intentionally absent.
