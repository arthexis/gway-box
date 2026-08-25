# Helper Bundling Review

This file summarizes host-local helpers that were initially unconfirmed during
the `gway-001` rebuild inventory. The decision for each helper should be one of:

- bundle through an existing owner repo
- move into a better owner repo
- keep as private/local customization
- remove from the rebuild target

## Helpers

| Helper | What It Does | Current Evidence | Recommended Decision |
| --- | --- | --- | --- |
| `arthexis-post-upgrade-hook` | Manages one-shot executable hooks under `/home/arthe/arthexis/.locks/post-upgrade.d`; supports listing and installing named hooks. | Installed at `/home/arthe/.local/bin`; only referenced as a source gap in `gway-rpi-ops` rebuild inventory. | Bundle only if post-upgrade hook queues remain part of box lifecycle. Owner should be `gway-rpi-ops` because it is upgrade/rebuild lifecycle glue. |
| `arthexis-readiness-watch` | Measures boot/readiness timing against local Arthexis HTTP, tracks state, and can file high-priority GitHub issues after repeated regressions. | Installed at `/home/arthe/.local/bin`; system service/timer live; referenced as a source gap in `gway-rpi-ops`. | Bundle. Owner should be `gway-rpi-ops` or `gway-agent-ops`; choose `gway-rpi-ops` if it remains boot validation, `gway-agent-ops` if issue filing/workgroup alerting dominates. |
| `arthexis-rfid-energy-account-next` | Waits for the next RFID scan and enrolls it as an Arthexis energy account card, with LCD/sound feedback and label allocation. | Installed at `/home/arthe/.local/bin`; no split-repo source found in the local search. | Do not put in `gway-box`. Either move product data logic into Arthexis or make a private admin helper under a clearly private repo; raw RFID handling must remain private. |
| `arthexis-workgroup-user` | Ensures an Arthexis checkout has a staff/superuser account for a workgroup name, optionally setting email/password. | Installed at `/home/arthe/.local/bin`; no split-repo source found in the local search. | Bundle only if workgroup accounts are required for rebuilt field boxes. Likely owner is `gway-agent-ops`; password inputs must remain private. |
| `arthexis-usb-inventory` | Inventories USB storage devices, applies local claim rules, and writes current device state. | Source and systemd templates are in `gway-field-usb`; live claim rules stay local/redacted. | Already source-owned. Bundle via `gway-field-usb`; private `/etc/arthexis-usb/claims.json` is customization. |
| `arthexis-wifi-role` | Manages AP/uplink Wi-Fi role, preferred client connections, failover state, and NetworkManager dispatch triggers. | Source, env template, systemd units, and dispatcher hook are in `gway-ap-kiosk`. | Already source-owned. Bundle via `gway-ap-kiosk`; actual NM profiles and local env values are customization. |
| `prodigy-nmcli` | Wraps `/usr/bin/nmcli`; before bringing up `PRODIGY`, ensures AP password rotation helper has run. | Installed at `/usr/local/bin`; referenced by `gway-ap-kiosk` AP reveal docs, but source was not found in the searched split repos. | Bundle if PRODIGY AP password rotation remains required. Owner should be `gway-ap-kiosk` with redacted AP password format docs. |
| `gway-system-notify` | Sends system notification email using USB-gated runtime SMTP credentials. | Source and install docs are in `gway-lcd-sound`; used by event sound/mail/examine paths. | Already source-owned. Bundle via `gway-lcd-sound`; SMTP credentials remain private customization. |
| `gway-boot-stagger-until` | Sleeps until a minimum boot uptime, used as `ExecStartPre` to stagger kiosk/Jabra/user services. | Source exists in both `gway-ap-kiosk/kiosk` and `gway-jabra-recorder`; installed at `/usr/local/libexec`. | Bundle, but deduplicate ownership. Prefer one canonical owner, likely `gway-agent-ops` or `gway-rpi-ops`, with other repos referencing it as a dependency. |
| `guide` | Indexes host-local custom commands across local bin/libexec paths and provides descriptions/where lookup. | Installed at `/home/arthe/.local/bin`; only source-like evidence found is a man page/source inventory note, not a clear owning repo. | Bundle. Owner should be `gway-agent-ops` because it is the local operator command-discovery surface for the assembled box. |
| `arthexis` / `arx` | Host-limited shortcut that runs `/home/arthe/arthexis/command.sh` only on `gway-001`; `arx` is a symlink. | Installed at `/home/arthe/.local/bin`; source not found in split repos during this pass. | Bundle. Owner should be `gway-agent-ops` or a small host-shortcuts area in `gway-box`; keep it host-local and allowlisted. |

## Bundle First

These are most important for a rebuild because they affect boot, access, or
operator recovery:

1. `arthexis-readiness-watch`
2. `arthexis-post-upgrade-hook`
3. `prodigy-nmcli`
4. `guide`
5. `arthexis` / `arx`

## Already Covered By Split Repos

- `arthexis-usb-inventory` via `gway-field-usb`
- `arthexis-wifi-role` via `gway-ap-kiosk`
- `gway-system-notify` via `gway-lcd-sound`

## Needs Product/Privacy Decision

- `arthexis-rfid-energy-account-next`
- `arthexis-workgroup-user`

