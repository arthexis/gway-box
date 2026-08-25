# Helper Bundling Review

This file summarizes host-local helpers that were initially unconfirmed during
the `gway-001` rebuild inventory. The decision for each helper should be one of:

- bundle through an existing owner repo
- move into a better owner repo
- keep as private/local customization
- remove from the rebuild target

## Decisions

| Helper | What It Does | Current Evidence | Recommended Decision |
| --- | --- | --- | --- |
| `arthexis-post-upgrade-hook` | Manages one-shot executable hooks under `/home/arthe/arthexis/.locks/post-upgrade.d`; supports listing and installing named hooks. | Installed at `/home/arthe/.local/bin`; only referenced as a source gap in `gway-rpi-ops` rebuild inventory. | Remove from the GWAY rebuild bundle. Do not create a GWAY owner repo for it. |
| `arthexis-readiness-watch` | Measures boot/readiness timing against local Arthexis HTTP, tracks state, and can file high-priority GitHub issues after repeated regressions. | Installed at `/home/arthe/.local/bin`; system service/timer live; referenced as a source gap in `gway-rpi-ops`. | Remove from the GWAY rebuild bundle. |
| `arthexis-rfid-energy-account-next` | Waits for the next RFID scan and enrolls it as an Arthexis energy account card, with LCD/sound feedback and label allocation. | Installed at `/home/arthe/.local/bin`; no split-repo source found in the local search. | Remove from the GWAY rebuild bundle. |
| Retired suite-account helper | Ensured an Arthexis checkout had a staff/superuser account for a local group name, optionally setting email/password. | Formerly installed at `/home/arthe/.local/bin`; no split-repo source found in the local search. | Remove. Future rebuilds should use only the admin email for notifications and should not preserve retired group terminology. |
| `arthexis-usb-inventory` | Inventories USB storage devices, applies local claim rules, and writes current device state. | Source and systemd templates are in `gway-field-usb`; live claim rules stay local/redacted. | Bundle via field ops: `gway-field-usb`. Private `/etc/arthexis-usb/claims.json` remains customization. |
| `arthexis-wifi-role` | Manages AP/uplink Wi-Fi role, preferred client connections, failover state, and NetworkManager dispatch triggers. | Source, env template, systemd units, and dispatcher hook are in `gway-ap-kiosk`. | Bundle via AP kiosk: `gway-ap-kiosk`. Actual NM profiles and local env values remain customization. |
| `prodigy-nmcli` | Wraps `/usr/bin/nmcli`; before bringing up `PRODIGY`, ensures AP password rotation helper has run. | Installed at `/usr/local/bin`; referenced by `gway-ap-kiosk` AP reveal docs. | Do not include in future GWAY rebuilds. It is original `gway-001` compatibility only. |
| `gway-system-notify` | Sends system notification email using USB-gated runtime SMTP credentials. | Source and install docs are in `gway-lcd-sound`; used by event sound/mail/examine paths. | Move under whichever repo owns admin email. If none owns admin email yet, make this helper the seed/source for that admin-email repo. |
| `gway-boot-stagger-until` | Sleeps until a minimum boot uptime, used as `ExecStartPre` to stagger kiosk/Jabra/user services. | Source exists in both `gway-ap-kiosk/kiosk` and `gway-jabra-recorder`; installed at `/usr/local/libexec`. | Create a dedicated `gway-boot-stagger` repo and have other repos depend on it instead of carrying copies. |
| `guide` | Indexes host-local custom commands across local bin/libexec paths and provides descriptions/where lookup. | Installed at `/home/arthe/.local/bin`; man page exists locally. | Create a dedicated `gway-guide` repo. |
| `arthexis` / `arx` | Host-limited shortcut that runs `/home/arthe/arthexis/command.sh` only on `gway-001`; `arx` is a symlink. | Installed at `/home/arthe/.local/bin`; no active source references found outside inventory docs. | Preserve in `gway-agent-ops` only if active use is later proven; otherwise delete from the rebuild target. |

## Bundle First

1. `guide` through the dedicated `gway-guide` repo.
2. `gway-boot-stagger-until` through the dedicated `gway-boot-stagger` repo.
3. Admin-email notification ownership, using `gway-system-notify` as the seed if
   no existing repo owns that surface.

## Already Covered By Split Repos

- `arthexis-usb-inventory` via `gway-field-usb`
- `arthexis-wifi-role` via `gway-ap-kiosk`

## Removed From Future GWAY Rebuilds

- `arthexis-post-upgrade-hook`
- `arthexis-readiness-watch`
- `arthexis-rfid-energy-account-next`
- retired suite-account helper
- `prodigy-nmcli`
- `arthexis` / `arx` unless active use is proven
