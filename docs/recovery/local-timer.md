# Local backup timer — uninstalled source contract

Part of [#3](https://github.com/arthexis/gway-box/issues/3), P1 scheduling
and P4 packaging. Use systemd rather than cron on the Raspberry Pi: the
timer can express an exact calendar date or local daily calendar, names a
single service for both schedules, and exposes invocation status in the
local journal. No Internet, Watchtower or ChatGPT is required to evaluate it.

**This increment does not install, enable or start a timer, run a live backup,
change the legacy service, or touch media.** The current `backup run` still
defers because no authoritative live admission/runner is implemented. An
invocation is not proof of a successful backup.

## Render a plan

Prepare a private copy of the v1 policy, explicitly choose `enabled: true`,
set `schedule.time`, `schedule.timezone` and the same-day `schedule.window_end`,
and estimate duration in seconds. The committed example stays disabled.
An enabled policy is needed to render units, not an authorization to install
them. For example, for a one-time noon opportunity (choose a future date):

```sh
python3 -B scripts/gway-box.py backup timer-plan \
  --policy /private/recovery-policy.json --estimated-seconds 7200 \
  --scheduled-date 2030-01-15
```

For recurring opportunities, replace `--scheduled-date 2030-01-15` with
`--scheduled-daily`. The policy supplies the local start time in both cases;
there is no separate timer clock setting. A one-shot at 12:00 America/Monterrey
on 2030-01-15 renders `OnCalendar=2030-01-15 18:00:00 UTC`. Daily plans retain
the IANA timezone in the calendar expression rather than assuming the host
timezone or a fixed offset. Ambiguous/nonexistent local boundaries reject
one-shot planning and fail closed during a daily invocation. Past one-shot
dates and estimates exceeding the window reject before any units are rendered.

The JSON output includes `units` with `gway-box-backup.timer` and
`gway-box-backup.service` contents and the SHA-256 of the exact policy bytes.
This is an inspectable plan on stdout only. Exit 0 means plan rendered,
3 means deferred, and 2 means rejected. The plan explicitly reports
`admitted=false`, `activation_authorized=false` and `live_runner_available=false`.
Both modes use the same unit name; do not install a parallel timer for the
same backup. No secrets, target identifiers, policy body or custom commands
are embedded in the unit.

## Invocation contract

The proposed installed release and policy paths are fixed at
`/opt/gway-box/scripts/gway-box.py` and `/etc/gway-box/recovery-policy.json`.
These are packaging targets, not a claim about the current host. Future
installation must pin a reviewed release and protect these paths from
untrusted writers; install the exact policy bytes used in the plan. The
generated development service is hardened, denies physical device access
and permits writes to its private opportunity state directory only. It is
not suitable for a real backup writer unchanged.

- `AccuracySec=1s` and no random delay request near-exact dispatch; systemd
  is not a real-time scheduler and cannot guarantee a particular second.
- `Persistent=false` disables catch-up after downtime. The run gate also
  rejects invocation before the opening or 60 seconds or more after it,
  after a one-shot date, when the actual remaining window is too short,
  or if the bound policy bytes change.
- At a valid opening, the service uses `backup run` just like manual
  invocation and reports a deterministic scheduled slot key. It still
  returns 3/deferred without authoritative local reservation. A successful
  render or clock trigger is never an admission or a backup completion.
- Systemd serializes activation of the same active service. The generated
  development unit passes a fixed private state directory,
  `/var/lib/gway-box-opportunities` (mode 0700), to `backup run`. Only an
  eligible scheduled invocation writes a mode-0600 immutable redacted
  **deferral** receipt, keyed by the opening in UTC independent of the
  policy digest and one-shot/daily mode. An exact duplicate returns the
  existing outcome; changed policy, changed duration, partial/unsafe state
  or write/sync failure defers without overwriting the prior record.
  A missed, early, or policy-drifted trigger does not create a receipt.
  Direct manual/dry CLI calls without the state argument remain read-only.
  The receipt is not a reservation, a completed backup or a replayable
  authorization. It must not be used to authorize media writes.
- Actual runner integration still needs authoritative reservation acquisition,
  durable in-flight/terminal execution outcomes, retry and crash recovery,
  and verified last-good receipts. This timer has no automatic retries.

Before activation: reconcile the live legacy timer, package reviewed units
idempotently, validate exact owner reservations, implement the real backup
runner and durable scheduled outcomes, and explicitly approve installation,
activation, and the selected media strategy. No live service or nightly
activation is authorized by rendering the plan.

## Split Ansible installation (inactive development package)

`packaging/ansible/install-timer-runtime.yml` copies only the five timer CLI
sources and schema to the reviewed fixed path. It does not read a private
policy or install any service/timer. `install-timer.yml` independently
preflights a private policy and future calendar, copies exactly those policy
bytes (0600), renders/verifies the two units and leaves the timer disabled
and inactive. The runtime-only installer does not create an opportunity state directory;
systemd creates the fixed directory only when the unit is invoked. A real
installation rejects unsafe existing state rather than repairing permissions.
Both plays can be staged offline in an existing private 0700
directory owned by the invoking operator, with `box_timer_stage_root` rather
than `box_timer_install`. Check mode is preflight-only, never writes. For
example (private policy input must be a regular 0600 file):

```sh
ansible-playbook -i localhost, packaging/ansible/install-timer-runtime.yml \
  -e '{"box_timer_stage_root":"/private/timer-stage"}'
ansible-playbook -i localhost, packaging/ansible/install-timer.yml \
  -e '{"box_timer_stage_root":"/private/timer-stage","box_timer_policy":"/private/policy.json","box_timer_estimated_seconds":7200,"box_timer_scheduled_date":"2030-01-15"}'
```

System install requires an explicitly authorized existing root deployment
operator on `gway-001`, a verified review/CI-pinned source checkout and
`box_timer_install: true` instead of the stage root. The playbooks neither
request privilege escalation nor create a sudo grant. They reject an active
or enabled GWay Box timer/service, unsafe filesystem paths, and policy drift.
No change to the legacy one-shot timer is made. A real unit installation
reloads systemd only after unit verification, then verifies the new timer
remains inactive and disabled. Unit activation and the actual backup writer
are still separate acceptance gates; installing this package is not a backup.
