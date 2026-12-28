# Proposed local proposal-only authority on 001

Review only. No registration, owner consent, privilege rule or activation
is part of this change. The approved inactive Actions workflow and the
single-use backup delegation do not authorize this operation.

## Scope and review

The owner manager can attach one fixed post-install action to an approved
installation of Box 17ee6ac11ca04ef5b1df1289f936b7814d130471 on gway-001.
This is the exact #176 release. Check the reviewed head
f22ab6e65ec8ee66338a5d182230e8ebdc3f72a5 and offline CI run 52204939869.
The manager must authenticate the release and adapter independently.
Never use a mutable runner checkout, credentials, remote arguments, shell,
general systemctl access or a timer. Leave disabled if this local authority
or exact sandbox is unavailable.

The official inactive runner only publishes 37 runtime files and the Remote
receiver. The #176 owner play installs the runtime and can stage private
configuration under /etc. The proposed narrower operation needs neither
runtime installation rights nor write access to /etc. It uses a reviewed
immutable copy of the #176 composer, checks its embedded source closure
before importing, reads local configuration, and can create only the
private proposal in its own state directory. It cannot infer a dispatch
or enroll from a previous receipt. The #1299 backup delegation requires a
complete approved dispatch before it can exist. It is never a bootstrap.

Build offline from the reviewed adapter checkout with
`python3 -IB packaging/build-owner-proposal.py > candidate.tar` with
the pinned Git commit available. Reject partial archives. Independently
compare the complete adapter and release inputs against reviewed source.
No approval is generated. The manager must provision the release/ subtree
under /opt/gway-box-owner-review/17ee6ac11ca04ef5b1df1289f936b7814d130471
as a root-controlled immutable tree without writable ancestors, links or
additional inputs. The static unit is a separate review artifact. Require
the exact unit and no drop-ins or overrides. Never enable it at boot.

Only after explicit approval for this new scope, an authenticated owner
manager may supply /etc/gway-box/owner-proposal-approval.json as a root-owned
regular single-link 0600 file. Use Python json.dumps with sort_keys=True
and a trailing newline. The exact keys are operation = stage-001-owner-proposal-v1,
node = gway-001, revision = the above Box commit and adapter_sha256 = SHA-256
of the independently verified released proposal.py. A different adapter
or release requires a new review. Revocation removes the manager approval
or sets the protected receiver disabled marker while idle. Never clear
an in-progress claim. No remote principal can write this file.

The manager may then start only the static gway-box-owner-proposal.service
after the approved install, with no caller parameters. Verify the receipt
in the local unit journal and exit status. Missing/skipped is unconfirmed.
Created or unchanged refers solely to
/var/lib/gway-box-owner-review/owner-proposal.json (0600). No directory
is mounted for writing under /etc. Conflicting input returns input-drift
without replacing the file. Existing configuration is preserved. Refusal
returns a fixed nonzero receipt. Do not authorize a backup from any result.
Inspect uncertain outcomes before invoking again. The owner must independently
validate the effective profile, selection, service plan, enrollment, current
media custody and admission before any separate activation.

## Evidence still needed for the eleven unresolved 001 resources

Use private owner handoffs through the existing selection composer. Bind
each to the reviewed baseline, responsible owner, repository and immutable
revision. Review live ownership separately before promoting any selectors.
These are required inputs, never discovery defaults.

| Resource | Local evidence from the responsible provider |
| --- | --- |
| boot-root | Box root and firmware closure, package and boot configuration, explicit native database exclusions and offline boot reference validation |
| node-identity | Box protected identity and network configuration inventory, restore permissions and credential custody without exporting secrets |
| agent-state | AgentOps durable workspace and task export with its native clean-cut rules for pending requests, no historical replay |
| remote-receipts | Remote receipt and registration export with native validation, distinct from disposable requests |
| csms | CSMS authoritative local database selection, schema and native restore check, no live charging operations |
| postgres | PostgreSQL owner inventory of database names, roles, globals and extensions with verified logical restore or separately reviewed client-only variant |
| reports-cursors | Reports local journal and cursor export, reader bindings and restart semantics, without claiming remote Collector state |
| desktop-blobs | Remote retention decision and omission contract, default exclusion of private pixels unless separately approved |
| arthexis-state | Arthexis owner inventory of referenced media, application state and database relationships with restore coverage |
| kindle-state | Kindle owner complete selectors and exact worktree mapping including state and devices, archive-only disposition and no import |
| peripheral-config | Component owners' declared persistent settings and exclusions for volatile device state, verified offline without device interaction |

The remaining twelve historical path hints are also unverified. Never
promote them automatically. The handoffs, owner approvals, system reviews,
capacity model, mappings and enrollment are distinct from the private
proposal. No artifact produced here is a certificate of completeness.

## Single installation path for subsequent revisions

Prefer the existing Box owner play install-owner-review-001.yml for an
authorized installation that includes private proposal generation. It
calls the composer once after runtime installation. Never chain it with
the static unit. Preserve the prior unit's draft, pending local review
and disabled state. A preserved status does not establish draft validity.

The Remote deployment declaration or reviewed owner job authenticates
the caller and limits node, operation and revision. The OS installer
must already have permission for this exact play. The inactive-only
workflow pinned to #174 does not. Review the fixed play and its complete
source closure before changing that allowlist. Run only authenticated,
immutable inputs under the installer identity. Return only composer
status and activation flags. Do not install another consent marker or
require a service start for this installation path.

Unprivileged inventory can describe the public catalog. Only the local
installer can compare private choices, policy, site and amendments and
publish a private draft. Dispatch approval, live device admission and
one-use write authority remain separate from proposal generation.
