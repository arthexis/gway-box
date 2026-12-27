# Proposed Box deployment on gway-001

This source is dormant. No enrollment, grant, service, trigger, timer, backup
or profile is provisioned. No live acceptance has taken place.

## Trust and delivery

* Keep the ordinary authenticated Watchtower deployment route, preview,
  exact revision binding, operator approval and terminal status. Remote
  owns transport. Never use a node shell or a detached fallback. A pending
  backend outcome must be reconciled by its owner before dispatch.
* The release is Box 1242f787b00f6fbc4886d788c60d927ca5112244 (#169).
  The adapter itself must be separately reviewed and packaged at its own
  exact commit. The artifact producer must use the 40 pinned Git blobs under
  source/ and the reviewed packaging/box-deploy.py as box-deploy in
  /opt/gway-box-deploy/1242f787b00f6fbc4886d788c60d927ca5112244/.
  Build offline with `python3 -IB packaging/build-box-deploy.py > candidate.tar`
  from a repository containing the pinned commit. Discard partial output on
  error. Authenticate the complete artifact through the existing release
  process. Keep review/ separate from installation. The two review files
  are candidates only. Never extract the archive directly into the host.
  Publish by a trusted owner only. Use root-owned non-writable directories
  for the entire chain and regular root-owned files, mode 0755 for the
  runner and 0644 for inputs. Keep this versioned tree immutable. An
  installed runtime match covers the 37 declared files only.
* Render the provider manifest offline with the adapter's --declaration
  option. Use the existing root-owned installed-provider lifecycle for
  box.json only after approval. The broker receives no user arguments.
  Discovery exposes zero tools. Registration is an authorization change.
* A non-root broker also requires a separately approved machine policy
  limited to the authenticated deployment identity, the exact root-owned
  runner path and digest, **zero arguments**, clean environment, root:root
  and the declared working directory. Provision through managed owner
  policy only. Never authorize Python, Ansible, wildcard commands or
  environment overrides. This PR supplies no such grant. Any principal
  sharing that local identity could invoke the same fixed operation.
  If the operator identity cannot be isolated, leave this disabled.
* Require the normal inactive install window, no ongoing backup or
  competing publication, and a previously reconciled Watchtower path.
  The existing playbook checks unit inactivity. File publication is
  non-atomic. Interrupted or uncertain results require owner inspection
  against the exact closure before further use. Do not replay automatically.
  Service activation, release of private provider bindings, profile approval
  and media authorization remain separate.

## Offline tests

Run python3 -IB -m unittest discover -s tests -p test_box_deploy.py.
Tests simulate the operator and installation boundaries without invoking
sudo, systemd or Ansible. The regular offline Ansible suite covers the
existing playbook. These tests cannot establish live operator authority.

## Managed owner handoff

The broker must already support the dedicated non-login identity
`gway-box-deploy` without granting a shared operator the ability to impersonate
it. The current shared user manager does not establish this isolation.
Do not edit the proposed rule to name the shared account. Stop if the
authenticated operator channel, dedicated identity or backend receipt is
unavailable. Neither Box nor this package creates accounts or modifies Remote.

After verifying the artifact and immutable owner paths, the approved
configuration manager must validate review/gway-box-deploy with visudo,
check for conflicting effective grants and provision only the digest-pinned
zero-argument command on gway-001. The reviewed runner also checks the
dedicated non-root identity. A sudo descriptor must resolve to the same
installed inode. The review files are not automatic configuration inputs.
The Box owner must publish review/box.json atomically as root-owned
/etc/gway-mcp-providers/box.json via its managed installer only after those
conditions hold. Check discovery and preview for the exact revision before
any invocation. Keep the declaration absent if configuration is incomplete.
No use of a shared shell, no timer changes and no media operations.

Compatibility requirement: the target policy parser and executor must support
command digests and CWD. Ubuntu 26.04's sudo-rs parser rejected the digest
in testing. Keep those hosts ineligible. CI exercises the actual packaged
rule with reference sudo on Ubuntu 24.04. Verify the active host parser
independently before provisioning. Never remove the digest for compatibility.
