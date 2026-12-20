# Enrolled recovery media preflight — source-only P3

For issue #3. This is the Box policy layer, not a replacement for GWay RPi Ops
partition/image/inspection primitives. It never opens a block device, mounts,
formats, partitions, runs commands or admits a backup.

The previous USB reader is not the card. An enrolled, already-prepared
GWay-001 FAT/ext4 card needs independent private enrollment: exact disk size,
model, reader serial, both partition numbers, exact partition sizes, filesystem
types, filesystem UUIDs and PARTUUIDs. Do not commit these identifiers or
automatically enroll a device merely because it appears as /dev/sdb. Blank
media preparation requires a separately reviewed step. Actual operator
identity/approval, reliable enrollment and authorization remain independent
from the shape of the enrollment document.

`scripts/recovery-media.py` compares that private record against a complete
read-only structured device observation:

    lsblk --json --bytes --tree --output PATH,TYPE,TRAN,SIZE,RO,MODEL,SERIAL,FSTYPE,UUID,PARTUUID,MAJ:MIN,MOUNTPOINTS

The matcher uses the reader only as a candidate filter. It requires the two
matching enrolled partitions, globally unique filesystem/partition identifiers,
unambiguous whole-disk topology, unmounted/writable target, and resolved and
distinct root and Bastion unlock device bindings. It rejects partial or
ambiguous observations, changed layout and extra descendant devices. A
recheck under the same caller scope compares the current private evidence,
including the transient kernel device numbers of the target and protected
devices, with the original match. The public status excludes paths, serials
and partition identifiers. Only the exact protected private input and
synthetic fixtures should be used; no live enrollment is done here.

Important limitations: lsblk is a point-in-time metadata view, not a held device
handle, all-mount-namespace/holder/swap proof, or cryptographic physical
identity. An offline clone of a card can reproduce filesystem and partition
identifiers. Guard the enrolled physical media independently, hold the appropriate
reservation and device binding, recheck immediately before any authorized
write, and fail closed on hotplug or changed topology. Add independent
read-only host checks for mounts/holders/swap, actual free space and filesystem
health, prior last-good preservation, and correct boot references. Do not
infer capacity or generation preservation from total device size or a match.
Use logical capture; never sector-clone a larger source onto a smaller target.
The returned flags deliberately report no admission, write authorization,
capacity verification or last-good preservation. A verified separate prior
generation or supported transactional strategy is still required. This
increment does not introduce a writer or activate a timer.
