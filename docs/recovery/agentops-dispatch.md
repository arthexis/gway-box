# Offline AgentOps dispatch evidence

This optional adapter covers only issue dispatch. It has no authority to
activate services, authorize restart, complete a group backup or change
installed manual or scheduled admission. It never inspects provider storage.
The owner must keep the affected source or target offline during each operation.
Use a reviewed isolated Python environment with the AgentOps wheel from
477e87f758f0292aa6ae8f49506a96e79b42e6c1. Run as the non-root installation
owner with absolute canonical paths and private directories.

    python -IB scripts/agentops-dispatch.py capture /source/dispatch /evidence/backup

Require exit zero and inventory_captured. Preserve the opaque artifact and
retain the receipt with its digest and identity count independently in the
authenticated recovery record. This proves only a copy of the provider's
inventory at capture. Do not reuse an output path after a failure.

At cutover, after the final possible submission, obtain a separate capture
from the authoritative surviving producer. Verify the source, generation,
submission history across relevant nodes and coverage through cutover.
Distinct files and hashes alone cannot establish freshness or completeness.
Without this evidence keep the affected dispatch offline.

    python -IB scripts/agentops-dispatch.py restore /staged/dispatch /evidence/backup \
        --sha256 "$BACKUP_SHA" --identities "$BACKUP_COUNT" \
        --cutover /independent/cutover --cutover-sha256 "$CUTOVER_SHA" \
        --cutover-identities "$CUTOVER_COUNT"

The adapter asks AgentOps to apply both inventories in order to disposable
state. The provider rejects missing identities even for equal counts. Only
then does the provider apply the cutover inventory to the offline target.
On failure or interruption retain evidence and repeat offline with verified
inputs. Some non-replay records may already be present. Neither exit zero
nor replay_suppressed authorizes activation. Even zero unknown reports cannot
prove every external effect. Keep the affected dispatch stopped pending
independent reconciliation of destination audit records against invocation,
payload and result. Do not retry ambiguous effects. Only the owner can
authorize new work after review. Other resources receive no admission change.

The v1 producer cannot attest to a complete cross-node submission history
or issue a signed activation decision. Automated activation remains outside
this adapter. An independent inventory and owner review are operational
prerequisites. No existing recovery gate is replaced.

An empty destination can receive a verified nonempty inventory. An empty
source or zero-identity import remains unverified for AgentOps dispatch only.
Version 1 provides no independent proof that the producer was never used.
A new installation and a rolled-back or missing history must therefore be
treated alike. Do not synthesize an empty receipt. Obtain independent history
or a future owner attestation of non-use before considering activation.
