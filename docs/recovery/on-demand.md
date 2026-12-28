# Requested backups

Box has no internal scheduler. An authenticated administrative request supplies
one execution identity. Installation, profile refresh and preview never start a
copy. External automation must use the same authenticated operation. No cron
entry or timer is installed. The writer is static and cannot issue a request.

Existing policy bytes remain pinned. Legacy enabled and schedule fields are
validated for format and discarded in memory, regardless of their previous
values. This does not change storage, source, profile or exclusion decisions.
The scheduled_date field in older receipts is retained for provenance only.
A scheduled invocation is rejected, never converted to a new manual request.
Legacy module locations remain inert to overwrite prior code on upgrade.

The 001 receiver binds a fresh four-hour budget to the exact request and
selected medium. The deadline starts at issuance and cannot be extended by
restart. Remote revocation, local receiver disablement, OS checks, exclusive
consumption and physical custody remain mandatory. No old grant is promoted.
Check the consumed and terminal receipts before considering any further action.

Upgrade the inactive receiver and runtime together. Confirm any pre-existing
timer is inactive before installation. Roll back only to a matched reviewed
pair with timers off. Preserve raw policy, decision pins, claims and receipts.
An old release may reject a policy without the old fields. Restore the
original unchanged policy for that release without enabling a schedule.
