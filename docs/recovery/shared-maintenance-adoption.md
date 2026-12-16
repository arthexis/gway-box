# Canonical maintenance exclusion — adoption boundary

The Box adapter reuses the proposed [GWay Remote maintenance-lock V1](https://github.com/arthexis/gway-remote/blob/main/docs/maintenance-lock-v1.md) pathname, effective UID identity, flock lifetime and uncertainty gate. It creates no second namespace and never uses the reference SQLite journal as production admission authority. It is not wired to a live caller.

The upstream document is still a proposal. The lock only excludes cooperating installers; it does not exclude active Codex/operator work, charging, deployments or other uninstrumented producers. The upstream GWay Reserve repository was unavailable (404) to the current connection; its pinned source in the existing consumer was previously reviewed, but a canonical global backup resource and bilateral coverage were not demonstrated. Do not create one unilaterally.

Before live adoption: confirm actual host/UID and all overlapping entrypoints in their owning repositories, choose a reviewed shared admission contract for work versus backup, recheck protected workload state under the shared authority, prove supervisor lifetime and durable uncertainty after abnormal exit, and add independent runtime acceptance. Box does not expose claim, execution, uncertainty clearing or forced unlock CLI. The lock module alone does not certify crash reconciliation or permission to perform backup effects.

Tests use only disposable state directories. No node, media, timer or production lock has been accessed.
