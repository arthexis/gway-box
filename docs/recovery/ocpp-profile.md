# CSMS and Discover laboratory

The owner integration tests pin arthexis/ocpp-csms at faf50593118ce395b34b606ee295e0ecc303abbd.
Only the installed active storage observation and deployment lock path are
simulated. The evidence owner creates a real schema, takes an active WAL
snapshot and verifies an isolated restoration after the writer advances.
Discover persists, validates and restores its own durable redirect receipt.
No network rules, devices, service activation or live restoration are involved.

These adapters require authenticated owner modules, trusted private directories
and separately reviewed resource selection. They are not field admission or
global consistency proof. Select CSMS evidence once. Discover reads it but
does not own another copy. Keep routed HTTP policy and unit configuration in
the reviewed system scope. Do not infer any active schema from version order.
Do not replay transactions, apply firewall settings or change collector cursors.
