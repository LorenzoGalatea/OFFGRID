# Rust backend

Own the domain model, policy validation, counters, unlock states, persistence and
service contracts. Keep domain code independent of Tauri, systemd, compositors
and privileges. Inject clocks and storage for tests. Coordinate contract changes
with Linux, frontend and security.

- Validate and persist the configured unlock delay before activating a lock.
  Accept durations from one minute to 24 hours. Enforce expiry and confirmation
  in the authority. Cover reboot, clock anomalies, concurrency and save failure.
- Keep package removal opt-in and managed by the lifecycle authority. Preserve
  active policy and pending requests on upgrade.
- The configured desktop UID can save its own encrypted Password Handler vault.
  The service still checks the active lock and current master or keyring secret.
  System policy writes continue to require administrator authentication.
- Represent website filtering, custom domains and SafeSearch requests separately
  from what the Linux adapters and managed browsers can enforce.
