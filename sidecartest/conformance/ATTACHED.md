# Attached session delivery checks

Use the synthetic checks for local development. They exercise both MCP handshakes for six harnesses, the process ancestry of a hook, the delivery operations for the pinned paths and the fallback order after failure. They leave release permissions unchanged.

## Operator witness

Only an authorized release host runs `TestAttachedLivePath`. Use a separate run for each peer. The operator supplies two reviewed local executables. A missing setup leaves the live check open. A partial setup or a changed executable fails the probe.

| Input | Required value |
|---|---|
| `UR_CONFORMANCE_ATTACHED_PEER` | Exact peer from `harness_attached_paths.json`, including version and path |
| `UR_CONFORMANCE_HARNESS` | Absolute physical path to the pinned harness |
| `UR_CONFORMANCE_ATTACHED_HARNESS_SHA256` | Reviewed SHA-256 of that executable |
| `UR_CONFORMANCE_ATTACHED_DRIVER` | Absolute physical path to the release operator’s local controller |
| `UR_CONFORMANCE_ATTACHED_DRIVER_SHA256` | Reviewed SHA-256 of that controller |

The test starts the controller directly with a temporary working directory, HOME and TMPDIR. It sends one JSON object on standard input. The object contains `target` with `binary`, `version` and `path`, the selected executable path in `harness`, its digest in `image` and a fresh synthetic `marker`. The driver must verify the actual image and version, establish the authorized session, observe the adapter submission and the receipt independently, then stop its test processes. It must fail on missing evidence, uncertain submission or duplicate delivery. It may use only the documented path at the requested rank.

Return a single JSON object on standard output with the observed `target`, `image` and an ordered `observations` array. Every entry includes the same opaque `session` identifier. The first event is `ready`. The second is `submitted` with the observed `operation` and `marker`. The third is `received` with the marker observed at that session. See [the per-path expectations](attached_live_test.go). Return no user conversation, credentials or other process output. The standard release test timeout and output limit apply.

A passing candidate requires independent review of the host, release pin, commit and observation before any ledger update. No driver is bundled. Keep missing, failed and unconfirmed paths disabled. Installation and activation require their separate approvals.
