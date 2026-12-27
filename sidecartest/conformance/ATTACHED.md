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

A passing candidate requires independent review of the host, release pin, commit and observation before any ledger update. No driver is bundled in a release. Keep missing, failed and unconfirmed paths disabled. Installation and activation require their separate approvals.

## The closed check

`attachedlive` holds a controller for the `hook` path of Claude Code 2.1.334 and of Codex 0.172.0, and one script that runs the whole check without an account:

```
bash sidecartest/conformance/attachedlive/run.sh <claude|codex> <new folder for the evidence>
```

It downloads the harness from its publisher and compares the published digest. It builds `ur` from this commit with a build overlay that exchanges two files of data and no code: `harness_attached_paths.json` with the one row switched on, and `api_hosts_v1.json` with the names of the test server in place of ours. `ur` signs the address of each service that it asks, so nothing between them could pass the requests on. The harness, `ur`, a test server, a pretend model and a made-up person then run in one container whose only network is its own loopback. The controller opens the harness in a terminal as a person does. It holds the session's turn at the pretend model, sends the task from a second computer, and watches it arrive.

It reads `submitted` from the harness's own record of the session, which names the Stop hook. It reads `received` from the session's next request to its model. Neither asks `ur`.

It also tries what must be refused: a hook from another process, a second session, a closed session, a copy with another version, the harness under another program's name, a second `ur` with the same hosts and every row open, and a wrong digest of the harness or the driver. The check fails if one of them gets a task.

The script writes `evidence.md` for the reviewer, with the hashes of both files. The released `ur` with its own two files is proven only by the reviewer's run with it. A run on a tree with uncommitted changes says that it is a rehearsal. The rows in the tree stay `open` until the reviewer has judged the evidence.
