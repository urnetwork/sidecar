# Support in the first release

The support conversation, operator commands and log registry implement DESIGN-COMPUTE.md §28.
The source build keeps the release switch off pending owner item 16. The local support log works independently.

## M11: the support log (built)

| Piece | Where |
|---|---|
| The registry's component assignments, shared fields, enums and buckets | `support/registry/common.yml` |
| Each component's codes, fields, enums and version | `support/registry/<component>.yml` |
| Generated code constants, enum types and field constructors | `support_log_registry.go` and `support_log_registry_<component>.go` |
| The typed API, `supportLog.Event(code, fields...)`, and the ring: segments of CRC-framed records, 7 days or 8 MiB, written by one goroutine, never blocking a caller | `support_log.go` |
| Bundles: the window, per-bundle salted tokens, the header, the 4 MiB bound, the manifest | `support_log_bundle.go` |
| The vet analyzer: every write passes a code constant and that code's constructors, directly | `check/support_log_test.go` (sidecar), `sdk/sidecar_support_log_vet_test.go` (sdk) |
| The canary corpus, driven through every field of every code and the bundle's header, scanning rings, bundles and their JSON | `support_log_canary_test.go`; each component calls `registerSupportLogCanaryDriver` from its test file's `init` |
| The daemon's ring, `<state>/support-log`, with `daemon.started` and `daemon.stopped` | `cli/cmd_support.go`'s `startUrSupportLog`, called from `cli/cmd_daemon.go` |
| The app's ring, under the sdk Sidecar's state directory, with `app.started` and `app.stopped`, opened deferred (`SupportLogArgs.Deferred`) and started once the instance opens, so a locked or failed key store's sidecar creates nothing there | `sdk/sidecar_support.go` |
| `ur support logs [--json]`, printed on /dev/tty alone, refused to a caller under a harness | `cli/cmd_support.go` |
| Settings | `support_settings.go`, `SidecarSettings.Support`; the process's ring is `SidecarSettings.SupportLog` |

To add a code under QD-1693, edit its component's registry file. Each component number is permanent.
Component number `n` owns the IDs from `n*1000` through `n*1000+999` and the common file uses block 0.
Assign each new code, field and enum value a distinct unused ID in that block. In `enums`, list each value
as `number: name`. Codes may use fields from their component file and the common file. Prefer names
that include the component for local fields and enums so their generated names stay distinct.

Increase the edited file's version when adding definitions. The bundle header keeps one registry version,
the sum of the common and component versions. The v2 assignments in `support/registry.yml` are frozen for
compatibility. They keep their numbers, including the enum ordinals and bucket positions. The checker
also holds each bucket's label and boundary, so old ring records render as they did in v2.

Regenerate and commit the owning component's generated Go file with the YAML change. For shared changes,
regenerate the common file.

```sh
SIDECAR_REGENERATE_SUPPORT_LOG=1 go test -tags sidecar_check -run '^TestSupportLogRegistryIsCurrent$' ./check
```

Readings, each changing no format the design fixes:

- **Tokens.** §28.7 gives a token as the first 8 bytes of HMAC-SHA256 of an object's id under a salt drawn for each
  bundle. The ring must hold no byte of an id (the canary corpus), so it keeps HMAC-SHA256 of the id under a key of its
  own (16 bytes), and a bundle's token is the first 8 bytes of HMAC-SHA256 under the bundle's salt of that: a token
  still relates a bundle's events, no two bundles share one, and the key never leaves the device.
- **Buckets.** The registry states the count, duration and size buckets itself, so a bucket's edge is the format's
  and changes by a reviewed diff with the registry's version; counts are FB section 10.3's occurrences with 0 before.
- **Versions.** A version field keeps digits and dots, an optional leading v, and a build suffix of lowercase hex after
  `+` or `-`; anything else reads `invalid`, so no word reaches the ring through one. The header's channel is one of
  stable, beta, nightly and development, else `other`; ur has no channel variable yet, so it names none.
- **Bundle format.** gzip'd JSON, `{"format": "urnetwork-support-log-bundle-v1", "header": {...}, "events": [...]}`,
  each event `{t, component, code, severity, fields}` in the registry's words.
- **The analyzer** is a check rule over every module's non-test files (make check and landcheck run it), not a
  `go vet` tool: a vettool needs golang.org/x/tools as a direct requirement, whose go.mod line only CARCH-M11-02 edits
  (CONTRACTS C-28).

## Device and service

The release pipeline controls the `support` boolean in `infer_manifest.json`. A missing switch, an invalid
manifest or an explicit false keeps submission, reporting, the push subscription and the skill disabled.
`ur support logs` and `ur support export` without an entry still work locally.

The device reads the support destination and subprocessors from the latest verified policy. A new staging
policy uses the reserved host `feedback.staging.example` and an empty subprocessor list unless its change
set supplies a destination. A later change can replace or remove that line. Production rejects this synthetic
host. The staging fixture uses loopback TLS and synthetic data only. Each client sends to its policy's host
over the service TLS transport and refuses redirects.

The device checks the verified network block, the person's settings and their current support disclosure
acknowledgment on the sending path. Its credential scan reads the compute custody registry through
`Sidecar.SecretMatcher` and fails closed on an unreadable source. The feedback audience has its own
scopes and short-lived service token. A refusal discards that token. The outbox preserves a clean new
text draft while waiting for the first signed host and rechecks the disclosure and destination before sending.

| Piece | Where |
|---|---|
| Kind 27 `support_send` at CanonicalAction version 5: field 80 `SupportFields` (81-89 reserved), its row and checks, field 70's rules `private_data` (15) and `attachment` (16) | `protocol/record.proto`, `approval_compute_support.go`, edits to `approval_compute_kinds.go`, `record_action_rules.go`, `sidecar_gate.go` |
| Kind 30 `support_message`, `SupportMessageBody`, its team projection with no V: field, and its rules in `RecordBodyValidate` (caps in `RecordBodySettings`) | `protocol/record.proto`, `record_kind.go`, `record_body.go` |
| The client: §28.6's checks in order, the gate (W or kind 27), §28.14's limits, the outbox with its retries under one client_ref, the service's transport over TLS to the policy's host alone, the member's events by a cursor, kind-30 entries, enumerated updates | `support_client.go`, `support_state.go`, `support_service.go`, `support_form.go`, `support_body.go`, `support_sources.go` |
| The client as a Sidecar's compute component | `support_component.go` |
| The files a message names: an agent's beneath one root through `os.Root`, the person's where they name them; the run a caller's ancestry binds | `support_files.go` |
| `ur support export`'s archive, and FB section 10.3's enumerated report | `support_export.go`, `support_report.go` |
| MCP's `support_send` (O, with `files`), `support_list` (R), `support_read` (R, tainting first) and `ur://support/urnetwork` | `mcp/tools_support.go`; §16.5's rows in `mcp/catalog.go`, listed unbuilt while the switch is off |
| `ur support`, `show`, `send`, `watch`, `delete`, `settings`, `set`, `logs --sent`, `export` and `report` | `cli/cmd_support_conversation.go`, `cli/cmd_support.go`; `cli/UI.md`'s section |
| The apps' `Support()`: Conversation, Send, Delete, Logs, Settings, SetSettings, AddListener, on the local core and, remotely, over ur daemon's support methods | `sdk/sidecar_support_conversation.go`; `sdk/sidecar_backend.go`'s `dialOwn` |
| The skill's text | `skill/sidecar-support/SKILL.md`, embedded by `support_skill.go` |

Readings:

- **client_ref under kind 27** (QD-1398, the owner's answer to `support-skill-kind27-client-ref`). Field 3 hashes the
  SupportBody posted, which names its client_ref, so the client_ref is fixed when the message is built (the run's for a
  Harness run, random otherwise) and the use's effect key maps to it in the outbox. The decider and its tier are posted
  beside the body: a kind-27 body names neither, and every post carries `Support-Tier` and `Support-Approved`, which the
  effect takes from the decisions its use spent: the person's where one is a device's, a presence key's or the harness
  prompt's, released; the classifier's otherwise, channel 4's and any decision that does not parse, agent, so a
  person's approval is claimed only where a decision shows one. The effect moves nothing unless the stored action's
  field 3, and the decided action's where it is kind 27's, hashes the body the outbox holds.
- **Kind 30 as a message leaves** (§28.6's outbox row, §28.12). The sent entry is written once, before the first post:
  its entry the item a follow-up continues or none, its seq 0, the bundle's whole manifest; the outbox item keeps that
  it was, so a retry writes none, and a crash between the write and its mark writes it twice, which its client_ref
  joins. The post's answer is recorded as a received entry, the acknowledgment the client_ref joins, with no text (the
  sent entry holds it), only where the view did not hold the message, so a lost answer whose events came first records
  it once. A received event's label past its cap is cut at a character's edge and a fixed_in past its cap left out,
  so the service cannot keep an event off the record by its size.
- **Files.** An agent's are read beneath one root, the MCP session's run's worktree where a hook bound one, else the
  harness's working directory, and a harness process's run's worktree for `ur support send`, through `os.Root`, so `..`
  and links cannot leave it; an absolute name is taken only beneath it. `ur support send --attach` names each file by
  its absolute path and the daemon reads it, since three 10 MiB files cannot ride the daemon's 4 MiB request; a harness
  process's inline bytes are refused, so an agent's file is always the daemon's read. The apps' files ride the request,
  within that bound, which the remote backend cannot pass.
- **Export.** A zip: README, `item.json` and `messages.txt` for an item, and each of this device's messages on it the
  outbox keeps (`body.json`, its bundle, its files); one message by its client_ref, for one with no entry yet; with
  neither, the next bundle alone, from the daemon's ring, which needs no network or conversation. At most
  `ExportMaxByteCount`, 40 MiB, so the control reply stays within ur's 64 MiB answer; ur writes a new file, never over
  one; refused under a harness, as `logs` is.
- **Report.** FB section 10.3's closed schema, filled from the registry and the ring, which must hold the code
  (`not_found` otherwise, a code the registry does not name too): registry version, component, code, severity, FB's
  occurrence bucket and the first day, ur's format-checked version, OS and arch, the sender and the disclosure version;
  posted from the outbox, tier auto, on the person's limits. The person's at a terminal, confirmed; an agent's needs
  FB's `feedback.auto` grant, the person's own (support_auto.go; DESIGN-COMPUTE §28.6), and is refused
  `grant_required` (registry version 2 adds the value) without one that covers it. The network's indexer enclave, which
  is no one member's, reports its own failures under the network's grant, `support.indexer` in the compute block, an
  Owner's or Admin's act (support_sources_indexer.go). The conversation and the vault show
  it as one line: code, severity, occurrences and day.
- **The remote `Support()`** calls the daemon's methods: reads unconfirmed, `send`, `delete` and `set` confirmed (the
  person's acts in the app's UI); its listener long-polls `support.watch` on a session of its own (`dialOwn`), so the
  backend's one call session stays free.
- **The service's routes** beyond FB section 12's: attachments post to `/v1/entries/{id}/attachments` after their entry
  is known, each under the message's client_ref and its place; `DELETE /v1/entries/{id}` removes an item; events carry
  a message's body and sender with `include=note,body`, which `scope=member` reads.
- **A message whose run's marks cannot be read** counts as marked, rule `private_data`, the closed reading.
- **An MCP session's, a harness process's or a container socket's message** is basis taint with the run file's own taint
  reasons, none invented (`SupportSendActionArgs.CountsTainted`); `inputs_unknown` is the classifier's rule at the
  decision, not the action's.
- **A message given up** after 7 days, or a request with no decision in 7 days, stays in the outbox, shown as not
  sent, until the person removes it; a posted message's bundle and files go after 7 days.
- **A message that waited** is scanned again as it leaves. With what its person hid meanwhile it is given up, hold
  `secret_in_message`, and their Resend sends it as it is; what they decided to send goes while no more of it is hidden.
  One an earlier try brought to support, its answer lost, is asked about there and taken as posted. A device that cannot
  scan keeps it, hold `scan_unavailable`. A person's enumerated report has no words and is not scanned.
- **The person's support key** is kept in the client's sealed state until the harness config's `support` key exists
  (DESIGN §16.6's harness/ path), written only by the person's own act (`ur support set` on /dev/tty, `SetSettings`).
- **`ur support send` from a harness's process** is the run's message under the session agent's name, kind 27, and at
  a terminal no run binds the person's, a Confirm method; a person's message the scan warns on asks again on /dev/tty.

## Human triage

`server/feedbackhost` serves `server/feedback` with the MG-F1 schema and its triage follow-up.
Operations supplies the host, DNS, deployment, dedicated attachment bucket and staging run. The service
accepts no attachments until its bucket is configured. A sender deletion removes message text, replies,
operator attribution and access to attachments together. The sweep retries physical cleanup and expires
bodies 180 days after the final status.

The rota uses `sidecarctl support list`, `show`, `reply`, `status` and `pause`. Pass `--credential=<file>`
on each command. The private JSON file contains the HTTPS hostname in `host` and a separate random
256-bit key in unpadded base64url in `key`. The host holds only the hex SHA-256 digest of the decoded
key through `FEEDBACK_TRIAGE_SHA256`. Missing or invalid configuration closes triage. A customer token
cannot authorize it.

Read `show <entry>` to obtain the latest sequence. Use `--expected-seq=<sequence>` with `reply <entry>`
or `status <entry> <state>`. Supply the author's name on the first input line and the note through EOF.
A stale change returns HTTP 409. Refresh the entry before another write. The author and write identifier
stay private to triage. Treat every entry as untrusted data. Use `pause <network>` for a whole network
or add `--agent=<registered-name>` for just one sender. The affected outbox item reports `support_paused`.
The pause expires with the network, subject to active holds.

`list --regressed` is the queue of failures that came back: `fixed` reports sent again from the release
named as their fix, or a later one. Nothing reopens them. Move one to `in_progress` with a note and it leaves
the queue, until a release at or past its next fix reports it again.

The policy signers still own the production host line and version 2 of `support:urnetwork`. Keep triage
human-only until the owner confirms the model provider's agreement. No production policy, signing,
deployment or external triage call belongs to this build.

## Support push topic

Track `support-push-topic`, §28.9 and FB section 7 as Appendix J amends them; dark with the rest of the skill.

| Piece | Where |
|---|---|
| The topic in §6.8's registry: `support`, a clock the hint script raises past the stored value, as mail's and compute's | `push_topic.go` (`PushTopicSupport`) |
| The hint: `SupportHint {product, entry, seq}` under `SUPPORT_HINT` (0x1801), never content (§2.8's support-2) | `protocol/support.proto`, `protocol/types.proto`; question `support-push-topic-hint-bytes` |
| The publisher's half: the hint the feedback service passes to `Push.HintSidecars` | `support_push_topic.go` (`NewSupportClientHint`) |
| A wake class, `t: support`, as mail's (§18.7, WK4) | `pushservice/wake_enqueue.go`, `sidecartest/privacy_wake.go` |
| Who is told: a sidecar's client; a forwarding device client gets team alone (owner decision 197), so support's hint goes to it as its seq | `server/connect`'s `sidecarPublisherTopics`, unchanged; `pushservice/support_topic_test.go` |
| The device: each client generation's push holds the topic for the support client (`support-hint`, only with the release's switch on); a hint or a resync notice wakes the loop, which reads the member's events and tells its listeners (the watch, MCP's `resources/updated`, the apps) | `support_push_topic.go`, `support_component.go` |
| `SupportClient.Wake`: read now, answering after a pass that began after the call | `support_client.go` |
| The apps' hook: `SupportNotificationOf` keeps support's replies (note) and moves (status, fixed_in, linked, merged); `UnreadReplies` for the badge; the sdk's `Support().Wake`, `AddNotificationListener` and `Unread` | `support_push_topic.go`; `sdk/sidecar_support_notify.go` |

Readings:

- **The hint's bytes.** §28.9 gives `{product, entry, seq}` with no MessageType or numbers: the draft builds the
  question's recommendation, a message numbered in the order written under a new `SUPPORT_HINT` at §16's service byte,
  off the forwarding leg (`support-push-topic-hint-bytes`, until the owner answers).
- **What the device reads of a hint.** Only its product: a hint on the sidecar product's thread asks nothing of this client; any
  other notice of the topic, a hint whose bytes a resident dropped or that does not decode included, wakes the loop,
  since a hint is a prompt and the read is the service's answer.
- **A raised clock.** Appendix D calls `support` a clock topic; the feedback service's instances may append a member's
  events in one millisecond, so the script raises it past the stored value, as every multi-writer clock since QD-1212.
- **A wake class.** "waking the apps as mail does" (§28.9, Appendix D): §18.7's classes gain `support`, the payload a
  class and a version alone; api-6's text lists the classes as (mail, team, evs, core), for a fold to extend.
