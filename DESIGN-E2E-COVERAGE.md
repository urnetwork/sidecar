# Design use-case integration coverage

This inventory starts with the 14 named flows in [DESIGN §3.7](DESIGN.md#37-end-to-end-flows) and the scenario requirements in [§22.7](DESIGN.md#227-scenarios-privacy-revocation). It lists concrete test entry points and gaps. A [table below](#community-local-storage-owner-decision-816) maps owner decision 816's Community local-storage use cases to the §22 tests that cover them, and [another](#cloud-setup-wizard-owner-decision-817) maps owner decision 817's cloud setup wizard. A source mapping shows what a test exercises. Results from a particular run apply to that run's revisions and environment.

## Named flows

The Sidecar source was reviewed at `ba4cdb97`. Server references below use the `bc70132e` fixture checkout. The newer Server revision `331087cf` was checked for the named tests. The F5 T3 send scenarios and F7 discovery watch require the paired Server test patches. Server test names are Go selectors.

| Flow | Existing integration entry points | Evidence still needed |
| --- | --- | --- |
| F1 Enroll a sidecar (S1) | Server `TestScenarioS1CodeCreateOnT3`, `TestScenarioS1TokenOnT3`, `TestScenarioS1GenesisOnT3`, `TestE2eWorldRealKeys`. | Verify the registered cases against the current paired revisions. |
| F2 Write and notify (S2) | Server `TestE2eBlogger`, `TestE2eBloggerChangeAfterTheReadersOwnRead`, `TestE2eEvsConcurrency` and `evshost.TestFs5OnT3` for stock Git. | Show the S2 hint p99 bound and tie the file-mode and Git-mode results to the full S2 gate. |
| F3 Add a member to a repo (S3a/b) | Native T3 key and team scenarios in Server `sidecart3/scenario_keys_t3_test.go` and `scenario_team_t3_test.go`, plus `TestE2eWorldTeamNetwork`. | Complete the per-clause matrix, including late wraps judged at their own pin. |
| F4 Publish HTTPS (S5) | [CLI publishing contract](cli/bridge_public_tls_cmd_test.go) with an injected publisher and Server `tlsedgehost/tlsedge_t3_test.go` with a real visitor TLS handshake and fixture stream. | Compose CLI IPC, approval, certificate, socket registration, TLS edge and HTTPS origin. A fresh daemon starts the [TLS publisher](cli/daemon_desktop_tls.go) before the [lazy bridge path](cli/bridge_filing_config.go) installs the approval gate. Direct publish therefore lacks the native approval wiring on the audited revision. Cover each audience and production-like issuance. |
| F5 Send mail (S6) | [Four local scenarios](sidecartest/scenario_s6_test.go) for proof gating, unauthenticated MX, forwarding and the per-domain DATA ceiling. The registry names the corresponding T3 selectors from the paired Server patch. | Production-like T6 delivery. |
| F6 Receive online and offline (S7) | [T2 receive scenario](sidecartest/mail_s7_test.go) and platform intake. Server `TestT3S7RouterRefusesHoldsNothingAndRecordsNoAddress` covers the native router slice. | Native end-to-end coverage of the full receive, verify and deposit sequence, and T6. |
| F7 Reach a subnet (S8) | [T2 bridge scenario](sidecartest/scenario/s8_bridge_test.go), Server `TestScenarioS8OnT3` and `TestE2eItBridge`, the paired-fixture `TestE2eItBridgeDiscoveryWatch`, [Linux native TUN packet suite](sidecartest/mdns/README.md). | Join the real watch to native browse, dial and withdrawal. Run the macOS synthetic advertiser and paired iPhone/Xcode cases on physical hardware. The opt-in Linux polling run failed interface isolation. |
| F8 Record harness work (S9) | [T2 MCP scenario](sidecartest/scenario_s9_test.go) using real MCP binding and ingest with fixture record streams, and [CLI MCP relay](cli/relay_test.go). | Native harness through MCP to vault, including coverage gaps and evidence labels on T3. |
| F9 Remove a member (S4a/b) | Native T3 key and team scenarios in Server `sidecart3/scenario_keys_t3_test.go` and `scenario_team_t3_test.go`. | Complete the base revocation clause matrix and add provider token, calendar password and enclave revocation where those product paths exist. |
| F10 Burner lifecycle (S10) | [Receive-only scenarios](sidecartest/mail_s10_test.go) and replying cases in `sidecartest/mail_m9_test.go`, with both counterparts registered in Server T3. | Production-like T6 lifecycle. |
| F11 Search and find agents (S11) | [T2 scenario](sidecartest/scenario_s11_test.go) and [native CLI encrypted file search](cli/daemon_search_reader_test.go). The [opt-in two-device vault claim test](cli/daemon_search_claim_test.go) checks agent attribution and same-session record open. | The daemon withheld valid fixture results during the agent-attributed lookup. The earlier device-attributed run passed. A companion-backed network query also needs native companion publication. Complete the remaining S11 clauses on T3. |
| F12 Phone search more (S12) | [T2 scenario](sidecartest/scenario_s12_test.go) and Server `fs83_t3_test.go`, which adds real admission with fixture transport and index sources. | Compose real phone entry point, indexer designation, relay, verified merge, failover and fallback. |
| F13 Announce, find and request (S13) | [T2 announcement and request](sidecartest/s13_test.go), [T2 search](sidecartest/fault/s13_search_test.go), and Server native storage fixtures for FS87 and FS99. | Compose enrolled participants, discovery, user approval, grant verification and worker dial. The native daemon needs to bind [directory cards and request authorization](directory_client.go) and [approval statements](directory_decide.go) to that path. |
| F14 Write to the network store, and queue while its holder is away (S14) | None yet: the reviewed revisions predate owner decision 816. The [scenario registry](sidecartest/scenario.go) holds S14 on T2 and T3, gated at M5-out under owner task EVS1-M5-01, with no test registered. | §22's FS-129, FS-130 and FS-140 composed: a Community device's write to the network store over `evs/store`, and the same write queued while the holder is away and delivered once when it returns, a conflict settled by evs's version checks; L2 and L3 below. |

## Assertions that need composed tests

| Scenario | Required observations in the composed run |
| --- | --- |
| S5 HTTPS audiences | The certificate key stays with the publishing device. An eligible visitor receives the origin response. Each configured audience exercises its own login and access result. Community publication verifies the hostname and expires within seven days. |
| S8 discovery and routing | An approved device becomes visible through a peer watch and the receiving OS resolver. The resolved IPv4 and translated IPv6 addresses carry TCP and QUIC connections to the fixture's chosen ports. Unsharing, narrowing access, and losing the peer withdraw discovery. A paired physical iPhone completes the native Xcode app run. |
| S9 MCP recording | An actual harness session writes through MCP to the vault, and a normal reader observes redaction, explicit coverage gaps, and evidence labels. |
| S11 search and agents | A second device sees a claim after its index entry lands and groups active agents first. Exercise untrusted stubs and explicit inclusion, parked-device consent status, share receipts before decrypt, erasure of open cursors and cached postings, and equal EVS request sequences for different queries over the same state. |
| S12 remote search | A phone merges verified indexer results with local results and treats a false possible hit appropriately. An available second indexer takes over, and no available indexer triggers the download fallback. Also verify team notice gating, vault locality, query-independent EVS requests, relay frame sizes, and close-report accounting. |
| S13 request access and reach a worker | A member finds a run with the intended visibility and name rules, requests private repo access in the correct endorsement or presence context, and reads after another device approves. Verify the grant at its log position and spend worker reach approval once for the announced ports. Exercise denial notes, opt-out, and member removal. |

## Use cases outside the named flows

The named-flow registry does not enumerate every use case described elsewhere in the design. Keep the following requirements visible when adding a scenario or reporting coverage.

- §§5–10 add identity lifecycle, transport, teams and SSO, policy, sockets, and group keys. The enrollment, write, admission, routing and removal rows cover portions of those journeys. SSO-provider and device-specific legs need their own evidence. On Community, islands, the store's holder as the log's sequencer and gates that check only membership are L1, L2 and L10 below.
- §11 includes Git and file-mode operations, history, maintenance and recovery, and versioned search. The F2, F3, F9 and F11 rows cover their named flows. The remaining storage lifecycle variants need a clause-level audit. Community's local stores, store migrations, exports and backups are L1 to L9, L12 and L13 below.
- §12 DNS authority, retries and restart have component and T3 coverage. Viewer-to-OS discovery is tracked under F7.
- §§13–15 add certificate audiences, mail abuse intake, forwarding and delivery lifecycle requirements. The corresponding F4–F6 and F10 rows identify the remaining compositions and environments. On Community, mail and deposits reach only an online receiver (L8 below).
- §16 includes MCP work, signed records, and announce-and-request workflows. F8, F11 and F13 track the corresponding named flows. The remaining record and approval variants need a clause-level audit.
- §17 includes subnet, port map and discovery flows. The F7 row tracks the composed runtime and native platform evidence still needed.
- §18 has Chromium SDK Worker ownership and relay coverage. Physical extensions and the compute-capable browser path need their own tests. The storage bar, status and wizard are L11 below, and the cloud setup wizard is CW1 to CW6.
- §19 has Server OS-port readiness and control-plane restart and chaos coverage. Production deployment and backup/restore need their designated environment.
- §20 has quota concurrency and database coverage for downgrade and renewal. Server `TestE2eQuotaDowngradeAndRenewal` passed in the private stack with live authoritative DNS and TLS routing through Pro grace, withholding and renewal. The test advances the native job clock and supplies a fixture certificate. Team lapse, scheduling, and ACME issuance remain open. That run predates owner decision 816, under which a downgrade to Community leaves hosted content read-only for 30 days, or 90 after a lapsed payment, and then deletes it (L7 below).
- §21 abuse and legal operations include mail intake, audience restrictions, review, appeal, and authorized records handling. The mail intake and certificate enforcement tests cover parts of this area. Review-to-appeal and operator-facing workflows still need a case-by-case inventory.
- Compute journeys referenced by the design have their own [integration tasks](INTEGRATION.md#appendix-a-the-compute-end-to-end-tasks-handed-to-you). A local device or in-process compute test does not establish the external provider or physical app leg.

Use the existing [scenario registry](sidecartest/scenario.go) for scenarios with a defined tier and gate. Add a registration only when the executable test covers the corresponding clause. Retain the revisions, invocation and outcome for each qualifying run.

`TestEveryDesignEndToEndFlowHasAScenarioRow` checks the named flow headings against the registry. Test runs and their assertions supply the evidence for the flow itself.

## Community local storage (owner decision 816)

Owner decision 816 (2026-12-01) keeps every EVS repo and object of a Community network on its own devices, a VM in the person's own cloud among them, or on its indexer enclave's persistent volume when that enclave holds the store, from M8 a cloud enclave's disk (owner decision 817). A phone's island may also sit, sealed, in the phone's OS backup. Each device holds its own island until an Owner designates a store indexer. That indexer's storage service then holds the one network store, which devices reach over the `evs/store` socket from M5 (owner decision 816's answer 17). §3.7's F14, the registry's S14, draws L2 and L3, the registry has no row for the other use cases, and the reviewed revisions predate the decision, so none has an integration entry point yet. Each row lists the [§22](DESIGN.md#22-testing-and-verification) tests that cover the use case and the composed evidence a qualifying run must still show.

| Use case | Tests in §22 | Evidence still needed |
| --- | --- | --- |
| L1 A device keeps its own island | FS-127, FS-128; S1's Community case; evs's suites on the local backend (§22.4, §22.9) | A desktop, a phone and, from M13a, a page Worker each hold an island in their own platform storage. The private stack's api, Redis and MinIO hold no log, projection or EVS object for the network. |
| L2 Share one store through a store indexer | FS-129, FS-132's first migration, FS-141's bar; S2's Community case | F14's composed run. At M5's exit, a real `ur daemon` holder on a NAS-class host, reached relayed and direct over the real exchange and sockets service. A sleeping phone wakes through the push sender. A device enrolled after the designation finds the store through api's store row, a hint it checks against the safety number before it joins, which no §22 case covers yet. |
| L3 Work while the store indexer is away | FS-130 | F14's composed run. Physical phones offline for days deliver their queued writes after reconnect and resolve their conflicts. |
| L4 Cap a store or a cache | FS-131; FS-130's cache cases | A full disk on each desktop OS, and a phone's 2 GiB cache evicting under real use. |
| L5 Move a store through the wizard | FS-132, FS-133, FS-134, FS-141 | Every direction composed on T3 with real kills, including a store move and the store indexer's removal. Each clash kind is resolved in an app. |
| L6 Upgrade to Pro or Team | FS-135, FS-132 | api adopts a real migrated log on the private stack, and the gates then refuse what the policy denies. |
| L7 Downgrade to Community, chosen or by a lapse | FS-136, FS-51 | A chosen downgrade's 30-day grace, warned at 7 days and 1 day, and a lapse's 90-day grace, warned at 30, 7 and 1 days, a Team's lapse included, on the native job clock, beside `TestE2eQuotaDowngradeAndRenewal`'s Pro grace. Each warning is delivered and the hosted copies are deleted at the end. Mail deposits are taken through a lapse's grace and refused through a chosen one's, and a payment restores everything. |
| L8 Receive mail and deposits with no hosted store | FS-137; S7's Community case | Native receive at the store's holder, a store indexer, a cloud indexer or a cloud enclave holding the store among them, and at a mail receiver device, with a real MTA retrying until one is online (T6). A deposit from one of the network's own sidecars lands once its holder is online, and mail from another URnetwork network arrives as internet mail. |
| L9 Export and restore | FS-138 | An export written to removable media and restored on a new device. |
| L10 Policy without server gates | FS-139, FS-140, FS-146; §22.7's admission and revocation suites on a Community store | A composed run in which every policy refusal comes from the devices and the holder while the gates pass every client of the network. A revocation cuts a device off at once through api's client removal, and a narrowing reaches a sleeping phone's forwarding at the app's next run. |
| L11 The bar, the status and the wizard in every app | FS-141 | Each app on physical devices: desktop, iOS, Android and the extension's native companion, and ur.io's page Worker from M13a. |
| L12 An indexer enclave holds the store | FS-142, FS-145 | A cloud enclave's persistent data disk in the GCP and AWS test accounts at M8's exit (CW2), then each other provider whose volume qualifies: an unattended restart and a planned move on it, and for a provider paid from the compute balance the grace's countdown on the native job clock. A rolled-back volume is a forging case, so only T2 covers it. |
| L13 A phone's island in its OS backup | FS-147; §22.9's OS backups row | A physical iPhone and Android phone backed up through iCloud and Google with the switch on and off, each restored onto a fresh phone with its keys back through recovery, and without them. |

## Cloud setup wizard (owner decision 817)

Owner decision 817 (2026-12-01) adds a wizard to the apps that signs in to the person's own Google Cloud project or AWS account from the device and creates an indexer or an enclave there, billed by that cloud. The reviewed revisions predate the decision, so none of these use cases has an integration entry point yet. Unit tests run against fakes of both clouds' APIs, and [§22.9](DESIGN.md#229-conformance-and-platform-budgets)'s clouds row runs smoke tests in test accounts on both clouds at M8's exit.

| Use case | Tests in §22 | Evidence still needed |
| --- | --- | --- |
| CW1 Create a cloud indexer | FS-143, FS-144; §22.9's clouds row | A plain VM made from the published indexer image in each test account, priced first, enrolled by its one-time invite, matched to its machine by its serial console line before a member device admits it, and designated, with no inbound port open. |
| CW2 Create a cloud enclave | FS-143, FS-145; §22.9's clouds row | A confidential VM on each cloud (SEV-SNP on both, AWS's in US East (Ohio) or Europe (Ireland), and TDX where GCP offers it) whose evidence a member device verifies against the measurement published in the release's signed `SHA256SUMS` and pinned in the policy before admitting it, labeled A1 on TDX and AP on SEV-SNP (DESIGN-COMPUTE.md D-ENC-20, D-ENC-22; the release log stays Later). A wrong measurement or report is refused. |
| CW3 Manage what the wizard made | FS-143, FS-144; DESIGN-COMPUTE.md §18's customer clouds row | Each device's kept credential starts, stops, resizes and deletes the wizard's VMs and disks, reads their serial console and adds or removes a device's identity for the stack in each test account, and the real IAM refuses it everything else, a new VM included. A second device gets its own credential by `Share`, and revoking a device deletes its identity in the same act, which no §22 case covers yet. |
| CW4 Update an enclave image | FS-145, FS-142 | A planned move to a new image on each cloud, made with a fresh Google sign-in or an AWS stack update since the kept credential makes nothing, that keeps the store on its data disk, with no push lost. |
| CW5 Delete a store holder | FS-145, FS-132, FS-138 | The delete is refused until the store moves, or runs only after an export offer and an explicit "delete the store too". |
| CW6 A cloud account stops the VM | FS-143 | A test account whose quota or billing stops the VM, while the devices work from their caches and queues and the storage screen says why. |

No cloud credential may reach URnetwork's servers, so §22.7's privacy scan treats every cloud credential as a canary (FS-144).

## Run the F11 vault claim diagnostic

The diagnostic was built at Sidecar `ba4cdb97` with Connect `50fe68f3`. From the Sidecar repository root with the paired dependencies available:

```sh
go test -count=1 -tags sidecar_e2e -run '^TestDaemonMcpSearchAgentsOpensAnotherDevicesVaultClaim$' ./cli
```

The agent-attributed run stopped at the normal MCP credential protection check with RPC error `-32009`. The exact field that triggered the check is unconfirmed. The test preserves the required search and open assertions.
