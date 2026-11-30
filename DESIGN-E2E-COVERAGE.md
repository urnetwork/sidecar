# Design use-case integration coverage

This inventory starts with the 13 named flows in [DESIGN §3.7](DESIGN.md#37-end-to-end-flows) and the scenario requirements in [§22.7](DESIGN.md#227-scenarios-privacy-revocation). It lists concrete test entry points and gaps. A source mapping shows what a test exercises. Results from a particular run apply to that run's revisions and environment.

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

- §§5–10 add identity lifecycle, transport, teams and SSO, policy, sockets, and group keys. The enrollment, write, admission, routing and removal rows cover portions of those journeys. SSO-provider and device-specific legs need their own evidence.
- §11 includes Git and file-mode operations, history, maintenance and recovery, and versioned search. The F2, F3, F9 and F11 rows cover their named flows. The remaining storage lifecycle variants need a clause-level audit.
- §12 DNS authority, retries and restart have component and T3 coverage. Viewer-to-OS discovery is tracked under F7.
- §§13–15 add certificate audiences, mail abuse intake, forwarding and delivery lifecycle requirements. The corresponding F4–F6 and F10 rows identify the remaining compositions and environments.
- §16 includes MCP work, signed records, and announce-and-request workflows. F8, F11 and F13 track the corresponding named flows. The remaining record and approval variants need a clause-level audit.
- §17 includes subnet, port map and discovery flows. The F7 row tracks the composed runtime and native platform evidence still needed.
- §18 has Chromium SDK Worker ownership and relay coverage. Physical extensions and the compute-capable browser path need their own tests.
- §19 has Server OS-port readiness and control-plane restart and chaos coverage. Production deployment and backup/restore need their designated environment.
- §20 has quota concurrency and database coverage for downgrade and renewal. Server `TestE2eQuotaDowngradeAndRenewal` passed in the private stack with live authoritative DNS and TLS routing through Pro grace, withholding and renewal. The test advances the native job clock and supplies a fixture certificate. Team lapse, scheduling, and ACME issuance remain open.
- §21 abuse and legal operations include mail intake, audience restrictions, review, appeal, and authorized records handling. The mail intake and certificate enforcement tests cover parts of this area. Review-to-appeal and operator-facing workflows still need a case-by-case inventory.
- Compute journeys referenced by the design have their own [integration tasks](INTEGRATION.md#appendix-a-the-compute-end-to-end-tasks-handed-to-you). A local device or in-process compute test does not establish the external provider or physical app leg.

Use the existing [scenario registry](sidecartest/scenario.go) for scenarios with a defined tier and gate. Add a registration only when the executable test covers the corresponding clause. Retain the revisions, invocation and outcome for each qualifying run.

`TestEveryDesignEndToEndFlowHasAScenarioRow` checks the named flow headings against the registry. Test runs and their assertions supply the evidence for the flow itself.

## Run the F11 vault claim diagnostic

The diagnostic was built at Sidecar `ba4cdb97` with Connect `50fe68f3`. From the Sidecar repository root with the paired dependencies available:

```sh
go test -count=1 -tags sidecar_e2e -run '^TestDaemonMcpSearchAgentsOpensAnotherDevicesVaultClaim$' ./cli
```

The agent-attributed run stopped at the normal MCP credential protection check with RPC error `-32009`. The exact field that triggered the check is unconfirmed. The test preserves the required search and open assertions.
