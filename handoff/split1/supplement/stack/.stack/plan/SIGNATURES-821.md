# Double signatures (owner decision 821): the build plan

**Owner decision 822 (2026-12-04).** The release branch of this plan uses the offline RSA-4096 and ML-DSA-87 pair. The statement and token tracks retain their respective ML-DSA-65 contracts. For `sig-release`, follow DESIGN.md §4.10 and SIGNATURES-HANDOFF.md item 9 at Sidecar origin `f062f908`. Recheck `ur-sign`, release-key parsing, dual verification of compute-policy certificates, pinsets, cloud-image sums and `ur release verify`, plus promotion and rejected old/replaced-key fixtures. Preserve the initial `install.sh` RSA bootstrap and verify key fingerprints. Synthetic qualification uses disposable keys. The offline key ceremony stays with the release-key holders.

Planning agent, 2026-12-03. I read the handoff's Part 1, SIGNATURES-HANDOFF.md and DESIGN.md at 714c3939, and the code on each `sidecar` branch. I built and ran nothing.

## 1. At a glance

- **The change.** Protocol statement signatures pair Ed25519 and ML-DSA-65, and both must pass. A signature grows from 64 to 3,373 bytes, a public key from 32 to 1,984. Rows and links keep a 32-byte hash of the key.
- **Size.** 44 tracks, about 60 lane-days. The longest chain is about 22 days.
- **First.** `sig-measure` times the new signature, browser and iOS extension first. If it is too slow, the work stops and the owner is asked.
- **Holds.** Two tracks wait. Two token tracks and the running tracks land first. The rest go on (section 5).
- **Questions.** 13, of which 5 need the owner (section 6).

## 2. How the tree stays green

1. **Build the new key beside the old one** (`sig-key`). Nothing uses it yet.
2. **Put one set of functions in front of every signing key** (the nine `sig-seam-*` tracks). Behaviour and bytes do not change, so each lands green alone. Each track's text lists the Ed25519 keys that must stay as they are, the ClientKey first. A wrong change there would pass every test until step 4.
3. **Store keys by hash** (`sig-keys-*`, `sig-rows-*`, `sig-links`), while the key is still Ed25519.
4. **Switch one kind of key at a time**: share, recovery, Delegation, forwarding, then identity. A verifier takes one form at every landing, never both.
5. **Remove the old name** and add a check that lists where a 256-bit curve may still appear (`sig-old-out`).

**The order differs from the handoff in one way.** The key is built first (step 1), but switched on after keys are stored by hash (step 2). Otherwise rows would hold 1,984-byte keys for a while, and every format would change twice.

**The cost to know.** `sig-switch-identity` rewrites test data many tracks read. It needs about 3 days with no other sidecar or server track running.

**Shared files.** Tracks that share a file are ordered by their after lists (checked by script; none is unordered). `settings.go`, `wire_lock.json`, `design_unfenced_test.go`, `metadata_list.yml`, `barriers.txt` and `connect/api/bringyour.yml` are shared lists: keep both sides.

## 3. Tests

- **FS-150**: `sig-fs150`. **SAFE-3**: an end-to-end test, so the integration developer's unless the owner says otherwise (`sig-plan-safe3-owner`); `sig-fs150` exports the forger it needs.
- **The other new tests of the handoff** (MODEL-7 to -9, GATE-4, PAY-7) are Part 2's.
- **The failing tests.** `design-merge-821` lists each gap. The track that closes a gap removes its line:

| Test | Closed by |
|---|---|
| TestDeclarationsMatchTheirFences, TestWrittenFieldListsMatchTheirMessages | sig-key, sig-rows-config, sig-rows-bridge, sig-switch-recovery, sig-session-proof, sig-tickets, sig-presence, sig-record-note |
| TestX9RowsAreSection46 | the rows by design-merge-821; the code by sig-connect |
| TestCatalogMatchesSection22, TestCatalogMatchesGateMap | the row by design-merge-821; the schedule by sig-fs150 |
| RECORD.md's fence tests | sig-record-note, sig-agent-cert |

## 4. Tracks in order

Full text: signatures-821-tracks.json. Step 0 is the measurement; 1 to 9 are the handoff's steps. The file count of a seam track is large but the work is mechanical. Switch tracks will touch more tests than listed.

| # | Step | Track | Repos | After | Files | Days |
|---|---|---|---|---|---|---|
| 1 | 0 | sig-measure | sidecar | design-merge-821 | 1 | 1.5 |
| 2 | 1 | sig-key | sidecar | sig-measure | 9 | 1 |
| 3 | 1 | sig-seam-fakes | sidecar | sig-key, harness-names-directory | 97 | 1.5 |
| 4 | 1 | sig-seam-bridge | sidecar | sig-key, sig-seam-fakes | 79 | 1.5 |
| 5 | 1 | sig-seam-identity | sidecar | sig-key, sig-seam-fakes, harn-m13-02 | 70 | 1.5 |
| 6 | 1 | sig-seam-config | sidecar | sig-key, sig-seam-fakes, team-create-in-place | 64 | 1.5 |
| 7 | 1 | sig-seam-stores | sidecar | sig-key, sig-seam-fakes, search-withheld-cli-filter | 85 | 1.5 |
| 8 | 1 | sig-seam-record | sidecar | sig-key, sig-seam-fakes, harness-names-directory | 81 | 1.5 |
| 9 | 1 | sig-seam-wire | sidecar | sig-key, sig-seam-fakes, bal-overrun-charge-network | 80 | 1.5 |
| 10 | 1 | sig-seam-server | server | sig-key | 30 | 1.5 |
| 11 | 1 | sig-seam-sdk | sdk | sig-key | 4 | 1 |
| 12 | 2 | sig-keys-store | sidecar | sig-seam-identity, sig-seam-config, sig-seam-stores, sig-seam-record, sig-seam-wire, sig-seam-bridge | 6 | 1.5 |
| 13 | 2 | sig-keys-server | server connect | sig-seam-server | 6 | 1 |
| 14 | 2 | sig-rows-config | sidecar server | sig-keys-store, sig-keys-server | 11 | 2 |
| 15 | 2 | sig-rows-bridge | sidecar | sig-rows-config | 11 | 2 |
| 16 | 2 | sig-links | sidecar | sig-rows-config, sig-rows-bridge | 7 | 1.5 |
| 17 | 2 | sig-switch-share | sidecar | sig-links, sig-keys-store | 6 | 1 |
| 18 | 2 | sig-switch-recovery | sidecar server | sig-links, sig-keys-store | 6 | 1 |
| 19 | 2 | sig-switch-delegation | sidecar | sig-links, sig-keys-store | 3 | 1 |
| 20 | 2 | sig-switch-forward | sidecar sdk | sig-links, sig-keys-store, sig-rows-bridge, sig-seam-sdk | 6 | 1.5 |
| 21 | 2 | sig-switch-identity | sidecar server sdk | sig-switch-share, sig-switch-recovery, sig-switch-delegation, sig-switch-forward, sig-seam-server, sig-seam-sdk | 21 | 3 |
| 22 | 2 | sig-old-out | sidecar | sig-switch-identity, sig-session-proof, sig-presence | 4 | 1 |
| 23 | 3 | sig-connect | connect | sig-key | 3 | 1.5 |
| 24 | 3 | sig-hello-size | sidecar | sig-seam-wire, sig-connect | 5 | 1 |
| 25 | 3 | sig-session-proof | sidecar | sig-hello-size, sig-switch-identity | 7 | 1.5 |
| 26 | 4 | sig-token-keys | server | sig-measure, tls-signin-charge-api | 9 | 2 |
| 27 | 4 | sig-token-verify | server sidecar | sig-token-keys, tls-signin-front-charge | 7 | 1.5 |
| 28 | 4 | sig-token-jwt | server | sig-token-verify, team-create-in-place | 3 | 1.5 |
| 29 | 4 | sig-token-lb | warp | sig-measure, tls-signin-tlsedge-host | 3 | 0.5 |
| 30 | 5 | sig-tickets | sidecar server | sig-seam-wire, sig-session-proof | 10 | 1.5 |
| 31 | 6 | sig-presence | sidecar sdk | sig-switch-identity | 7 | 1.5 |
| 32 | 7 | sig-kem-clients | sidecar sdk | sig-connect, sig-seam-identity | 8 | 1.5 |
| 33 | 7 | sig-kem-edges | server | sig-kem-clients, tls-signin-tlsedge-host | 3 | 1 |
| 34 | 7 | sig-kem-lb | warp | sig-token-lb | 3 | 1 |
| 35 | 7 | sig-kem-page | sdk | sig-kem-lb, sig-switch-forward | 2 | 1 |
| 36 | 7 | sig-platform-certs | xops | sig-measure | 3 | 0.5 |
| 37 | 8 | sig-p384-certs | sidecar server | sig-measure, sig-seam-wire | 10 | 1.5 |
| 38 | 8 | sig-p384-dns | sidecar server | sig-measure | 8 | 1 |
| 39 | 9 | sig-release | build sidecar | sig-measure | 6 | 1.5 |
| 40 | 2 | sig-agent-cert | sidecar | sig-switch-identity, sig-session-proof | 5 | 1 |
| 41 | 2 | sig-record-note | sidecar | sig-switch-identity | 4 | 1.5 |
| 42 | 2 | sig-headcheck | sidecar | sig-seam-wire, sig-rows-config | 4 | 0.5 |
| 43 | 2 | sig-sizes | sidecar | sig-switch-identity, storage-engine-local | 7 | 1.5 |
| 44 | 2 | sig-fs150 | sidecar | sig-session-proof, sig-presence, sig-tickets, storage-fault-catalog | 5 | 2 |

Only the token, lb, DNSSEC, platform-certificate and release tracks can run beside steps 1 and 2. The other late steps share files with them.

## 5. Hold list

The standing hold of 2026-12-03 can be lifted except for this.

**Wait**

| Track | Wait for | Why |
|---|---|---|
| storage-pair-route | sig-links | it builds the pairing number, whose input changes |
| storage-export-import | sig-key | its signed manifest must be able to carry the new key |
| every sidecar and server track | sig-switch-identity, only while it runs | the quiet window |

**Land first, then a sig track follows.** These write ES256 tokens now; nothing has shipped, so converting them later costs less than idling a lane: tls-signin-charge-api (sig-token-keys follows), tls-signin-tlsedge-host (sig-token-lb and sig-kem-edges follow). And the running tracks that share a file:

- bal-overrun-charge-network -> sig-seam-wire
- harn-m13-02 -> sig-seam-identity, sig-kem-page
- harness-names-directory -> sig-seam-fakes, sig-seam-record
- search-withheld-cli-filter -> sig-seam-stores
- storage-engine-local -> sig-sizes
- storage-fault-catalog -> sig-fs150
- team-create-in-place -> sig-seam-config
- tls-signin-front-charge -> sig-token-verify

**Go on.** Everything else: programs, TLS sign-in's sdk, harness, sdk-ui, android, cloud and the rest of storage. No format freezes before M2, so their signed formats are converted with the rest. Three notes for the orchestrator:

1. Tracks below share a file with a sig track. Never run the two together; whichever is placed first lands first.
2. Once `sig-key` lands, add to each new brief: "sign and check only through protocol/bridge's signing functions".
3. If storage-restricted-session lands after `sig-session-proof`, it must ask restricted peers for the proof too.

**For the compute planner.** enc-m14-07, enc-m14-15 and cloud-enclave-provider go on if they treat the enclave's identity key field as 32 opaque bytes (`sig-plan-enclave-identity-key`). DESIGN-COMPUTE §11.7 still says Ed25519 and needs that answer. Programs need no hold: their export signature is not being built. New plan-login tracks must not define a signing key of their own.

**Tracks that share a file** (other track: sig tracks):

- cacl-m14-01: sig-seam-config, sig-seam-stores
- cloud-enclave-provider: sig-seam-config, sig-switch-identity
- cloud-images: sig-release
- ctxh-m11-09: sig-seam-record, sig-record-note
- enc-m14-07: sig-switch-identity
- enc-m14-18: sig-switch-identity
- enc-m14-24: sig-seam-bridge, sig-rows-bridge
- enc-m15-01: sig-switch-identity
- harn-m14-11: sig-seam-record
- harness-evs-repos: sig-seam-record
- harness-id-claude: sig-seam-record
- harness-id-grok: sig-seam-record
- harness-names-agents: sig-switch-identity
- harness-names-record: sig-seam-record, sig-switch-identity
- harness-names-rest: sig-seam-record, sig-switch-recovery
- harness-release-paths: sig-release
- prog-m13-01: sig-record-note
- prog-m13-03: sig-switch-identity
- prog-m13-13: sig-seam-record, sig-presence
- prog-m13-16: sig-tickets
- safe-m13-10: sig-seam-record
- sdk-ui-device-forwarding: sig-seam-sdk
- sdk-ui-logout: sig-seam-sdk
- sdk-ui-team: sig-seam-config, sig-links
- skill-m11-09: sig-switch-identity, sig-record-note
- storage-auth-reserve: sig-seam-fakes, sig-seam-config, sig-seam-stores, sig-keys-store, sig-rows-config
- storage-bridge-derive: sig-seam-bridge, sig-seam-config, sig-links
- storage-bridge-paired: sig-seam-bridge, sig-rows-bridge
- storage-community-api: sig-token-keys, sig-token-jwt
- storage-community-edge-login: sig-token-keys
- storage-community-gates: sig-seam-fakes
- storage-community-tls: sig-tickets
- storage-conformance: sig-seam-fakes
- storage-current-store: sig-seam-identity
- storage-daemon-core: sig-seam-identity, sig-kem-clients
- storage-grace-delete: sig-sizes
- storage-headcheck-community: sig-seam-wire, sig-headcheck
- storage-island-genesis: sig-seam-identity
- storage-listeners-community: sig-seam-identity
- storage-listeners-list: sig-seam-wire
- storage-log-sequencer: sig-seam-fakes
- storage-log-server: sig-seam-server
- storage-mail-outbox: sig-seam-wire
- storage-mail-receiver: sig-seam-identity, sig-p384-certs
- storage-mcp-community: sig-seam-identity, sig-seam-record
- storage-migrate-keys: sig-seam-stores
- storage-migrate-routes: sig-sizes
- storage-pair-route: sig-seam-identity, sig-switch-identity, sig-presence
- storage-record-community: sig-seam-record
- storage-record-v3-read: sig-seam-record, sig-agent-cert
- storage-restricted-session: sig-seam-identity, sig-seam-wire, sig-links, sig-hello-size, sig-session-proof, sig-kem-clients
- storage-revoke-at-api: sig-seam-identity, sig-keys-store, sig-switch-identity, sig-presence
- storage-sdk-vpn: sig-seam-bridge, sig-switch-forward
- storage-socket-service: sig-seam-wire, sig-tickets
- storage-socket: sig-seam-wire, sig-tickets
- storage-sockets-gate: sig-seam-wire, sig-tickets
- sup-m13-02: sig-seam-config, sig-rows-config, sig-headcheck
- sup-m13-03: sig-seam-bridge, sig-seam-wire, sig-switch-forward
- sup-m13-04: sig-seam-wire
- tls-signin-charge-api: sig-token-keys
- tls-signin-tlsedge-host: sig-token-lb, sig-kem-edges

## 6. Questions (.stack/questions/sig-plan-*.md)

- **Needs the owner:** too-slow-limit, lb-openssl, chrome-hello, visitor-token, safe3-owner.
- **Lane:** delegation-row-key, share-pin-name, safety-number-input, device-key-source, mls-dark, proof-session, key-lookup-scope, enclave-identity-key (the compute planner's too).

## 7. Owner steps

- Open sig-measure's page on a real iPhone, in Safari and in Firefox. This machine has no phone.
- Put a load balancer that offers X25519MLKEM768 on every lb host before any sidecar that requires it, and reorder platform certificates with RSA or P-384 chains.
- Make the release keys offline (RSA-4096 and ML-DSA-87, owner decision 822), new token keys in vault, and the new DNSSEC key ceremony.
- Check live: what OpenSSL the lb image has; the c2sp ML-DSA-44 cosignature type; whether Go's ssh package reads OpenSSH's ML-DSA-44 key; lego's key type.
- mmm's install.sh and published key files (mmm is the UI developer's, QD-1481). Any push of connect.

## 8. Where the design is unclear

- §7.9's DelegationRow still holds a key; §17.9's prose and fence name the share key differently; §5.6 calls the identity key 32 bytes.
- The device role has no stated way to get a key from its hash.
- §2.6's list leaves out the visitor token, and §6.9 does not mention Chrome's greeting.
- §9.6 does not say how the service checks a failed ticket once its lease is gone.

## 9. How sure I am

- **Not known:** the new signature's speed, on any leg. No time limit is in the design.
- **Measured:** 124 non-test sidecar files import Ed25519, and 233 test files. The seam tracks list 556 files.
- **Guessed:** every day count, and file lists of the switch, token, certificate and release tracks, which come from searches and not from reading each file. Treat them as lower bounds.
- **Could break the plan:** an 11 KB window delegation may not fit connect's 16 KiB message with the rest of a contract. `sig-switch-forward` measures it and stops if it does not fit.
