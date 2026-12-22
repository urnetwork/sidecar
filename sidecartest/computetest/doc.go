// Compute's shared fakes (DESIGN-COMPUTE §18; the CTEST plan): the stand-ins two or more compute areas test against,
// under the names the other plans cite as computetest.X. A feature area tests its own code; what lives here is what the
// areas share, and each fake's real part is its owner's.
//
// What lives where:
//
//   - scripted_model.go, ScriptedModel: a model behind the router, INFER's local engine seam (sidecar.InferLocalEngine),
//     answering each call from a script of turns matched on the call's last message or tool result, and recording every
//     request it received in full. Its manifest (Manifest) lists its models as the release manifest would, and
//     scripted_model_router.go, under sidecar_testhooks, puts it behind INFER's own router
//     (sidecar.NewInferRouterForTest), so the Harness, the gateway, the skill and the classifier's callers run unchanged
//     against it; the untagged build's Router answers ErrScriptedRouterUnlinked.
//   - policy.go, FakeComputePolicy: §5.4's signed objects made with test keys from a seed: FakePolicyKeys, a test
//     release key certifying a test compute-policy key and a test staging key; policies built through ATTEST's own
//     ComputePolicy type and signed through its SSHSIG signer; freshness tickets as a sitting's batch; and
//     FakeTicketHost, the ticket host and its serving path on the test's clock, a sidecar.ComputePolicySource.
//     policy_testhooks.go, under sidecar_testhooks, gives the verifier that pins the test release key
//     (sidecar.NewComputePolicyVerifierForTest) and a device's policy store, gate and fetcher over it; the untagged
//     build's answer ErrFakeComputePolicyUnlinked.
//   - calendar*.go, FakeCalendarServer: the calendars a calendar link reaches (§23.7), one loopback HTTPS listener
//     serving CalDAV (go-webdav's server over the fake's store, with discovery, privileges, sharing, expanded
//     recurrences, ETag preconditions and RFC 6638's scheduling beside it), ICS feeds by secret address, and Google
//     Calendar's and Microsoft Graph's calendar endpoints; every write logged with its precondition and what the
//     provider mailed (FakeCalendarWrite), and a stop after a write applied and before its answer leaves
//     (FakeCalendarStop) for §23.9's recovery.
//   - parallel.go, FakeParallel: Parallel's keyless gateway (§21.3, §21.5), POST /api/search answering an unpaid
//     request with an x402 v2 exact offer and a fresh payee, verifying a paid retry's EIP-3009 authorization for real
//     and settling it through its facilitator onto FakeBase, then answering synthetic results in Parallel's schema;
//     scriptable rate limits, upstream failures after settlement (CO-30), lost and stalled answers and aged payees.
//   - base.go and base_evm.go, FakeBase: one Base chain served as two JSON-RPC sources (CDP-like and Alchemy-like),
//     USDC's transferWithAuthorization with FiatToken's checks, a finalized head the test moves, reorgs of the unsafe
//     head, disagreements and lags between the sources; and the EVM primitives both fakes share, EIP-712's digest and
//     secp256k1 signatures made and recovered with decred's library and Keccak-256.
//   - release_keys.go, release.go and release_site.go, FakeReleaseSite: a release of `ur` as its two holders sign it
//     (DESIGN §4.10, DESIGN-COMPUTE §45.7), under test key pairs drawn from one seed every lane shares
//     (NewFakeReleasePair, NewFakeKeyStatement), whole or broken one way (NewFakeRelease, FakeReleaseBreaks); and the
//     hosts that serve it, ur.io and a GitHub release, which replay, expire, withhold, break and send without end.
//   - file_site.go, FakeFileSite: the hosts of fixed files those stand on, with a log of every request, faults that
//     count the answers they changed, and a listener or CONNECT proxy for a real program.
//   - fake_https.go: the loopback HTTPS server the network fakes share, named .example hosts under a test authority
//     drawn from the seed, reached through each fake's dialer and trusted by its pool alone.
//   - broker.go, Broker: the broker in process, CSRV-M12-01's real engine (computeservice.ComputeEngine) on an
//     httptest server over FakeRedis twice (the main instance and {cmpa}'s), FakeAuthenticator, FakeServiceGates and
//     FakeAbuseGate on one clock, every handler the linked areas registered and not_built for the rest; test sidecars
//     (AddNetwork, AddSidecar) mint audience-compute tokens; the same broker takes real stores from its caller on the
//     local stack. broker_auth.go is FakeComputeAuthState, the newest verified state a test sets (networks, members,
//     roles, tags, consent, the admission flags, revocations, the compute block and its budgets); broker_stores.go the
//     tables' stand-ins the guard reads (compute_abuse_hold, compute_catalog_version, the region lookup);
//     broker_testhooks.go plants a test's handlers and the stand-ins through computeservice's sidecar_testhooks seam,
//     which the untagged build refuses (ErrBrokerPlantUnlinked).
//   - stores.go, FakeStores: the three markets compute credit is bought in (§9.5), each an HTTP fake on loopback that
//     BAL's server code talks to: stores_stripe.go's FakeStripe (Customers, Checkout Sessions, PaymentIntents on and
//     off session, card fingerprints, Refunds, disputes, webhook events signed under a test endpoint secret),
//     stores_apple.go's FakeAppStore (the Server API's lookups and history, Server Notifications V2, every object a JWS
//     under a test root chain with Apple's policy extensions) and stores_play.go's FakePlay (the Android Publisher
//     API's purchases, subscriptionsv2, voided purchases and order refunds, RTDN pushes under an id token its tokeninfo
//     answers); each market's notifications wait until the test delivers them, once, twice, out of order or never.
//     stores_stripe_paygo.go is Stripe's metered compute subscription (TIER-16, TIER-17, TIER-27, TIER-30): usage by
//     meter event, the invoice the threshold makes and the period's own, a Team's base price and seats on it, and an
//     invoice that fails, is retried, paid, voided or given up. stores_traffic.go keeps every market's calls and fails
//     them on demand (FakeStoreFault), counting where it acted.
//   - crypto_rail.go, FakeCryptoRail, and crypto_rail_zcash.go, FakeZcashRail: the wallet daemon and node a coin payment
//     is watched through (§9.5; TIER-6), blocks the test mines, one payment paid once or twice and a reorg that orphans
//     it; crypto_rail_bitcoin.go, FakeBitcoinRail, the node a Bitcoin payment is watched through and the Coinbase
//     account that makes its address; crypto_rail_rates.go, FakeCryptoRates, the price pages a quote needs two of to
//     agree; crypto_rail_usdc.go, FakeUsdcRail, a Solana USDC payment and its webhook, delivered once or twice.
//     crypto_rail_rpc.go keeps the rails' requests, names one no test scripted (ErrFakeCryptoRailUnscripted) and fails
//     them on demand.
//   - stored_count.go, FakeStoredCount: the hosted store's hourly stored count (TIER-19, TIER-23 to TIER-29), scripted
//     by a test or recorded from server's own sampler, with the faults that fail or reorder a page.
//   - reserve_recorder.go, ComputeReserveRecorder: every move of the credit the ledger sets aside, for an enclave's
//     month and for stored bytes, from a trigger on the test's private database, each draw beside its charge, and a
//     fault that fails a reserve's write.
//   - provider.go and provider_direct.go, FakeInferenceProvider: engy- and SayGM-like providers without a TEE (§6.6's
//     direct path), each an OpenAI-compatible host over TLS under the test authority, verifying btauth/1 for real
//     from the senders it trusts (FakeBtauthSigner, the broker's K_P) and refusing what it cannot check, serving the
//     model the script names, streaming, signing engy-like receipts over the request's hash under its own key,
//     answering usage lookups by nonce or body hash in three states, and refusing a call its account cannot cover.
//   - provider_tee.go, provider_tee_invoke.go and provider_records.go, FakeInferenceProvider's TEE half (ServeTee,
//     CTEST-M15-01): Chutes, or a second TEE provider under a slug of its own, serving models from attested instances
//     over the documented API: evidence for the device's nonce, an instance list with one-use nonces that expire on the
//     clock, and an invoke that opens the sealed request and seals its scripted answer, by an envelope written apart
//     from INFER's; faults per instance (FakeInstanceFault, FakeTeeFault, FakeGpuFault) and per answer (FakeTeeTamper),
//     each counted where it acted; and the provider's usage records (FakeUsageRecords). Buffered calls alone.
//   - fake_net.go, FakeEvidenceNet: the hosts of several of these fakes as one network, which is the broker's tunnel
//     dialer, a device's own TLS and an HTTP client, every dial recorded and any host cut off on demand.
//   - provider_tee_gate.go, FakeTeeAuthority: what a deployment supplies at a TEE provider's gate, as
//     computeservice.ComputeTeeAuthority: the account's and the technical check, each passed or not on demand; its quote;
//     and its bill of an operation, read from the TEE half's usage records by the nonce the broker bound before the send.
//   - provider_account.go, FakeProviderAccount: URnetwork's prepaid US-dollar account at a provider paid directly
//     (§9.7, TEEP-6): a balance less every usage record's charge, transfers that land two days later, late or never, and
//     the usage source the daily reconciliation reads, with a record dropped or one URnetwork never charged.
//   - seller_prices.go, FakeSellerPrices: a TEE seller's own prices by tier, window and hour of the day, as the list its
//     host serves over TLS and as documents signed under the key the policy pins (TEE-7 to TEE-9).
//   - broker_tee_faults.go, FakeBrokerFaults: the real broker's handler behind a layer that lies on its two TEE routes,
//     keys swapped, forged or withheld, the route rewritten to one outside the TEE, answers changed, cut, dropped or
//     replayed and charges raised, each fault counted where it acted; and a TLS front of its own a device tunnels through.
//   - gamma_chain.go, gamma_venue.go and gamma_service.go, FakeGammaChain: Subtensor as the treasury reads and writes it
//     (§10.2, §10.4; PAY-5, PAY-7, TEEP-11), a computeservice.GammaChain in process whose blocks the test adds, keeping
//     runtime 493's rules for mints, daily caps, spends, nonces and the TAO/USD feed; FakeGammaVenue, Coinbase Prime as
//     the operator uses it, and FakeGammaPriceRecording, a synthetic week of prices both play; FakeGammaSitting, the
//     operator's host whose Prepare computeservice.GammaOperatorTopup asks for each step; WalletCounts for the hourly
//     wallet watch, with transactions no job sent; FakeGammaService, a provider's account of what was spent there, its
//     charges and its bill a UTC day; faults (FakeGammaFault) counted where they acted, and every call kept.
//   - seller_bill.go, FakeSellerBill: a TEE seller's monthly bill (entry 25 §50.11, D-CACHE-25; CACHE-20), the export
//     computeservice's cached-price check reads, each model's cached tokens billed for a month at the price a million a
//     test chooses; a month not yet closed, a failing export and a seller that sends no such bill; every read recorded,
//     so a test holds that the check read the closed month's bill and asked the seller nothing else.
//   - program_world.go, HostileProgramArchives, ReadProgramArchive and ReadPiSession: the .agentx archives an importer
//     must refuse (§29.8), each one real export with one rule broken, and a reader of the Pi sessions an export carries
//     (§29.7), written apart from the product's (CTEST-M13-08).
//   - enclave.go, FakeScriptedEnclaveProvider: the reference adapter's VM side with independent scripts for each
//     incarnation, opaque evidence documents, a fixture clock, and a call trace.
//   - git_host*.go, FakeGitHost: a git host over HTTPS a real git client clones from and pushes to (§36, §41, §42),
//     bare repositories that the machine's own git serves, answering as Forgejo at git.example and as GitHub at
//     github.example, or as GitLab or Bitbucket: pull requests and reviews, branch protection, workflow runs whose jobs
//     a test's functions decide or whose own steps run in a shell, archives and comparisons, tokens with scopes. Every
//     request and every ref pushed is logged with whose token made it, faults count where they acted, and a call it
//     doesn't serve is a named error.
//     git_host_reach.go lists how a client reaches it: the product's egress, a real git client's environment, a
//     listener in another network.
//   - web.go and web_resolver.go, FakeWeb: the web a fetch reaches (§22.4), named sites over HTTP and HTTPS under a test
//     authority on two loopback listeners, a resolver map with an answer sequence per name (DNS rebinding among them)
//     and a name for each class of §22.4's address corpus, redirects into private space, robots.txt variants,
//     compression bombs, fuzzed and huge HTML, charset variations, stalled bodies and the project's own saved pages
//     (testdata/web); its resolver and dialer are the pair FETCH's client takes, recording every lookup and dial.
//   - oauth.go, oauth_google.go, oauth_microsoft.go and oauth_egress.go, FakeOauthIssuer: OAuth 2.1 and OpenID Connect
//     issuers over TLS under a test authority (§25.3 to §25.7, R2-13), Google-like (per-platform clients, refresh
//     tokens never rotated, RFC 9207's iss, AuthorizationClient's tokens for Android), Microsoft-like (the tenant
//     template in iss, rotating refresh tokens each valid 90 days, Entra's refusals) and a strict rotator, a person's
//     own issuer, that consumes each refresh token and ends the grant when a consumed one comes back past its grace; an
//     authorization endpoint the test drives as the person (consent, granular scopes, refusals, a hostile issuer for
//     mix-up), PKCE S256 and single-use codes, ES256 ID tokens, revocation, refused clients, stops that drop an applied
//     answer, and every token presented logged; its access tokens are what FakeCalendarServer's TokenCheck takes
//     (CheckAccessToken), and its Egress is the sidecar.ServiceEgressDialer CONN's ServiceEgress reaches it through.
//   - plan_issuer.go, plan_device_code.go, plan_api.go and plan_exits.go, CTEST-M12-08: the two synthetic plan flows
//     (§30), browser registration with PKCE and a paced device code, strict refresh and revocation, a scripted
//     Responses API and model catalog, and the request bytes and socket peer as an exit witness. The issuer and API
//     share the loopback TLS fake. Fixture URLs, client IDs, scope extensions and wire choices await the provider
//     live check and stay in this package.
//   - tee.go, tee_tdx.go, tee_sev.go and tee_vtpm.go, FakeTeeEvidence: TEE evidence a verifier can check (§5.3, §5.7),
//     under test roots (FakeTeeRoots) that pass only under a policy pinning them (ApplyPolicy): Intel TDX quotes
//     (versions 4 and 5) and AMD SEV-SNP reports (VCEK or VLEK) of named machines, encoded by the vendored libraries'
//     own encoders, binding the report data, launch data and measurements the caller sets; both vendors' collateral, each
//     item with its own issue and next-update times, served at the broker's cache paths and the vendors' own; an SVSM
//     vTPM (FakeVtpm) with its report, quote and credential activation; and §18's negative vectors as options of one
//     quote or report (FakeTeeFault). Verifier is ATTEST's front door over it. On every leg but js, where ATTEST links no
//     CPU verifier; FakeEnclaveProvider with it.
//   - tee_gpu.go, FakeTeeEvidence's NVIDIA half: a machine's GPU evidence (GpuEvidence) and an NRAS that verifies it and
//     answers signed tokens under a test root (ApplyGpuPolicy), with faults of the GPU (FakeGpuFault) and of NRAS's own
//     answer (FakeNrasFault).
//   - enclave_provider.go, enclave_provider_guest.go and enclave_provider_setup.go, FakeEnclaveProvider: an enclave
//     provider and its VMs (§11.3, §11.6, §11.7): the reference provider's API as PROV's reference adapter speaks it
//     (computeservice.ComputeEnclaveSide), over VMs that boot in process on the test's clock, TDX or SEV-SNP, in each of
//     EPC-1's forms. FakeEnclaveGuest is the VM as the software in it sees it, its evidence FakeTeeEvidence's, with a
//     stand-in of the measured init where a test gives no software of its own (FakeEnclaveBoot, the real ur in enclave
//     mode); setup over SSH at a documentation address on port 22 or any other, reached through the broker's real
//     tunnel or a direct dial, FakeSetupAllowlist standing for the orchestrator's; its failures, each of §11.6's states
//     held, a VM lost, the account suspended, a call failed or its answer lost, a key or console given after the report,
//     a genuine VM holding other keys, a rewritten B; and a placement the provider's own scheduler signs.
//   - privacy.go, ComputePrivacy: DESIGN §22.7's guard extended to compute-1 to compute-11 (§18's Privacy row,
//     D-CSRV-2): canaries in every compute field no server may see, and the ciphertext, hashes and addresses a request
//     carries forbidden in what the servers keep and log; CC1 on the broker's handler, a hijacked tunnel captured at
//     its relay, CC3 over both Redis instances and the stand-in tables, CC4 over the service log, the engine's logger
//     and the metrics; the check that the broker's stores hold only compute rows' families, that compute-11's counts
//     name no network, that a NoLog route leaves no line and that independent runs use distinct cache salts; and
//     ComputePrivacyScenario, which an area's test runs its flow under (a call, a search, an enclave) as its handlers
//     land.
//   - release_packages.go, NewFakeReleasePackage: a release's deb, rpm and pacman packages as the real tools read them,
//     made on any machine but for the rpm, which rpmbuild makes; with a stub ur that answers --version and may fail at
//     its start or its self-test.
//   - release_ur.go, FakeReleaseUr: the real ur in a release's shape. sidecartest/cmd/releaseur builds it once on the
//     host with a release's own declarations read from a region of the file, and a test stamps a version, test release
//     keys and a featured list into a copy, so no test builds ur per version and no production key or shipped list is
//     touched.
//   - pack.go and pack_fixtures.go, FakePack: the packs people import, one for each form §43.6 names and each refusal
//     IMP tests, as files, a git tree, a tar or a zip. Nothing in one may run: each program in it leaves a marker
//     (FakePackMarkers) if anything runs it.
//   - registry.go, FakeRegistry: npm, PyPI and crates.io behind a FakeFileSite, with their own index and archive forms,
//     a package whose bytes were swapped behind its index, and lockfiles npm takes.
//   - featured.go, FakeFeaturedRelease: a signed release's featured.json (§43) with its reviews, valid by the product's
//     own reader, and its installation in the tagged build.
//   - scanners.go, FakeSkillScanners: the scanners a featured skill's review runs, scripted by commit, and the
//     observation bundle sidecarctl's review-skills reads.
//   - skills_site.go, PutSkills: a site that publishes skills at the well-known index.
//   - home.go, FakeHome: a person's home as macOS, Linux and Windows lay it out, with the harnesses INST-1 lists
//     installed in each way they come, every one a stand-in that leaves a marker if it runs.
//   - release_computer.go, FakeReleaseComputer: ur on a computer of its own (the package computer), installed and
//     updated by install.sh, apt, dpkg, dnf, rpm and pacman for real, and laid out as npm's, Homebrew's, a snap's, a
//     cloud image's and a person's own copy.
//
// Its rules, as sidecartest's:
//
//   - It imports the root, computeservice and searchsigner, owner decision 594's model and controller, operator-core's
//     interfaces, and sidecartest, its parent, and no server package; server imports it for T3, as it imports
//     sidecartest.
//   - A test that uses it is an external test package: an internal test of the root or of computeservice cannot import
//     it without a cycle, so a root test that drives these fakes declares package sidecar_test.
//   - What reaches past a format's public surface into a test's seam needs sidecar_testhooks, which no shipped build
//     carries: a test that drives a fake behind INFER's router or ATTEST's verifier builds with the tag, and on the
//     untagged build the same call answers a named error, never a quiet default.
//   - Every value is synthetic: .example hosts, RFC 5737 and RFC 3849 addresses where one is needed, and keys, hashes and
//     nonces drawn from a seed, so two fakes of one seed and one clock make the same bytes and vectors hold. A production
//     build trusts none of these keys: its verifier pins the release key alone (attest_policy_root.go).
//   - Each fake has a settings struct whose defaults only its Default...Settings sets (QD-702), a format's limits read
//     from the format owner's settings, which each fake's settings carry, and each takes the injected clock
//     (sidecartest.Clock). Nothing here sleeps: a stall is a barrier the test releases.
//   - Each fake fails a call it was not scripted for with a named error, never a default answer.
package computetest
