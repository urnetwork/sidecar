// The test ground: T2 of §22.4, sidecars and engines in one process on fake stores, an injected clock
// and barriers, and what T3 reuses on real stores. Tests here are deterministic: time moves when a
// schedule moves it, and a goroutine is held where a schedule says, so nothing sleeps.
//
// What lives where:
//
//   - clock.go, the injected clock.
//   - barrier.go, the driver behind testHookBarrier, and actor.go, the processes a schedule runs,
//     kills and restarts. barrier_stall.go reads the runtime's goroutine dump, by which the driver tells
//     an actor blocked out of its sight from a slow one. testhooks.go and testhooks_enabled.go install
//     the driver on the root and on device/ under sidecar_testhooks; without the tag no site in this
//     module reaches it.
//   - faults.go, a store fault as a plan the next matching operation gets.
//   - blob_history.go, what a store's clients saw, and FI-30's check of it.
//   - privacy_*.go, §22.7's harness: privacy_capture.go the needles (canaries, hooked keys, forbidden
//     values) and the scan's findings, privacy_encode.go the forms a needle takes, privacy_scan.go the
//     one-pass scan, privacy_decompress.go the views a body opens, and the capture points:
//     privacy_handler.go CC1 and the request log, privacy_frame.go CC2's rule and frame sizes,
//     privacy_sources.go CC4 and the classes. leak.go and leak_enabled.go are its self-test's leaks,
//     linked only under sidecar_leaktest. privacy_asserts.go is the assert block's registry, each clause
//     with its gates, owners and registered tests, which a Gn-out sweep reads for what is missing, and
//     privacy_stored.go its two stored-state clauses: every stored commit a PrivateMessage or an external
//     commit, and StoredWriters, which holds evs's and gkm's writes to their families as they write.
//   - scenario.go, §22.7's scenarios: RunScenario holds a flow to the route allowlist, its canaries, a
//     capture over its stores, the scan, the schema guard and the stored-state asserts, and the registry
//     lists S1 to S13 by clause, tier and gate; scenarios/ holds the builders both tiers run (S3a, S4a).
//   - metadata_list.go, §2.8's list and its strict reader, and schema_guard*.go, §22.7's guard over it,
//     whose map is testdata/metadata/fields.yml.
//   - fake_blobs*.go, fake_redis*.go and the other fake_ files, with abuse_gate_fake.go, a fake of every
//     interface ServiceHost holds, gathered by fake_host.go.
//   - net*.go, connect clients in one process, built on connect's exported API alone (Q-TEST-1), and
//     net_platform.go, the seam through which T3 runs them on server's exchange instead.
//   - blobsuite and redissuite, the conformance suites, which take a fake or a real store.
//   - localstack, this module's own clients of the stack in local/, so the suites run on real stores
//     without go-redis or minio-go, which stay out of this module (§4.5).
//   - crossslot, §22.4's static lint, which make check runs on this module and server can run on its own
//     sidecar code.
//   - dns_store_fake.go and dns_store_suite.go, the seams of dnsservice and their suite, which runs
//     here on the fake and in server on dnshost.Store.
//   - gkm_store_suite.go, the conditional writes gkmservice rests on, which runs on FakeBlobs and
//     FakeRedis in gkmservice's tests and on server's clusters and Redis in server/gkm's T3.
//   - mxedge_store_fake.go, mxedgeservice's seam, which MAIL-M7-21's real store replaces.
//   - fake_record_streams.go and fake_record_auth.go, the record's seams (record_seam.go): evs's record-class refs,
//     §7.9's and §8's state at a pin, and §16.6's run files; record_streams_suite.go, the suite RECORD-M3-12's
//     binding passes on T2.
//   - smtp_*_fake.go, the sender's and the engine's seams in memory (§14): FakeSmtpProver,
//     FakeSmtpProofVerifier and FakeSmtpMailbox, whose suite is smtp_mailbox_suite.go.
//   - headcheck_fakes.go, §6.4's HeadCheck sources (rpc_headcheck_sources.go): a network's authorization
//     log as api holds it, which withholds and forks, and each device's log, pins and peers.
//   - smtp_mx*.go, the outside world outbound mail meets: ScriptedMx behind crypto/tls, RecordMx behind
//     a TLS server written from the RFCs, and MxWorld, a signed fixture DNS and dialer, all on
//     in-process pipes; smtp_edge_stub.go, StubSmtpEdge, which runs a sender before the engine exists.
//   - recording_backend.go, what FI-11 reads: RecordingBackend, a backend that logs every byte at its socket with
//     the audience state then, and MxProofLedger, the proofs an outbound edge accepted beside what each MX took.
//   - intercepting_proxy.go, CC4's TLS-intercepting fixture proxy with its own CA, which ur status reports: what it
//     decrypts is a capture source, and InterceptingOrigin is the real target behind it.
//   - outside_party.go, the outside services a hosted world reaches over HTTPS or plain HTTP: one party with its own
//     hosts, CA and post-quantum TLS, a log of every call, faults that count where they acted and an error for a call
//     nobody planned. On it stand fake_support.go, URnetwork's support workspace as devices see it, with support_desk.go
//     the people who answer, who work the real service too; audit_webhook_sink.go, a company's audit webhook, with
//     siem_sink.go the log system behind it, which checks the audit's chain and takes the record exports; and
//     fake_slack.go, an incoming webhook, for the monitor.
//   - scim_client.go, a company's identity provider writing to the directory over SCIM 2.0; mail_reports_feed.go, the
//     mailbox providers' DMARC and TLS reports and complaints; and metrics_scrape.go, what a metrics collector reads.
//   - fault, the FS schedule runner (§22.8), with catalog.yml, §22.8's rows and §23.6's gates, and
//     §22.8's rules across runs: twins, every write's lost response, the explorer and replays; the
//     oracle's StoreView over every store and readers' keys (store_view*.go, oracle.go); and GateFile,
//     the gate tool's gates.yml generated from the catalog and each gate's sweep (gate*.go).
//   - held_secrets.go, what each actor held, as testHookSecret gave it, which the StoreView opens with.
//   - model, §22.8's TLA+ models with run-tlc.sh, and around them, under sidecar_tlc, the runner that
//     checks each model, its mutants and liveness, modelled.yml's sources a gate reruns them on, and
//     mutants/mutants.yml, each invariant's refusing twins.
//   - legs, the every-leg runner, which builds each §4.7 leg's test binaries and runs them natively, in
//     a container or under Node, and vector, the leaf that holds a vector's bytes equal under every
//     variant and names the leg a mismatch happened on.
//   - load, §22.8's harness conventions: an open-loop driver, the one report shape, and a sampler of
//     heap, goroutines and Redis keys; testdata/targets.yml is R-TEST-7's ledger of what each run shows,
//     which targets_test.go holds.
//   - crasher.go, §22.6's crashers: CrasherSeed moves one into its target's corpus, where every go test
//     runs it as a seed, and names its regression test beside it; testdata/fuzz/registry.yml lists
//     every target, which check/fuzz_registry_test.go holds to the code and to §22.6.
//
// This package and its children import no server package, and server imports them for T3 (D-TEST-2).
package sidecartest
