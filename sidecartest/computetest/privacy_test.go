package computetest

// CTEST-M12-04's tests on both legs (DESIGN-COMPUTE §18's Privacy row): the broker's guard and the routes T2 serves
// keep compute-1 to compute-11 and nothing else, every compute canary and secret stays out of CC1 to CC4, the
// ciphertext and the address a request carries stay out of what servers keep and log, a key of another row's family
// or of none fails D-CSRV-2's check, and compute-11's counts carry no network. privacy_testhooks_test.go plants
// stand-ins for the handlers INFER and ATTEST have not landed, which the untagged leg cannot.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A harness's broker on T2 with network a, member alice and her consented laptop, stopped at the test's end.
type testPrivacyWorld struct {
	privacy *ComputePrivacy
	broker  *Broker
	network *BrokerNetwork
	aliceId sidecar.Id
	laptop  *BrokerSidecar
}

func newTestPrivacyWorld(t *testing.T, args *BrokerArgs) *testPrivacyWorld {
	t.Helper()
	privacy := NewComputePrivacy(nil)
	broker, err := privacy.NewBroker(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Stop)
	network, err := broker.AddNetwork("a", 0)
	if err != nil {
		t.Fatal(err)
	}
	aliceId, err := network.AddMember("alice", bridge.MemberRole_MEMBER_ROLE_OWNER)
	if err != nil {
		t.Fatal(err)
	}
	laptop, err := network.AddSidecar(&BrokerSidecarArgs{Label: "laptop", MemberId: aliceId, Consented: true})
	if err != nil {
		t.Fatal(err)
	}
	return &testPrivacyWorld{privacy: privacy, broker: broker, network: network, aliceId: aliceId, laptop: laptop}
}

// A run's system text as its calls send it, a fresh salt as its first line, which the harness is told of.
func testPrivacySystemText(t testing.TB, privacy *ComputePrivacy) string {
	t.Helper()
	salt, err := sidecar.NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	system := salt + "\n" + privacy.CanaryText(ComputeCanarySystemText)
	runId := sidecar.NewId()
	if err := privacy.CacheSalt(runId, runId, system); err != nil {
		t.Fatal(err)
	}
	return system
}

// A call's plaintext with a canary in every field no server may see, its run's salt first, sealed under a fresh key: a
// stand-in for the E2E envelope (INFER's, unlanded at M12), ciphertext either way. Answers the envelope and the
// plaintext.
func testPrivacyEnvelope(t *testing.T, privacy *ComputePrivacy) ([]byte, []byte) {
	t.Helper()
	plaintext, err := json.Marshal(map[string]any{
		"system":   testPrivacySystemText(t, privacy),
		"messages": []string{privacy.CanaryText(ComputeCanaryPrompt), privacy.CanaryText(ComputeCanaryToolCall), privacy.CanaryText(ComputeCanaryToolResult)},
		"file":     privacy.Canary(ComputeCanaryFile),
	})
	if err != nil {
		t.Fatal(err)
	}
	return testPrivacySeal(t, plaintext), plaintext
}

// plaintext under AES-256-GCM with a fresh key: the nonce, then the ciphertext.
func testPrivacySeal(t testing.TB, plaintext []byte) []byte {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, plaintext, nil)
}

// A search's authorization request as a device builds it (§21.5): the payee and a canary nonce sealed to a test
// signer key by the real seal (websearch_seal.go), which the broker relays unread. Answers the request's bytes, the
// payee and the sealed payee.
func testPrivacySearchRequest(t *testing.T, privacy *ComputePrivacy) ([]byte, []byte, []byte) {
	t.Helper()
	signerKey, err := hpke.MLKEM768X25519().DeriveKeyPair(fakeBytes("privacy", "search signer", 32))
	if err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultWebSearchSettings()
	asset, err := sidecar.WebSearchAddressOf(fakeBytes("privacy", "usdc contract", 20))
	if err != nil {
		t.Fatal(err)
	}
	payee := fakeBytes("privacy", "gateway payee "+sidecar.NewId().String(), 20)
	binding := &sidecar.WebSearchSealBinding{Engine: sidecar.WebSearchEngineParallel, Amount: 10000, Asset: asset, Network: "eip155:8453"}
	sealedPayee, _, err := sidecar.WebSearchSealPayee(signerKey.PublicKey(), &protocol.SearchPayee{
		PayTo: payee,
		Nonce: privacy.Canary(ComputeCanarySearchNonce),
	}, binding, settings)
	if err != nil {
		t.Fatal(err)
	}
	requestId := sidecar.NewId()
	body, err := proto.Marshal(&protocol.ComputeSearchAuthorizeRequest{
		CatalogVersion: 1,
		RequestId:      requestId[:],
		Attempt:        1,
		SealedPayee:    sealedPayee,
		Amount:         binding.Amount,
		Asset:          asset[:],
		Network:        binding.Network,
		Engine:         binding.Engine,
		Outcomes:       &protocol.SearchOutcomes{Ok: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body, payee, sealedPayee
}

// The broker through what T2 serves of a call's admission and settlement and a search's admission, each request
// carrying compute's content only as ciphertext: the catalog, a direct call's authorization over a body's hash, a TEE
// call's envelope, a dispute, a search's sealed payee and a budget raise. The scan finds no canary, cache salt or payee
// in CC1 to CC4, no ciphertext, hash or admission address in what the servers keep and log, every key of the
// broker's stores is a compute row's (D-CSRV-2), compute-11's counts name no network, a search's two routes, alone
// among those served, left no service log line, and the two calls' runs sent different salts.
func TestComputeServersSeeOnlyTheirRows(t *testing.T) {
	world := newTestPrivacyWorld(t, nil)
	privacy := world.privacy
	ctx := context.Background()

	privacy.CanaryText(ComputeCanarySearchQuery)
	privacy.CanaryText(ComputeCanarySearchObjective)
	privacy.ForbidKept(ComputeValueAdmissionAddress, []byte("127.0.0.1"))

	envelope, _ := testPrivacyEnvelope(t, privacy)
	privacy.ForbidKept("compute envelope", envelope)

	// a direct call's body never reaches the broker, only its hash, which compute-1 lets {cmpd_} keep until it settles
	directBody, err := json.Marshal(map[string]any{"model": "glm-5.2", "messages": []string{testPrivacySystemText(t, privacy), privacy.CanaryText(ComputeCanaryPrompt)}, "user": hex.EncodeToString(fakeBytes("privacy", "user", 16))})
	if err != nil {
		t.Fatal(err)
	}
	directHash := sha256.Sum256(directBody)
	privacy.ForbidKept("direct body hash", directHash[:])
	if err := privacy.DeclareKept("compute-1", "direct body hash", sidecartest.PrivacyClassRedis); err != nil {
		t.Fatal(err)
	}
	directNonce := strconv.FormatInt(world.broker.Clock().Now().UnixNano(), 10)
	authorizeBody := append(bytes.Clone(directHash[:]), directNonce...)

	searchBody, payee, sealedPayee := testPrivacySearchRequest(t, privacy)
	privacy.Forbid(ComputeValuePayee, payee)
	privacy.ForbidKept("sealed payee", sealedPayee)

	disputeBody := fmt.Appendf(nil, "request %s device 120 provider 125", sidecar.NewId())
	raiseBody := testPrivacySeal(t, []byte(privacy.CanaryText(ComputeCanaryToolCall)))
	privacy.ForbidKept("budget raise body", raiseBody)

	requests := []struct {
		method  string
		path    string
		body    []byte
		headers map[string]string
	}{
		{method: http.MethodGet, path: "/v1/catalog"},
		{method: http.MethodPost, path: "/v1/infer/authorize", body: authorizeBody},
		{method: http.MethodPost, path: "/v1/infer", body: envelope},
		{method: http.MethodPost, path: "/v1/infer/dispute", body: disputeBody},
		{method: http.MethodGet, path: "/v1/search/admission"},
		{method: http.MethodPost, path: "/v1/search/authorize", body: searchBody},
		{method: http.MethodPost, path: "/v1/budget/raise", body: raiseBody, headers: map[string]string{computeservice.ComputeIdempotencyKeyHeader: sidecar.NewId().String()}},
	}
	for _, request := range requests {
		response, err := world.laptop.Do(ctx, request.method, request.path, request.body, request.headers)
		if err != nil {
			t.Fatalf("%s %s: %v", request.method, request.path, err)
		}
		if response.Status == 0 {
			t.Fatalf("%s %s: no answer", request.method, request.path)
		}
	}

	lineRoutes := map[string]int{}
	for _, line := range world.broker.ServiceLog().Lines() {
		lineRoutes[line.Route] += 1
	}
	for _, route := range []string{computeservice.ComputeRouteCatalog, computeservice.ComputeRouteInferAuthorize, computeservice.ComputeRouteInfer, computeservice.ComputeRouteInferDispute, computeservice.ComputeRouteBudgetRaise} {
		if lineRoutes[route] != 1 {
			t.Errorf("%s left %d service log lines, want 1", route, lineRoutes[route])
		}
	}
	for _, route := range []string{computeservice.ComputeRouteSearchAdmission, computeservice.ComputeRouteSearchAuthorize} {
		if lineRoutes[route] != 0 {
			t.Errorf("%s left %d service log lines", route, lineRoutes[route])
		}
	}
	if privacy.ItemCount(sidecartest.PrivacyClassHandler) == 0 || privacy.ItemCount(sidecartest.PrivacyClassMetric) == 0 {
		t.Fatalf("the scan read %d handler and %d metric items", privacy.ItemCount(sidecartest.PrivacyClassHandler), privacy.ItemCount(sidecartest.PrivacyClassMetric))
	}
	// the stand-in tables answer the admissions, which project the abuse hold into the main instance
	if testPrivacyPlanted && privacy.ItemCount(sidecartest.PrivacyClassRedis) == 0 {
		t.Fatal("the admissions left nothing in Redis for CC3 to read")
	}
	privacy.Require(t, "a call and a search on T2")
}

// Independent runs need distinct salts. A continuation may retain its source's salt. A salt that reaches a server
// is found as its line, hex or raw bytes. A system text that starts with no salt is refused.
func TestComputeCacheSaltIsolatedAcrossIndependentRuns(t *testing.T) {
	world := newTestPrivacyWorld(t, nil)
	privacy := world.privacy
	newSalt := func() string {
		salt, err := sidecar.NewInferCacheSalt(nil)
		if err != nil {
			t.Fatal(err)
		}
		return salt
	}
	runA, runB, fork := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	saltA, saltB := newSalt(), newSalt()
	for _, call := range []struct {
		runId      sidecar.Id
		firstRunId sidecar.Id
		system     string
	}{
		{runId: runA, firstRunId: runA, system: saltA + "\nYou help."},
		{runId: runA, firstRunId: runA, system: saltA + "\nYou help.\nBriefly."},
		{runId: runB, firstRunId: runB, system: saltB + "\nYou help."},
		{runId: fork, firstRunId: runA, system: saltA + "\nYou help."},
	} {
		if err := privacy.CacheSalt(call.runId, call.firstRunId, call.system); err != nil {
			t.Fatal(err)
		}
	}
	if findings := privacy.CheckCacheSalts(); len(findings) != 0 {
		t.Fatalf("an independent salt or an inherited salt was refused: %v", findings)
	}
	for _, system := range []string{"", "You help.", "You help.\n" + saltA} {
		if err := privacy.CacheSalt(runA, runA, system); err == nil {
			t.Errorf("%q starts with a salt", system)
		}
	}
	if err := privacy.CacheSalt(runB, runB, saltA+"\nYou help."); err != nil {
		t.Fatal(err)
	}
	findings := privacy.CheckCacheSalts()
	if len(findings) != 1 || !strings.Contains(findings[0], runA.String()) || !strings.Contains(findings[0], runB.String()) || strings.Contains(findings[0], saltA) {
		t.Errorf("a salt two runs send: %v", findings)
	}

	// planted where a broker bug would put it
	saltBytes, err := hex.DecodeString(strings.TrimSuffix(strings.TrimPrefix(saltB, "[ur:"), "]"))
	if err != nil {
		t.Fatal(err)
	}
	for label, value := range map[string][]byte{"line": []byte(saltB), "hex": []byte(hex.EncodeToString(saltBytes)), "raw": saltBytes} {
		leaky := newTestPrivacyWorld(t, nil)
		if err := leaky.privacy.CacheSalt(runB, runB, saltB+"\nYou help."); err != nil {
			t.Fatal(err)
		}
		if findings := leaky.privacy.Scan(); len(findings) != 0 {
			t.Errorf("%s: before it leaks: %v", label, findings)
		}
		if err := leaky.broker.Redis().Set(t.Context(), computeservice.ComputeNetworkRedisKey(leaky.network.NetworkId), value, 0); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, finding := range leaky.privacy.Scan() {
			found = found || (finding.Needle == ComputeSecretCacheSalt && finding.Class == sidecartest.PrivacyClassRedis)
		}
		if !found {
			t.Errorf("%s: a salt in a server's store was not found", label)
		}
	}
}

// I-18's guard and D-CSRV-2 over the broker's live stores: every key compute's key builders make, each on its instance,
// is a family of compute-1 to compute-11 and passes; a key of a family another row names (evs's soft state) fails
// D-CSRV-2 alone, and one no row names fails both.
func TestComputeSchemaGuardCoversTheFamilies(t *testing.T) {
	world := newTestPrivacyWorld(t, nil)
	ctx := context.Background()
	networkId := world.network.NetworkId
	hotkey := sha256.Sum256([]byte("a provider's hotkey"))
	mainKeys := []string{
		computeservice.ComputeNetworkRedisKey(networkId),
		computeservice.ComputeBudgetRedisKey(networkId, world.laptop.SidecarId),
		computeservice.ComputeDirectInFlightRedisKey(hotkey[:]),
		computeservice.ComputeDirectPendingRedisKey(hotkey[:]),
		computeservice.ComputePromoFailureRedisKey(networkId),
		model.ComputeAbuseHoldRedisKey(networkId),
		computeservice.ComputeEnclaveRedisKey(sidecar.NewId()),
		computeservice.ComputeCollateralRedisKey(sha256.Sum256([]byte("a vendor's item"))),
		computeservice.ComputeSearchRateRedisKey(networkId),
		computeservice.ComputeSearchLimiterRedisKey(),
		computeservice.ComputeSearchOutcomesRedisKey(),
	}
	for _, key := range mainKeys {
		if err := world.broker.Redis().Set(ctx, key, []byte("v"), 0); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	if err := world.broker.AdmissionsRedis().Set(ctx, computeservice.ComputeSearchAdmissionsRedisKey(), []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	findings, err := world.privacy.CheckStores(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("compute's own keys: %v", findings)
	}
	keys, err := world.privacy.redisKeys()
	if err != nil || len(keys) < len(mainKeys)+1 {
		t.Fatalf("the check read %d keys: %v", len(keys), err)
	}

	// another row's family: I-18's guard passes it, D-CSRV-2 does not
	strayKey := "{evsq_" + sidecar.EvsKeyId(sidecar.NewId()) + "}"
	if err := world.broker.Redis().Set(ctx, strayKey, []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	findings, err = world.privacy.CheckStores(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0], strayKey) || !strings.Contains(findings[0], "D-CSRV-2") {
		t.Fatalf("a key of evs's family: %v", findings)
	}
	if err := world.broker.Redis().Delete(ctx, []string{strayKey}); err != nil {
		t.Fatal(err)
	}

	// no row's family: both
	unlistedKey := "{cmpz_" + sidecar.EvsKeyId(networkId) + "}"
	if err := world.broker.AdmissionsRedis().Set(ctx, unlistedKey, []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	findings, err = world.privacy.CheckStores(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || !strings.Contains(findings[0], "{cmpz_}") || !strings.Contains(findings[1], "{cmpz_}") {
		t.Fatalf("a key of no row's family: %v", findings)
	}
}

// compute-11's counts carry no network: {cmpo}'s hour fields by class, as the counts script writes them, pass; a field
// naming network a's id, its laptop's in base32 or its member's in the value, and an outcome table row an area adds
// naming network b, each fail, naming whose id it is.
func TestComputeOutcomeCountsCarryNoNetwork(t *testing.T) {
	world := newTestPrivacyWorld(t, nil)
	ctx := context.Background()
	other, err := world.broker.AddNetwork("b", 0)
	if err != nil {
		t.Fatal(err)
	}
	hour := strconv.FormatInt(world.broker.Clock().Now().UTC().Truncate(time.Hour).Unix(), 10)
	counts := map[string][]byte{}
	for _, class := range []string{"ok", "provider_error", "timeout", "refused"} {
		counts[hour+":"+class] = []byte("3")
	}
	outcomesKey := computeservice.ComputeSearchOutcomesRedisKey()
	if err := world.broker.Redis().HashSet(ctx, outcomesKey, counts); err != nil {
		t.Fatal(err)
	}
	if findings := world.privacy.CheckOutcomeCounts(); len(findings) != 0 {
		t.Fatalf("hourly counts by class: %v", findings)
	}

	planted := map[string][]byte{
		hour + ":ok:" + sidecar.EvsKeyId(world.network.NetworkId):                                          []byte("1"),
		hour + ":timeout:" + strings.ToLower(base32.StdEncoding.EncodeToString(world.laptop.SidecarId[:])): []byte("1"),
		hour + ":refused": append([]byte("1 "), world.aliceId[:]...),
	}
	if err := world.broker.Redis().HashSet(ctx, outcomesKey, planted); err != nil {
		t.Fatal(err)
	}
	world.privacy.AddOutcomeSource(func() []*sidecartest.PrivacyItem {
		return []*sidecartest.PrivacyItem{{
			Class: sidecartest.PrivacyClassPostgres,
			Name:  "compute_search_outcome_hour",
			Body:  append([]byte(hour+" ok 3 "), other.NetworkId[:]...),
		}}
	})
	needles := map[string]bool{}
	for _, finding := range world.privacy.CheckOutcomeCounts() {
		needles[finding.Needle] = true
	}
	for _, needle := range []string{"network a", "sidecar laptop", "member of laptop", "network b"} {
		if !needles[needle] {
			t.Errorf("no finding of %s: %v", needle, needles)
		}
	}
}

// A testing.TB that records what a harness reports rather than failing, for a test that holds the harness to failing.
type testPrivacyRecorder struct {
	testing.TB
	failures []string
}

func (self *testPrivacyRecorder) Errorf(format string, args ...any) {
	self.failures = append(self.failures, fmt.Sprintf(format, args...))
}

func (self *testPrivacyRecorder) Helper() {
}

// An area's flow under RunComputePrivacyScenario: a clean one, which sends a call whose content rides only sealed,
// passes; one whose flow keeps its ciphertext in the broker's Redis, writes a key of another row's family and leaves a
// line for the search route fails on each, naming the scenario.
func TestComputePrivacyScenarioHoldsAnAreasFlow(t *testing.T) {
	sealedBody := []byte{}
	clean := &ComputePrivacyScenario{
		Name: "a clean flow",
		Run: func(t testing.TB, privacy *ComputePrivacy, broker *Broker) {
			network, err := broker.AddNetwork("a", 0)
			if err != nil {
				t.Fatal(err)
			}
			laptop, err := network.AddSidecar(&BrokerSidecarArgs{Label: "laptop", TagLabels: []string{"ci"}})
			if err != nil {
				t.Fatal(err)
			}
			sealedBody = testPrivacySeal(t, []byte(privacy.CanaryText(ComputeCanaryPrompt)))
			privacy.ForbidKept("call body", sealedBody)
			if _, err := laptop.Do(context.Background(), http.MethodPost, "/v1/infer/dispute", sealedBody, nil); err != nil {
				t.Fatal(err)
			}
		},
	}
	RunComputePrivacyScenario(t, clean)

	recorder := &testPrivacyRecorder{TB: t}
	leaky := &ComputePrivacyScenario{
		Name: "a leaky flow",
		Run: func(tb testing.TB, privacy *ComputePrivacy, broker *Broker) {
			clean.Run(t, privacy, broker)
			ctx := context.Background()
			networkId := broker.Networks()[0].NetworkId
			if err := broker.Redis().Set(ctx, computeservice.ComputeNetworkRedisKey(networkId), sealedBody, 0); err != nil {
				t.Fatal(err)
			}
			if err := broker.Redis().Set(ctx, "{evsq_"+sidecar.EvsKeyId(networkId)+"}", []byte("v"), 0); err != nil {
				t.Fatal(err)
			}
			broker.ServiceLog().Write(&computeservice.ComputeServiceLogEntry{Time: broker.Clock().Now(), RequestId: sidecar.NewId(), Route: computeservice.ComputeRouteSearchAuthorize, Status: http.StatusOK})
		},
	}
	RunComputePrivacyScenario(recorder, leaky)
	want := []string{"value call body in CC3/redis", "D-CSRV-2", "which leaves none"}
	for _, fragment := range want {
		found := false
		for _, failure := range recorder.failures {
			if strings.HasPrefix(failure, "a leaky flow: ") && strings.Contains(failure, fragment) {
				found = true
			}
		}
		if !found {
			t.Errorf("no failure names %q: %q", fragment, recorder.failures)
		}
	}
}
