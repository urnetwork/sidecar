package computeservice

// POST compute/v1/infer/settle (INFER-M12-05; DESIGN-COMPUTE §6.6's step 4, §9.7's direct row, §18's names and direct
// path row and its ledger row): the route behind the engine's whole guard on the authorization's world, its calls
// admitted by POST compute/v1/infer/authorize, a settlement adapter that keeps the receipts it issued and answers its
// lookups by nonce, and the authorization's ledger fake, which settles as BAL-M12-21 does since QD-1678: the network
// charged the provider's whole charge, past the call's budget reservation where it runs over, nothing absorbed, and a
// network's direct calls refused at its second mismatch in 30 days.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A receipt the settlement adapter issued: the body it covers and the usage it vouches for.
type testSettleReceipt struct {
	bodySha256 []byte
	usage      *ComputeUsage
}

// One lookup the adapter was asked: by nonce, and whether a hash came with it.
type testSettleLookup struct {
	nonce    string
	withHash bool
}

// The provider's adapter as a settlement reaches it: its target from the policy, the receipts it issued, which alone
// verify, and its usage lookups by nonce, which answer what a test set, unknown otherwise, or fail.
type testSettleAdapter struct {
	ComputeProviderBase
	policy func() *sidecar.ComputePolicy

	stateLock sync.Mutex
	receipts  map[string]*testSettleReceipt
	usages    map[string]*ComputeUsage
	failing   bool
	lookups   []testSettleLookup
	verified  int
}

func newTestSettleAdapter(policy func() *sidecar.ComputePolicy) *testSettleAdapter {
	return &testSettleAdapter{
		ComputeProviderBase: ComputeProviderBase{ProviderId: testDirectProvider},
		policy:              policy,
		receipts:            map[string]*testSettleReceipt{},
		usages:              map[string]*ComputeUsage{},
	}
}

func (self *testSettleAdapter) DirectTarget(modelId string) (*ComputeDirectTarget, error) {
	return computeDirectTargetFromPolicy(self.policy(), self.ProviderId, modelId, testDirectMethod, testDirectPath)
}

func (self *testSettleAdapter) DirectUsage(ctx context.Context, nonce []byte, bodyHash []byte) (*ComputeUsage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lookups = append(self.lookups, testSettleLookup{nonce: string(nonce), withHash: 0 < len(bodyHash)})
	if self.failing {
		return nil, errors.New("the provider's usage lookup did not answer")
	}
	if usage, ok := self.usages[string(nonce)]; ok {
		copied := *usage
		return &copied, nil
	}
	return &ComputeUsage{State: ComputeUsageUnknown}, nil
}

func (self *testSettleAdapter) VerifyReceipt(receipt []byte, bodyHash []byte) (*ComputeUsage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	issued, ok := self.receipts[string(receipt)]
	if !ok {
		return nil, errors.New("the receipt is signed by no key the gate recorded")
	}
	if !computeDirectSameHash(issued.bodySha256, bodyHash) {
		return nil, errors.New("the receipt covers another request's body")
	}
	self.verified += 1
	copied := *issued.usage
	return &copied, nil
}

// A receipt over bodySha256 vouching for usage, finished.
func (self *testSettleAdapter) issue(bodySha256 []byte, usage *ComputeUsage) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *usage
	copied.State = ComputeUsageFinished
	receipt := []byte(fmt.Sprintf("engy-receipt-%d-%s", len(self.receipts), hex.EncodeToString(bodySha256[:4])))
	self.receipts[string(receipt)] = &testSettleReceipt{bodySha256: bodySha256, usage: &copied}
	return receipt
}

// Sets what the lookup answers of nonce.
func (self *testSettleAdapter) answer(nonce int64, usage *ComputeUsage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *usage
	self.usages[strconv.FormatInt(nonce, 10)] = &copied
}

// Sets whether the lookups fail.
func (self *testSettleAdapter) fail(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failing = failing
}

func (self *testSettleAdapter) asked() []testSettleLookup {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lookups)
}

// The adapters a settlement reaches: the one adapter, suspended or not.
type testSettleProviders struct {
	adapter *testSettleAdapter
}

func (self *testSettleProviders) Reachable(ctx context.Context, id ComputeProviderId) (ComputeProvider, error) {
	if id != self.adapter.ProviderId {
		return nil, ErrComputeProviderDisabled
	}
	return self.adapter, nil
}

// One settlement world: the authorization's, its settlement adapter, the gamma's value and the suspensions asked.
type testSettleWorld struct {
	*testDirectWorld
	adapter *testSettleAdapter

	stateLock  sync.Mutex
	suspended  []string
	gammaError error
}

// engy's gamma at $1.05 (§10.2).
const testSettleGammaNanoUsd = 1_050_000_000

func newTestSettleWorld(t *testing.T, edit func(world *testDirectWorld)) *testSettleWorld {
	settle := &testSettleWorld{}
	direct := newTestDirectWorld(t, func(world *testDirectWorld) {
		settle.adapter = newTestSettleAdapter(world.currentPolicy)
		world.settleDeps = &computeDirectSettleTestDeps{
			providers: &testSettleProviders{adapter: settle.adapter},
			gamma: func(ctx context.Context, provider ComputeProviderId) (int64, error) {
				settle.stateLock.Lock()
				defer settle.stateLock.Unlock()
				return testSettleGammaNanoUsd, settle.gammaError
			},
			suspend: settle.suspend,
		}
		if edit != nil {
			edit(world)
		}
	})
	settle.testDirectWorld = direct
	direct.ledger.stateLock.Lock()
	direct.ledger.now = direct.fixture.clock.Now
	direct.ledger.stateLock.Unlock()
	return settle
}

func (self *testSettleWorld) suspend(ctx context.Context, provider ComputeProviderId, reason string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.suspended = append(self.suspended, string(provider)+": "+reason)
	return nil
}

func (self *testSettleWorld) suspensions() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.suspended)
}

// A call admitted for body under requestId at version, the clock moved a millisecond after it so the next nonce is
// another.
func (self *testSettleWorld) admit(requestId sidecar.Id, body string, version uint64) (*protocol.InferAuthorizeRequest, *protocol.InferAuthorizeAnswer) {
	self.t.Helper()
	request := self.request(requestId, body)
	request.CatalogVersion = version
	answer := self.answer(self.authorize(request))
	self.fixture.clock.Advance(time.Millisecond)
	return request, answer
}

// The device's settlement of an admitted call, with receipt, nil for none.
func testSettleRequestOf(request *protocol.InferAuthorizeRequest, answer *protocol.InferAuthorizeAnswer, receipt []byte) *protocol.InferSettleRequest {
	return &protocol.InferSettleRequest{
		Model:           request.GetModel(),
		CatalogVersion:  request.GetCatalogVersion(),
		RequestId:       request.GetRequestId(),
		OpKey:           answer.GetOpKey(),
		Nonce:           request.GetNonce(),
		BodySha256:      request.GetBodySha256(),
		SettlementTag:   answer.GetSettlementTag(),
		SettlementEpoch: answer.GetSettlementEpoch(),
		Receipt:         receipt,
	}
}

// Serves a settlement through the engine.
func (self *testSettleWorld) settle(request *protocol.InferSettleRequest) *httptest.ResponseRecorder {
	self.t.Helper()
	body, err := proto.Marshal(request)
	if err != nil {
		self.t.Fatal(err)
	}
	return self.fixture.serve(http.MethodPost, "/v1/infer/settle", self.fixture.token(), string(body), map[string]string{
		"Content-Type": computeContentTypeProtobuf,
	})
}

// The answer of a 200.
func (self *testSettleWorld) settleAnswer(recorder *httptest.ResponseRecorder) *protocol.InferSettleAnswer {
	self.t.Helper()
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("answered %d %s", recorder.Code, recorder.Body.String())
	}
	answer := &protocol.InferSettleAnswer{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), answer); err != nil {
		self.t.Fatal(err)
	}
	return answer
}

// The flights of the test K_P over the fixture's Redis.
func (self *testSettleWorld) flights() *computeDirectFlights {
	return &computeDirectFlights{engine: self.fixture.engine, hotkey: self.signer.publicKey(), settings: self.settings.Broker}
}

// What the ledger settled for opKey, nil for nothing.
func (self *testSettleWorld) settled(opKey []byte) (*ComputeDirectSettleRequest, *ComputeDirectSettleAnswer) {
	self.ledger.stateLock.Lock()
	defer self.ledger.stateLock.Unlock()
	id, err := sidecar.IdFromBytes(opKey)
	if err != nil {
		return nil, nil
	}
	return self.ledger.settled[id], self.ledger.charged[id]
}

// What the ledger charged opKey's network past the call's budget reservation, with the rest of its charge.
func (self *testSettleWorld) overrun(opKey []byte) int64 {
	self.ledger.stateLock.Lock()
	defer self.ledger.stateLock.Unlock()
	id, err := sidecar.IdFromBytes(opKey)
	if err != nil {
		return 0
	}
	return self.ledger.overruns[id]
}

// The network's balance as the ledger keeps it, settled less unsettled charges.
func (self *testSettleWorld) balance() int64 {
	self.ledger.stateLock.Lock()
	defer self.ledger.stateLock.Unlock()
	return self.ledger.balanceNanoUsd
}

// Whether the ledger holds opKey open.
func (self *testSettleWorld) open(opKey []byte) bool {
	self.ledger.stateLock.Lock()
	defer self.ledger.stateLock.Unlock()
	id, _ := sidecar.IdFromBytes(opKey)
	_, ok := self.ledger.open[id]
	return ok
}

// Publishes version with the test model and a costlier one beside it, and models of its own.
func (self *testSettleWorld) publishModels(version uint64, extra ...*protocol.InferCatalogModel) {
	self.t.Helper()
	now := self.fixture.clock.Now()
	models := append([]*protocol.InferCatalogModel{testDirectCatalogModel(), testSettleCostlierModel()}, extra...)
	err := self.catalog.Publish(context.Background(), &ComputeCatalogVersion{
		Version:       version,
		PublishedTime: now,
		Answer:        &protocol.InferCatalogAnswer{Version: version, PublishedMs: now.UnixMilli(), Models: models},
		Exposures:     []*ComputeDirectExposure{{Provider: testDirectProvider, ModelId: "glm-5.2-max", WorstCaseNanoUsd: testDirectCostliestNanoUsd}},
		ExposureTime:  now,
	})
	if err != nil {
		self.t.Fatal(err)
	}
}

// The provider's costlier model, which a lying device's body may name: $10 a million in and $40 out.
func testSettleCostlierModel() *protocol.InferCatalogModel {
	entry := testDirectCatalogModel()
	entry.Model = "glm-5.2-max"
	entry.ProviderModelId = "glm-5.2-max"
	entry.InputNanoUsdPerMillion = 10_000_000_000
	entry.OutputNanoUsdPerMillion = 40_000_000_000
	return entry
}

// K_P's public key.
func (self *testHotkeySigner) publicKey() []byte {
	hotkey, _ := self.Hotkey(testDirectProvider)
	return hotkey.PublicKey
}

// A receipt of the declared model, 1,000 tokens in and 500 out, verified against the hash the broker kept by nonce:
// settled at the named version's prices, the ledger charging it whole within the reservation, and the call forgotten.
func TestSettleReceiptAgainstKeptHash(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{"model":"glm-5.2"}`, 1)
	receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: testDirectModel, InputTokens: 1000, OutputTokens: 500, ReasoningTokens: 120})
	answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	// 1,000 at $0.60 a million and 500 at $2.40: $0.0006 and $0.0012
	const want = 600_000 + 1_200_000
	if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED || answer.GetProviderChargeNanoUsd() != want ||
		answer.GetChargeNanoUsd() != want || answer.GetCoveredNanoUsd() != 0 || answer.GetServedModel() != testDirectModel {
		t.Fatalf("answer %v", answer)
	}
	if usage := answer.GetUsage(); usage.GetInputTokens() != 1000 || usage.GetOutputTokens() != 500 || usage.GetReasoningTokens() != 120 {
		t.Fatalf("usage %v", usage)
	}
	settled, _ := world.settled(authorized.GetOpKey())
	if settled == nil || settled.ChargeNanoUsd != want || settled.Units.InputTokens != 1000 || settled.Units.OutputTokens != 500 ||
		settled.CatalogVersion != 1 || settled.NetworkId != world.fixture.networkId {
		t.Fatalf("the ledger settled %+v", settled)
	}
	// engy priced in dollars at its gamma's value: the cost is the catalog charge less the markup, the receipt naming no
	// charge of its own
	if settled.CostNanoUsd != want*5/6 {
		t.Errorf("cost %d", settled.CostNanoUsd)
	}
	if len(world.adapter.asked()) != 0 {
		t.Error("a verified receipt asked the lookup too")
	}
	flights := world.flights()
	if _, found, _ := flights.call(context.Background(), request.GetNonce()); found {
		t.Error("the call's record outlived its settlement")
	}
	if _, found, _ := flights.hash(context.Background(), request.GetNonce()); found {
		t.Error("the hash outlived the call's settlement")
	}
	// a second delivery of the same call charges nothing more
	again := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	if again.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED {
		t.Fatalf("a repeat answered %v", again)
	}
	world.ledger.stateLock.Lock()
	charged := 0
	for _, settle := range world.ledger.settles {
		if settle.OpKey == settled.OpKey {
			charged += 1
		}
	}
	balance := world.ledger.balanceNanoUsd
	world.ledger.stateLock.Unlock()
	if balance != 10*1_000_000_000-want {
		t.Errorf("the balance is %d after one charge of %d", balance, want)
	}
	if charged < 1 {
		t.Error("nothing settled")
	}
}

// Where the broker's cache lost the call, the receipt is checked against the hash the settlement tag vouches for; a tag
// of another call, or a receipt over another call's body, is refused and charges nothing.
func TestSettleReceiptByTagAfterCacheLoss(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{"model":"glm-5.2","n":1}`, 1)
	other, otherAuthorized := world.admit(testComputeId("request-2"), `{"model":"glm-5.2","n":2}`, 1)
	receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: testDirectModel, InputTokens: 10, OutputTokens: 10})
	otherReceipt := world.adapter.issue(other.GetBodySha256(), &ComputeUsage{ModelId: testDirectModel, InputTokens: 20, OutputTokens: 20})
	world.fixture.redis.LoseKeys("{cmpd_")

	// another call's tag on this call's material
	forged := testSettleRequestOf(request, authorized, receipt)
	forged.SettlementTag = otherAuthorized.GetSettlementTag()
	requireDirectRefusal(t, world.settle(forged), ComputeRefusalInvalid, ComputeDirectInvalidTag)
	// this call's tag over another call's hash
	forged = testSettleRequestOf(request, authorized, otherReceipt)
	forged.BodySha256 = other.GetBodySha256()
	requireDirectRefusal(t, world.settle(forged), ComputeRefusalInvalid, ComputeDirectInvalidTag)
	if settled, _ := world.settled(authorized.GetOpKey()); settled != nil {
		t.Fatal("a refused settlement charged")
	}

	// another call's receipt with this call's own material is passed over: the lookup, unknown inside the window, decides
	stray := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, otherReceipt)))
	if stray.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_PENDING {
		t.Fatalf("another call's receipt answered %v", stray)
	}
	if settled, _ := world.settled(authorized.GetOpKey()); settled != nil {
		t.Fatal("another call's receipt charged this call")
	}

	answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED || answer.GetUsage().GetInputTokens() != 10 {
		t.Fatalf("answer %v", answer)
	}
	settled, _ := world.settled(authorized.GetOpKey())
	if settled == nil || settled.CatalogVersion != 1 || settled.NetworkId != world.fixture.networkId {
		t.Fatalf("the ledger settled %+v", settled)
	}
}

// A request that is not whole, and one whose kept record names another request, is refused before anything is read.
func TestSettleRefusesARequestNotWholeOrAnotherCalls(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{}`, 1)
	for label, edit := range map[string]func(settle *protocol.InferSettleRequest){
		"no tag":       func(settle *protocol.InferSettleRequest) { settle.SettlementTag = nil },
		"short hash":   func(settle *protocol.InferSettleRequest) { settle.BodySha256 = settle.BodySha256[:16] },
		"no nonce":     func(settle *protocol.InferSettleRequest) { settle.Nonce = 0 },
		"an alias":     func(settle *protocol.InferSettleRequest) { settle.Model = "engy-glm-5.2" },
		"local":        func(settle *protocol.InferSettleRequest) { settle.Model = "local-gemma-4-e2b-off" },
		"no operation": func(settle *protocol.InferSettleRequest) { settle.OpKey = nil },
	} {
		settle := testSettleRequestOf(request, authorized, nil)
		edit(settle)
		if code, reason := testDirectRefusal(t, world.settle(settle)); code != ComputeRefusalInvalid || reason != ComputeDirectInvalidRequest {
			t.Errorf("%s: %s %q", label, code, reason)
		}
	}
	// the broker's record names request-1: the material under another request id is no settlement of it
	settle := testSettleRequestOf(request, authorized, nil)
	settle.RequestId = testComputeId("request-9").Bytes()
	requireDirectRefusal(t, world.settle(settle), ComputeRefusalInvalid, ComputeDirectInvalidTag)
	if len(world.adapter.asked()) != 0 {
		t.Error("a refused settlement asked the provider")
	}
}

// A device whose body named a costlier model than it declared is charged the served model's whole catalog price, here
// $1.40 against a budget's last $0.25, the $1.15 past the call's budget reservation charged to the network too and
// nothing covered by URnetwork (Q-BAL-16 by the owner, QD-1678), and its network is flagged; a repeat of the
// settlement answers the same whole charge, covered zero, and charges nothing more (§9.7, §18's ledger row with BAL's
// fake).
func TestSettleCostlierReceiptChargedWholeToTheNetwork(t *testing.T) {
	world := newTestSettleWorld(t, func(world *testDirectWorld) {
		world.ledger.roomNanoUsd = 250_000_000
	})
	world.publishModels(2)
	request, authorized := world.admit(testComputeId("request-1"), `{"model":"glm-5.2-max"}`, 2)
	receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.2-max", InputTokens: 100_000, OutputTokens: 10_000})
	// 100,000 at $10 a million and 10,000 at $40: $1.40, all of it charged
	const whole = 1_400_000_000
	for _, delivery := range []string{"the settlement", "a repeat"} {
		answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
		if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED || answer.GetProviderChargeNanoUsd() != whole ||
			answer.GetChargeNanoUsd() != whole || answer.GetCoveredNanoUsd() != 0 {
			t.Fatalf("%s answered %v", delivery, answer)
		}
	}
	if settled, _ := world.settled(authorized.GetOpKey()); settled == nil || settled.ChargeNanoUsd != whole {
		t.Fatalf("the ledger was asked to settle %+v, want the whole charge", settled)
	}
	if balance, overrun := world.balance(), world.overrun(authorized.GetOpKey()); balance != 10*1_000_000_000-whole || overrun != whole-250_000_000 {
		t.Errorf("the balance is %d and the overrun %d after the whole charge", balance, overrun)
	}
	world.ledger.stateLock.Lock()
	mismatches := slices.Clone(world.ledger.mismatches)
	world.ledger.stateLock.Unlock()
	if len(mismatches) != 1 || mismatches[0].NetworkId != world.fixture.networkId || mismatches[0].ServedModelId != "glm-5.2-max" ||
		mismatches[0].CatalogId != testDirectName {
		t.Fatalf("mismatches %+v", mismatches)
	}
}

// Neither the hash, the nonce, the tag nor the receipt reaches a log line or the service log, on a settlement charged,
// one refused and one pending (compute-1, IC-13).
func TestSettleLogsNoHashOrReceipt(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	world.publishModels(2)
	request, authorized := world.admit(testComputeId("request-1"), `{"secret":"prompt"}`, 2)
	receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.2-max", InputTokens: 7, OutputTokens: 7})
	world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	forged := testSettleRequestOf(request, authorized, receipt)
	forged.SettlementTag = make([]byte, sha256.Size)
	world.settle(forged)
	pending, pendingAuthorized := world.admit(testComputeId("request-2"), `{"secret":"other"}`, 2)
	world.settleAnswer(world.settle(testSettleRequestOf(pending, pendingAuthorized, nil)))

	lines := world.logger.text()
	for _, entry := range world.fixture.serviceLog.lines() {
		lines += "\n" + fmt.Sprintf("%+v", entry)
	}
	for _, forbidden := range []string{
		hex.EncodeToString(request.GetBodySha256()),
		strconv.FormatInt(request.GetNonce(), 10),
		strconv.FormatInt(pending.GetNonce(), 10),
		hex.EncodeToString(authorized.GetSettlementTag()),
		string(receipt),
	} {
		if strings.Contains(lines, forbidden) {
			t.Errorf("a log line carries %s", forbidden)
		}
	}
	if !strings.Contains(lines, "served another model") {
		t.Error("the mismatch raised no alarm")
	}
}

// An Env whose stores and clock refuse, as a ledger's that cannot answer.
type refusingSettleEnv struct {
	refusingSearchEnv
}

func (self *refusingSettleEnv) Clock() (operator.Clock, error) {
	return nil, errors.New("a test env holds no clock")
}

// The real ledger over an Env asks BAL's calls (BAL-M12-21): stores that cannot answer are an error from each, never a
// charge, an admission or a flag; and a settlement the ledger cannot answer is 503, its hold kept, the device asking
// again.
func TestSettleRealLedgerAsksBalsCalls(t *testing.T) {
	ledger := NewComputeDirectLedger(&refusingSettleEnv{}, nil)
	if allowed, err := ledger.DirectAllowed(context.Background(), testComputeId("network-a")); err == nil || allowed {
		t.Errorf("allowed: %t %v", allowed, err)
	}
	if err := ledger.FlagMismatch(context.Background(), &ComputeDirectMismatch{NetworkId: testComputeId("network-a"), OpKey: testComputeId("op-1")}); err == nil {
		t.Error("a flag with no store answered")
	}
	_, err := ledger.SettleDirect(context.Background(), &ComputeDirectSettleRequest{NetworkId: testComputeId("network-a"), OpKey: testComputeId("op-1")})
	if err == nil {
		t.Error("a settlement with no store answered")
	}

	world := newTestSettleWorld(t, func(world *testDirectWorld) { world.ledger.settleErr = errors.New("the ledger did not answer") })
	request, authorized := world.admit(testComputeId("request-1"), `{}`, 1)
	receipt := world.adapter.issue(request.GetBodySha256(), &ComputeUsage{ModelId: testDirectModel, InputTokens: 1, OutputTokens: 1})
	requireComputeRefusal(t, world.settle(testSettleRequestOf(request, authorized, receipt)), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	if !world.open(authorized.GetOpKey()) {
		t.Fatal("the hold went with no settlement")
	}
	if _, inFlight, _ := world.flights().call(context.Background(), request.GetNonce()); !inFlight {
		t.Fatal("a settlement the ledger did not answer forgot its call")
	}
}
