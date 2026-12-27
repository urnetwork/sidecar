package computeservice

// POST compute/v1/infer/authorize (INFER-M12-04; DESIGN-COMPUTE §6.6's step 2, §18's names and direct path row at the
// broker): the route behind the engine's whole guard on the computeservice fixture's fakes, with a test's policy, catalog
// version, provider adapter, K_P signer and settlement key, and a ledger fake in BAL's place: BAL-M12-21's direct hold
// script has not landed, so the fake holds the declared worst case and keeps §9.7's exposure rule as the design writes
// it, which BAL's own tests hold its script to once it lands.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The test provider's identifiers: synthetic, every host under .example.
const (
	testDirectProvider       = ComputeProviderIdEngy
	testDirectModel          = "glm-5.2"
	testDirectName           = "engy-glm-5.2-off"
	testDirectHost           = "api.engy.example"
	testDirectReceiver       = "5ReceiverHotkeyOfTheTestProvider"
	testDirectMethod         = "POST"
	testDirectPath           = "/v1/chat/completions"
	testDirectSpendingHotkey = "5SpendingHotkeyOfTheTestBroker"
)

// A logger a test reads: every line it was given, formatted.
type testCapturingLogger struct {
	stateLock sync.Mutex
	lines     []string
}

func (self *testCapturingLogger) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

func (self *testCapturingLogger) Info(args ...any) { self.add(fmt.Sprint(args...)) }
func (self *testCapturingLogger) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testCapturingLogger) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testCapturingLogger) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}
func (self *testCapturingLogger) V(level int32) sidecar.Verbose {
	return testCapturingVerbose{logger: self}
}

func (self *testCapturingLogger) text() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return strings.Join(self.lines, "\n")
}

// Every level enabled, so a guarded line that would carry a value is caught too.
type testCapturingVerbose struct {
	logger *testCapturingLogger
}

func (self testCapturingVerbose) Enabled() bool    { return true }
func (self testCapturingVerbose) Info(args ...any) { self.logger.Info(args...) }
func (self testCapturingVerbose) Infof(format string, args ...any) {
	self.logger.Infof(format, args...)
}

// K_P's signer as a test holds it: an Ed25519 key, the messages it signed, and a failure to set.
type testHotkeySigner struct {
	key ed25519.PrivateKey

	stateLock sync.Mutex
	messages  [][]byte
	failing   bool
	none      bool
}

func newTestHotkeySigner() *testHotkeySigner {
	return &testHotkeySigner{key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))}
}

func (self *testHotkeySigner) Hotkey(provider ComputeProviderId) (*ComputeHotkey, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.none {
		return nil, errors.New("no K_P for the provider")
	}
	return &ComputeHotkey{Ss58: testDirectSpendingHotkey, PublicKey: self.key.Public().(ed25519.PublicKey), Scheme: ComputeBtauthSchemeEd25519}, nil
}

func (self *testHotkeySigner) Permit(ctx context.Context, provider ComputeProviderId, spend ComputeHotkeySpend) error {
	return ctx.Err()
}

// Every call names the reservation it pays from.
func (self *testHotkeySigner) SignBtauth(ctx context.Context, provider ComputeProviderId, message []byte, spend *ComputeHotkeySpend) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if spend == nil || spend.RequestId == (sidecar.Id{}) || spend.NanoUsd <= 0 {
		return nil, errors.New("a call that names no cost")
	}
	if self.failing {
		return nil, errors.New("the signer refused")
	}
	self.messages = append(self.messages, bytes.Clone(message))
	return ed25519.Sign(self.key, message), nil
}

func (self *testHotkeySigner) signed() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.messages)
}

// The provider's adapter as a test scripts it: its target from the policy, as an adapter's must be, or one a test
// plants, and its usage lookups by nonce.
type testDirectAdapter struct {
	ComputeProviderBase
	policy func() *sidecar.ComputePolicy

	stateLock sync.Mutex
	target    *ComputeDirectTarget
	states    map[string]ComputeUsageState
	failing   bool
	lookups   []string
}

func (self *testDirectAdapter) DirectTarget(modelId string) (*ComputeDirectTarget, error) {
	self.stateLock.Lock()
	planted := self.target
	self.stateLock.Unlock()
	if planted != nil {
		copied := *planted
		return &copied, nil
	}
	return computeDirectTargetFromPolicy(self.policy(), self.ProviderId, modelId, testDirectMethod, testDirectPath)
}

func (self *testDirectAdapter) DirectUsage(ctx context.Context, nonce []byte, bodySha256 []byte) (*ComputeUsage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lookups = append(self.lookups, string(nonce))
	if self.failing {
		return nil, errors.New("the lookup did not answer")
	}
	state, ok := self.states[string(nonce)]
	if !ok {
		state = ComputeUsageUnknown
	}
	return &ComputeUsage{State: state}, nil
}

func (self *testDirectAdapter) setState(nonce int64, state ComputeUsageState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.states[strconv.FormatInt(nonce, 10)] = state
}

// The adapters a test enables: the one adapter, or none.
type testDirectProviders struct {
	adapter  *testDirectAdapter
	disabled bool
}

func (self *testDirectProviders) Enabled(ctx context.Context, id ComputeProviderId) (ComputeProvider, error) {
	if self.disabled || id != self.adapter.ProviderId {
		return nil, ErrComputeProviderDisabled
	}
	return self.adapter, nil
}

// BAL's direct hold as §9.7 writes it, in memory: the declared worst case against what the balance has left after open
// holds, and the exposure rule, every open direct call at its costliest worst case leaving the balance at most
// ExposureNanoUsd below its floor for calls, zero. And its settlement (INFER-M12-05): the network charged the provider's
// whole charge, past the call's budget reservation (the provider's costliest worst case unless a test sets less room)
// where it runs over, which it keeps as the call's overrun, nothing absorbed (Q-BAL-16 by the owner, QD-1678); and
// §44.7's provider pause after a second unanswered overrun in the window.
type testDirectLedger struct {
	stateLock sync.Mutex
	// settled less unsettled charges
	balanceNanoUsd  int64
	exposureNanoUsd int64
	open            map[sidecar.Id]*ComputeDirectHoldRequest
	holds           []*ComputeDirectHoldRequest
	released        []sidecar.Id
	err             error
	// the budgets' room, which caps each reservation below the costliest worst case where positive
	roomNanoUsd int64
	settled     map[sidecar.Id]*ComputeDirectSettleRequest
	settles     []*ComputeDirectSettleRequest
	charged     map[sidecar.Id]*ComputeDirectSettleAnswer
	// the charges booked, whose operations' rows are deleted
	booked map[sidecar.Id]*ComputeDirectHoldRequest
	// each settled call's charge past its reservation, which the network was charged with the rest
	overruns     map[sidecar.Id]int64
	providerByOp map[sidecar.Id]ComputeProviderCode
	mismatches   []*ComputeDirectMismatch
	settleErr    error
}

func newTestDirectLedger() *testDirectLedger {
	return &testDirectLedger{
		balanceNanoUsd:  10 * 1_000_000_000,
		exposureNanoUsd: 5 * 1_000_000_000,
		open:            map[sidecar.Id]*ComputeDirectHoldRequest{},
		settled:         map[sidecar.Id]*ComputeDirectSettleRequest{},
		charged:         map[sidecar.Id]*ComputeDirectSettleAnswer{},
		booked:          map[sidecar.Id]*ComputeDirectHoldRequest{},
		overruns:        map[sidecar.Id]int64{},
		providerByOp:    map[sidecar.Id]ComputeProviderCode{},
	}
}

func (self *testDirectLedger) SettleDirect(ctx context.Context, request *ComputeDirectSettleRequest) (*ComputeDirectSettleAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settleErr != nil {
		return nil, self.settleErr
	}
	copied := *request
	self.settles = append(self.settles, &copied)
	if charged, ok := self.charged[request.OpKey]; ok {
		repeat := *charged
		repeat.State = controller.ComputeSettleRepeat
		return &repeat, nil
	}
	hold, ok := self.open[request.OpKey]
	if !ok {
		if slices.Contains(self.released, request.OpKey) {
			return &ComputeDirectSettleAnswer{State: controller.ComputeSettleReleased}, nil
		}
		return &ComputeDirectSettleAnswer{State: controller.ComputeSettleGone}, nil
	}
	reservation := hold.CostliestNanoUsd
	if 0 < self.roomNanoUsd && self.roomNanoUsd < reservation {
		reservation = max(self.roomNanoUsd, hold.HoldNanoUsd)
	}
	answer := &ComputeDirectSettleAnswer{State: controller.ComputeSettleSettled, AmountNanoUsd: request.ChargeNanoUsd}
	delete(self.open, request.OpKey)
	self.settled[request.OpKey] = &copied
	self.charged[request.OpKey] = answer
	self.providerByOp[request.OpKey] = hold.Provider
	self.overruns[request.OpKey] = max(0, request.ChargeNanoUsd-reservation)
	answer.OverrunNanoUsd = self.overruns[request.OpKey]
	if 0 < answer.OverrunNanoUsd {
		answer.BindingBudget = "agent_day"
	}
	self.balanceNanoUsd -= answer.AmountNanoUsd
	result := *answer
	return &result, nil
}

func (self *testDirectLedger) FlagMismatch(ctx context.Context, mismatch *ComputeDirectMismatch) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *mismatch
	self.mismatches = append(self.mismatches, &copied)
	return nil
}

func (self *testDirectLedger) DirectAllowed(ctx context.Context, networkId sidecar.Id, provider ComputeProviderCode) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return false, self.err
	}
	times := []time.Time{}
	for key, overrun := range self.overruns {
		call := self.settled[key]
		if self.providerByOp[key] == provider && call.NetworkId == networkId && overrun > 0 {
			times = append(times, call.EndTime)
		}
	}
	slices.SortFunc(times, time.Time.Compare)
	for i := 1; i < len(times); i++ {
		if times[i].Sub(times[i-1]) <= 30*24*time.Hour {
			return false, nil
		}
	}
	return true, nil
}

func (self *testDirectLedger) HeldFor(ctx context.Context, networkId sidecar.Id, opKey sidecar.Id, sidecarId sidecar.Id) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return false, self.err
	}
	hold := self.open[opKey]
	return hold != nil && hold.NetworkId == networkId && hold.SidecarId == sidecarId, nil
}

func (self *testDirectLedger) ChargedTo(ctx context.Context, networkId sidecar.Id, chargeId sidecar.Id, sidecarId sidecar.Id) (bool, error) {
	if held, err := self.HeldFor(ctx, networkId, chargeId, sidecarId); held || err != nil {
		return held, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	charge := self.booked[chargeId]
	return charge != nil && charge.NetworkId == networkId && charge.SidecarId == sidecarId, nil
}

// Books opKey's charge as compute_settle does, the operation's row deleted.
func (self *testDirectLedger) book(opKey sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.booked[opKey] = self.open[opKey]
	delete(self.open, opKey)
}

func (self *testDirectLedger) Hold(ctx context.Context, request *ComputeDirectHoldRequest) (*ComputeDirectHoldAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	copied := *request
	self.holds = append(self.holds, &copied)
	held, exposed := int64(0), int64(0)
	for _, open := range self.open {
		held += open.HoldNanoUsd
		exposed += open.CostliestNanoUsd
	}
	if self.balanceNanoUsd-held-request.HoldNanoUsd < 0 {
		return &ComputeDirectHoldAnswer{Refusal: &ComputeRefusal{Code: ComputeRefusalInsufficientQuota, Reason: string(controller.ComputeRefusalBalance)}}, nil
	}
	if self.balanceNanoUsd-exposed-request.CostliestNanoUsd < -self.exposureNanoUsd {
		return &ComputeDirectHoldAnswer{Refusal: &ComputeRefusal{Code: ComputeRefusalInsufficientQuota, Reason: string(controller.ComputeRefusalHeld), RetryAfter: time.Second}}, nil
	}
	opKey := sidecar.NewId()
	self.open[opKey] = &copied
	return &ComputeDirectHoldAnswer{Admitted: true, OpKey: opKey}, nil
}

func (self *testDirectLedger) Release(ctx context.Context, networkId sidecar.Id, opKey sidecar.Id) (controller.ComputeReleaseState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.released = append(self.released, opKey)
	if _, ok := self.charged[opKey]; ok {
		return controller.ComputeReleaseSettled, nil
	}
	if _, ok := self.open[opKey]; !ok {
		return controller.ComputeReleaseGone, nil
	}
	delete(self.open, opKey)
	return controller.ComputeReleaseReleased, nil
}

func (self *testDirectLedger) state() (holds []*ComputeDirectHoldRequest, released []sidecar.Id, openCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.holds), slices.Clone(self.released), len(self.open)
}

// One authorization world: a fixture with the route, a policy whose direct line pins the test provider, a catalog
// version listing its model with an exposure, the adapter, the signer, the ledger fake, the network's rows and the
// settlement key.
type testDirectWorld struct {
	t        *testing.T
	fixture  *computeFixture
	policy   *sidecar.ComputePolicy
	catalog  *fakeComputeCatalogStore
	adapter  *testDirectAdapter
	signer   *testHotkeySigner
	ledger   *testDirectLedger
	settings *ComputeEngineSettings
	logger   *testCapturingLogger
	vaultKey []byte
	// the settlement's seams (INFER-M12-05), nil for none
	settleDeps *computeDirectSettleTestDeps

	stateLock sync.Mutex
	rows      *protocol.AclComputeRows
	policyOn  bool
}

// The test policy's direct line.
func testAuthorizePolicy() *sidecar.ComputePolicy {
	return &sidecar.ComputePolicy{
		Version: 1,
		Direct: sidecar.ComputePolicyDirectLine{
			Providers: []*sidecar.ComputePolicyDirect{{
				Slug:           string(testDirectProvider),
				ApiHost:        testDirectHost,
				ReceiverHotkey: testDirectReceiver,
				Netuid:         53,
				Targets:        []*sidecar.ComputePolicyDirectTarget{{Method: testDirectMethod, Path: testDirectPath}},
				Models: []*sidecar.ComputePolicyDirectModel{{
					Model:           testDirectModel,
					ProviderModelId: testDirectModel,
					Aliases:         []string{"glm-5.2-1017"},
				}},
			}},
		},
	}
}

// The catalog's direct model: a 200K context at $0.60 a million in and 32K out at $2.40.
func testDirectCatalogModel() *protocol.InferCatalogModel {
	return &protocol.InferCatalogModel{
		Provider:                string(testDirectProvider),
		Model:                   testDirectModel,
		Kind:                    protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT,
		Label:                   string(sidecar.ComputeLabelNone),
		Efforts:                 []string{string(sidecar.InferEffortOff)},
		DefaultEffort:           string(sidecar.InferEffortOff),
		ContextWindow:           200_000,
		MaxOutput:               32_000,
		Tools:                   true,
		Modalities:              []string{"text"},
		ProviderModelId:         testDirectModel,
		InputNanoUsdPerMillion:  600_000_000,
		OutputNanoUsdPerMillion: 2_400_000_000,
		Host:                    testDirectHost,
		ReceiverHotkey:          testDirectReceiver,
		Targets:                 []*protocol.InferCatalogTarget{{Method: testDirectMethod, Path: testDirectPath}},
	}
}

// The provider's costliest worst case: $3.
const testDirectCostliestNanoUsd = 3 * 1_000_000_000

func newTestDirectWorld(t *testing.T, edit func(world *testDirectWorld)) *testDirectWorld {
	world := &testDirectWorld{
		t:        t,
		policy:   testAuthorizePolicy(),
		catalog:  &fakeComputeCatalogStore{},
		signer:   newTestHotkeySigner(),
		ledger:   newTestDirectLedger(),
		settings: DefaultComputeEngineSettings(),
		logger:   &testCapturingLogger{},
		vaultKey: bytes.Repeat([]byte{0x5c}, 32),
		policyOn: true,
	}
	world.adapter = &testDirectAdapter{
		ComputeProviderBase: ComputeProviderBase{ProviderId: testDirectProvider},
		policy:              world.currentPolicy,
		states:              map[string]ComputeUsageState{},
	}
	if edit != nil {
		edit(world)
	}
	world.fixture = newComputeFixture(t, &computeFixtureOptions{
		handlers:     map[string]ComputeHandler{ComputeRouteInferAuthorize: serveComputeInferAuthorize, ComputeRouteInferSettle: serveComputeInferSettle},
		settings:     world.settings,
		log:          world.logger,
		catalogStore: world.catalog,
		editDeps: func(deps *ComputeEngineDeps) {
			deps.Policy = world.currentPolicy
			deps.HotkeySigner = world.signer
			deps.DirectLedger = world.ledger
			deps.testDirect = &computeDirectTestDeps{
				providers: &testDirectProviders{adapter: world.adapter},
				rows: func(caller *ComputeCaller) (*protocol.AclComputeRows, bool) {
					world.stateLock.Lock()
					defer world.stateLock.Unlock()
					return world.rows, true
				},
				settlementKeyFile: testSettlementKeyFile(world.vaultKey),
			}
			deps.testDirectSettle = world.settleDeps
		},
	})
	world.publish(1)
	return world
}

// The policy the broker holds now, nil once a test takes it away.
func (self *testDirectWorld) currentPolicy() *sidecar.ComputePolicy {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.policyOn {
		return nil
	}
	return self.policy
}

// Publishes the next catalog version now, the test model and the provider's exposure in it.
func (self *testDirectWorld) publish(version uint64) {
	self.t.Helper()
	now := self.fixture.clock.Now()
	err := self.catalog.Publish(context.Background(), &ComputeCatalogVersion{
		Version:       version,
		PublishedTime: now,
		Answer: &protocol.InferCatalogAnswer{
			Version:     version,
			PublishedMs: now.UnixMilli(),
			Models:      []*protocol.InferCatalogModel{testDirectCatalogModel()},
		},
		Exposures:    []*ComputeDirectExposure{{Provider: testDirectProvider, ModelId: "costliest", WorstCaseNanoUsd: testDirectCostliestNanoUsd}},
		ExposureTime: now,
	})
	if err != nil {
		self.t.Fatal(err)
	}
}

// A request for the test model, its nonce the broker's clock now and its request id the one given.
func (self *testDirectWorld) request(requestId sidecar.Id, body string) *protocol.InferAuthorizeRequest {
	hash := sha256.Sum256([]byte(body))
	return &protocol.InferAuthorizeRequest{
		CatalogVersion:  1,
		Model:           testDirectName,
		RequestId:       requestId.Bytes(),
		MaxInputTokens:  1000,
		MaxOutputTokens: 1000,
		BodySha256:      hash[:],
		Nonce:           self.fixture.clock.Now().UnixNano(),
	}
}

// Serves request through the engine.
func (self *testDirectWorld) authorize(request *protocol.InferAuthorizeRequest) *httptest.ResponseRecorder {
	self.t.Helper()
	body, err := proto.Marshal(request)
	if err != nil {
		self.t.Fatal(err)
	}
	return self.fixture.serve(http.MethodPost, "/v1/infer/authorize", self.fixture.token(), string(body), map[string]string{
		"Content-Type": computeContentTypeProtobuf,
	})
}

// The answer of a 200.
func (self *testDirectWorld) answer(recorder *httptest.ResponseRecorder) *protocol.InferAuthorizeAnswer {
	self.t.Helper()
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("answered %d %s", recorder.Code, recorder.Body.String())
	}
	answer := &protocol.InferAuthorizeAnswer{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), answer); err != nil {
		self.t.Fatal(err)
	}
	return answer
}

// The refusal's code and reason.
func testDirectRefusal(t *testing.T, recorder *httptest.ResponseRecorder) (ComputeRefusalCode, string) {
	t.Helper()
	body := &computeRefusalBody{}
	if recorder.Header().Get("Content-Type") != computeContentTypeJson {
		t.Fatalf("answered %d with no refusal: %q", recorder.Code, recorder.Body.String())
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), body); err != nil {
		t.Fatal(err)
	}
	return body.Code, body.Reason
}

// Fails unless recorder refused with code and reason.
func requireDirectRefusal(t *testing.T, recorder *httptest.ResponseRecorder, code ComputeRefusalCode, reason string) {
	t.Helper()
	gotCode, gotReason := testDirectRefusal(t, recorder)
	if gotCode != code || gotReason != reason {
		t.Fatalf("refused %s %q, want %s %q", gotCode, gotReason, code, reason)
	}
}

// An answer whose headers sign the policy's target, receiver and the request's hash and nonce under K_P, and whose tag
// checks under the broker's settlement key.
func (self *testDirectWorld) requireSigned(request *protocol.InferAuthorizeRequest, answer *protocol.InferAuthorizeAnswer) {
	self.t.Helper()
	headers := answer.GetHeaders()
	if headers.GetVersion() != ComputeBtauthVersion || headers.GetHotkey() != testDirectSpendingHotkey ||
		headers.GetReceiver() != testDirectReceiver || headers.GetNonce() != request.GetNonce() ||
		headers.GetCrypto() != ComputeBtauthSchemeEd25519 {
		self.t.Fatalf("headers %v", headers)
	}
	if answer.GetMethod() != testDirectMethod || answer.GetTarget() != testDirectPath {
		self.t.Fatalf("target %s %s", answer.GetMethod(), answer.GetTarget())
	}
	message, err := computeBtauthMessage(ComputeBtauthSchemeEd25519, testDirectMethod, testDirectPath, request.GetBodySha256(),
		request.GetNonce(), testDirectSpendingHotkey, testDirectReceiver)
	if err != nil {
		self.t.Fatal(err)
	}
	signature, err := hex.DecodeString(strings.TrimPrefix(headers.GetSignature(), "0x"))
	if err != nil || !ed25519.Verify(self.signer.key.Public().(ed25519.PublicKey), message, signature) {
		self.t.Fatalf("the signature does not verify over the message")
	}
	keys, err := newComputeSettlementKeys(testSettlementKeyFile(self.vaultKey), self.settings.Broker)
	if err != nil {
		self.t.Fatal(err)
	}
	if !keys.check(self.fixture.clock.Now(), answer.GetSettlementEpoch(), answer.GetSettlementTag(), answer.GetOpKey(),
		request.GetBodySha256(), request.GetNonce(), self.signer.key.Public().(ed25519.PublicKey)) {
		self.t.Fatal("the settlement tag does not check")
	}
	if answer.GetBrokerTimeMs() != self.fixture.clock.Now().UnixMilli() {
		self.t.Fatalf("broker time %d", answer.GetBrokerTimeMs())
	}
}

// A direct call signed: the policy's target and receiver, the request's hash and nonce, the declared model's worst case
// held, its operation key answered, and the call recorded by nonce.
func TestAuthorizeSignsAndRecordsTheCall(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	request := world.request(testComputeId("request-1"), `{"model":"glm-5.2"}`)
	answer := world.answer(world.authorize(request))
	world.requireSigned(request, answer)
	holds, _, openCount := world.ledger.state()
	if len(holds) != 1 || openCount != 1 {
		t.Fatalf("%d holds, %d open", len(holds), openCount)
	}
	flights := &computeDirectFlights{engine: world.fixture.engine, hotkey: world.signer.key.Public().(ed25519.PublicKey), settings: world.settings.Broker}
	hash, found, err := flights.hash(context.Background(), request.GetNonce())
	if err != nil || !found || !bytes.Equal(hash, request.GetBodySha256()) {
		t.Fatalf("the hash by nonce: %v %v", found, err)
	}
	record, found, err := flights.call(context.Background(), request.GetNonce())
	if err != nil || !found {
		t.Fatalf("the call by nonce: %v %v", found, err)
	}
	opKey, err := sidecar.IdFromBytes(answer.GetOpKey())
	if err != nil || record.OpKey != opKey.String() || record.NetworkId != world.fixture.networkId.String() ||
		record.RequestId != testComputeId("request-1").String() {
		t.Fatalf("record %+v", record)
	}
}

// The broker signs for no host, receiver or target its policy's direct line does not list: an adapter's other target,
// host or receiver, a policy without the provider, and no policy at all are each refused before anything is held.
func TestAuthorizeRefusesHostOrReceiverOffPolicy(t *testing.T) {
	for _, c := range []struct {
		name   string
		target *ComputeDirectTarget
		policy func(policy *sidecar.ComputePolicy)
		code   ComputeRefusalCode
		reason string
	}{
		{name: "another path", target: &ComputeDirectTarget{Provider: testDirectProvider, Host: testDirectHost, Method: testDirectMethod,
			Path: "/v1/admin", ReceiverHotkey: testDirectReceiver, Model: testDirectModel, ProviderModelId: testDirectModel},
			code: ComputeRefusalModelRefused, reason: ComputeDirectRefusedPolicy},
		{name: "another host", target: &ComputeDirectTarget{Provider: testDirectProvider, Host: "api.attacker.example", Method: testDirectMethod,
			Path: testDirectPath, ReceiverHotkey: testDirectReceiver, Model: testDirectModel, ProviderModelId: testDirectModel},
			code: ComputeRefusalModelRefused, reason: ComputeDirectRefusedPolicy},
		{name: "another receiver", target: &ComputeDirectTarget{Provider: testDirectProvider, Host: testDirectHost, Method: testDirectMethod,
			Path: testDirectPath, ReceiverHotkey: "5AnotherReceiver", Model: testDirectModel, ProviderModelId: testDirectModel},
			code: ComputeRefusalModelRefused, reason: ComputeDirectRefusedPolicy},
		{name: "no direct provider", policy: func(policy *sidecar.ComputePolicy) { policy.Direct.Providers = nil },
			code: ComputeRefusalModelRefused, reason: ComputeDirectRefusedPolicy},
		{name: "no model", policy: func(policy *sidecar.ComputePolicy) { policy.Direct.Providers[0].Models = nil },
			code: ComputeRefusalModelRefused, reason: ComputeDirectRefusedPolicy},
	} {
		world := newTestDirectWorld(t, func(world *testDirectWorld) {
			world.adapter.target = c.target
			if c.policy != nil {
				c.policy(world.policy)
			}
		})
		recorder := world.authorize(world.request(testComputeId("request-1"), "{}"))
		gotCode, gotReason := testDirectRefusal(t, recorder)
		if gotCode != c.code || gotReason != c.reason {
			t.Errorf("%s: refused %s %q", c.name, gotCode, gotReason)
		}
		if holds, _, _ := world.ledger.state(); len(holds) != 0 || len(world.signer.signed()) != 0 {
			t.Errorf("%s: held %d, signed %d", c.name, len(holds), len(world.signer.signed()))
		}
	}
	world := newTestDirectWorld(t, func(world *testDirectWorld) { world.policyOn = false })
	recorder := world.authorize(world.request(testComputeId("request-1"), "{}"))
	if code, _ := testDirectRefusal(t, recorder); code != ComputeRefusalUnavailable {
		t.Errorf("no policy: %s", code)
	}
}

// The network's floor and providers, read from its verified projection, refuse a model labeled none past them.
func TestAuthorizeRefusesPastTheNetworksFloorAndProviders(t *testing.T) {
	for _, c := range []struct {
		name   string
		rows   *protocol.AclComputeRows
		reason string
	}{
		{name: "stopped", rows: &protocol.AclComputeRows{Providers: []string{"*"}, DirectStopped: []string{"engy"}}, reason: ComputeDirectRefusedStopped},
		{name: "floor", rows: &protocol.AclComputeRows{AssuranceFloor: protocol.ComputeAssurance_COMPUTE_ASSURANCE_AP, Providers: []string{"*"}},
			reason: string(sidecar.ComputeModelRuleFloor)},
		{name: "providers", rows: &protocol.AclComputeRows{AssuranceFloor: protocol.ComputeAssurance_COMPUTE_ASSURANCE_NONE, Providers: []string{"chutes"}},
			reason: string(sidecar.ComputeModelRuleProvider)},
		{name: "not private off", rows: &protocol.AclComputeRows{Providers: []string{"*"}, Tiers: []string{"enterprise", "light"}},
			reason: string(sidecar.ComputeModelRuleTier)},
		{name: "a tier of a later release", rows: &protocol.AclComputeRows{Providers: []string{"*"}, Tiers: []string{"later"}},
			reason: string(sidecar.ComputeModelRuleTier)},
	} {
		world := newTestDirectWorld(t, func(world *testDirectWorld) { world.rows = c.rows })
		requireDirectRefusal(t, world.authorize(world.request(testComputeId("request-1"), "{}")), ComputeRefusalModelRefused, c.reason)
		if holds, _, _ := world.ledger.state(); len(holds) != 0 {
			t.Errorf("%s: held", c.name)
		}
	}
	// the defaults, none and every provider, admit it
	world := newTestDirectWorld(t, func(world *testDirectWorld) {
		world.rows = &protocol.AclComputeRows{AssuranceFloor: protocol.ComputeAssurance_COMPUTE_ASSURANCE_NONE, Providers: []string{"engy"}}
	})
	world.answer(world.authorize(world.request(testComputeId("request-1"), "{}")))
}

// A nonce more than a second from the broker's clock either way is refused, holding and signing nothing.
func TestAuthorizeNonceOutsideOneSecondRefused(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	for _, offset := range []time.Duration{1001 * time.Millisecond, -1001 * time.Millisecond, time.Hour} {
		request := world.request(testComputeId("request-1"), "{}")
		request.Nonce = world.fixture.clock.Now().Add(offset).UnixNano()
		requireDirectRefusal(t, world.authorize(request), ComputeRefusalInvalid, ComputeDirectInvalidNonce)
	}
	for _, offset := range []time.Duration{time.Second, -time.Second} {
		request := world.request(sidecar.NewId(), "{}")
		request.Nonce = world.fixture.clock.Now().Add(offset).UnixNano()
		world.answer(world.authorize(request))
	}
	if holds, _, _ := world.ledger.state(); len(holds) != 2 {
		t.Errorf("%d holds", len(holds))
	}
}

// A nonce K_P signed is refused again within 15 seconds, whichever device or request asks, and taken again after.
func TestAuthorizeNonceReusedWithinFifteenSecondsRefused(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	first := world.request(testComputeId("request-1"), "{}")
	world.answer(world.authorize(first))
	again := world.request(testComputeId("request-2"), `{"other":true}`)
	again.Nonce = first.GetNonce()
	requireDirectRefusal(t, world.authorize(again), ComputeRefusalInvalid, ComputeDirectInvalidNonceReused)
	if len(world.signer.signed()) != 1 {
		t.Errorf("signed %d", len(world.signer.signed()))
	}
	// past the reuse window the nonce is free, though by then it is outside the skew: the store forgot it
	world.fixture.clock.Advance(world.settings.Broker.DirectNonceReuseWindow)
	flights := &computeDirectFlights{engine: world.fixture.engine, hotkey: world.signer.key.Public().(ed25519.PublicKey), settings: world.settings.Broker}
	taken, err := flights.takeNonce(context.Background(), first.GetNonce())
	if err != nil || !taken {
		t.Errorf("the nonce after its window: %v %v", taken, err)
	}
}

// A retry of a request is signed only once its earlier nonce's window has passed and the provider's lookup answers it
// unknown, which releases the earlier hold: before the window it is held; served or serving, refused.
func TestAuthorizeRetrySignedOnlyAfterUnknown(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	requestId := testComputeId("request-1")
	first := world.request(requestId, "{}")
	firstAnswer := world.answer(world.authorize(first))
	firstOpKey, err := sidecar.IdFromBytes(firstAnswer.GetOpKey())
	if err != nil {
		t.Fatal(err)
	}

	world.fixture.clock.Advance(2 * time.Second)
	retry := world.request(requestId, "{}")
	recorder := world.authorize(retry)
	requireDirectRefusal(t, recorder, ComputeRefusalHeld, ComputeDirectHeldWindow)
	if !strings.Contains(recorder.Body.String(), `"retry_after_ms":8000`) {
		t.Errorf("the window's retry: %s", recorder.Body.String())
	}

	world.fixture.clock.Advance(9 * time.Second)
	world.adapter.setState(first.GetNonce(), ComputeUsageInProgress)
	requireDirectRefusal(t, world.authorize(world.request(requestId, "{}")), ComputeRefusalInvalid, ComputeDirectInvalidServed)
	world.adapter.setState(first.GetNonce(), ComputeUsageFinished)
	world.fixture.clock.Advance(time.Millisecond)
	requireDirectRefusal(t, world.authorize(world.request(requestId, "{}")), ComputeRefusalInvalid, ComputeDirectInvalidServed)
	if _, released, _ := world.ledger.state(); len(released) != 0 {
		t.Fatalf("released %v while the provider served", released)
	}

	world.adapter.setState(first.GetNonce(), ComputeUsageUnknown)
	world.fixture.clock.Advance(time.Millisecond)
	last := world.request(requestId, "{}")
	world.requireSigned(last, world.answer(world.authorize(last)))
	holds, released, openCount := world.ledger.state()
	if !slices.Equal(released, []sidecar.Id{firstOpKey}) || openCount != 1 {
		t.Fatalf("released %v, %d open of %d holds", released, openCount, len(holds))
	}
	flights := &computeDirectFlights{engine: world.fixture.engine, hotkey: world.signer.key.Public().(ed25519.PublicKey), settings: world.settings.Broker}
	if _, found, _ := flights.call(context.Background(), first.GetNonce()); found {
		t.Error("the released call is still recorded")
	}
}

// A provider whose lookup failed gets no new call, any request's, until DirectLookupFailingHold passes.
func TestAuthorizeRefusesProviderWithFailingLookup(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	requestId := testComputeId("request-1")
	first := world.request(requestId, "{}")
	world.answer(world.authorize(first))
	world.fixture.clock.Advance(11 * time.Second)
	world.adapter.stateLock.Lock()
	world.adapter.failing = true
	world.adapter.stateLock.Unlock()
	requireDirectRefusal(t, world.authorize(world.request(requestId, "{}")), ComputeRefusalCapacity, ComputeDirectCapacityLookup)
	world.fixture.clock.Advance(time.Millisecond)
	requireDirectRefusal(t, world.authorize(world.request(testComputeId("request-2"), "{}")), ComputeRefusalCapacity, ComputeDirectCapacityLookup)
	if holds, released, _ := world.ledger.state(); len(holds) != 1 || len(released) != 0 {
		t.Fatalf("%d holds, %d released", len(holds), len(released))
	}
	world.fixture.clock.Advance(world.settings.Broker.DirectLookupFailingHold)
	world.answer(world.authorize(world.request(testComputeId("request-3"), "{}")))
}

// A request naming a version older than the previous, or the previous past its 24 hours, is refused catalog_stale; the
// previous within them is taken.
func TestAuthorizeStaleCatalogRefused(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	world.fixture.clock.Advance(time.Hour)
	world.publish(2)
	world.fixture.clock.Advance(world.settings.Broker.CatalogCacheMaxAge)
	world.answer(world.authorize(world.request(sidecar.NewId(), "{}")))
	world.publish(3)
	world.fixture.clock.Advance(world.settings.Broker.CatalogCacheMaxAge)
	requireDirectRefusal(t, world.authorize(world.request(sidecar.NewId(), "{}")), ComputeRefusalCatalogStale, "")
	current := world.request(sidecar.NewId(), "{}")
	current.CatalogVersion = 2
	world.answer(world.authorize(current))
	world.fixture.clock.Advance(world.settings.Broker.CatalogPreviousGrace)
	previous := world.request(sidecar.NewId(), "{}")
	previous.CatalogVersion = 2
	requireDirectRefusal(t, world.authorize(previous), ComputeRefusalCatalogStale, "")
	// a model the version does not list, or at an effort it does not take, is refused before the nonce is spent
	other := world.request(sidecar.NewId(), "{}")
	other.CatalogVersion = 3
	other.Model = "engy-glm-5.2-high"
	requireDirectRefusal(t, world.authorize(other), ComputeRefusalModelRefused, ComputeDirectRefusedCatalog)
}

// The hold is the declared model's worst case at the named version's prices, its reservation's top the provider's
// costliest worst case; on BAL's rule, as the fake keeps it, a device that lies on every call leaves its network at most
// $5 below its floor, and every call on a small balance is still taken one at a time.
func TestAuthorizeHoldsDeclaredWorstCase(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	declared, err := model.ComputeWorstCase(200_000, 32_000, 600_000_000, 2_400_000_000)
	if err != nil {
		t.Fatal(err)
	}
	admitted := 0
	for i := range 10 {
		world.fixture.clock.Advance(time.Millisecond)
		recorder := world.authorize(world.request(testComputeId(fmt.Sprintf("request-%d", i)), "{}"))
		if recorder.Code == http.StatusOK {
			admitted += 1
			continue
		}
		requireDirectRefusal(t, recorder, ComputeRefusalInsufficientQuota, string(controller.ComputeRefusalHeld))
	}
	holds, _, openCount := world.ledger.state()
	for _, hold := range holds {
		if hold.HoldNanoUsd != declared || hold.CostliestNanoUsd != testDirectCostliestNanoUsd ||
			hold.CatalogId != "engy-glm-5.2" || hold.CatalogVersion != 1 || hold.Provider != ComputeProviderCodeEngy ||
			hold.NetworkId != world.fixture.networkId || hold.SidecarId != world.fixture.sidecarId {
			t.Fatalf("hold %+v", hold)
		}
	}
	// $10 with a $3 costliest worst case: five at once (§9.7's example)
	if admitted != 5 || openCount != 5 {
		t.Fatalf("admitted %d, %d open", admitted, openCount)
	}
	lied := int64(admitted) * testDirectCostliestNanoUsd
	if below := lied - world.ledger.balanceNanoUsd; 5*1_000_000_000 < below {
		t.Errorf("lying on every call leaves the network %d nano-USD below its floor", below)
	}

	small := newTestDirectWorld(t, func(world *testDirectWorld) { world.ledger.balanceNanoUsd = declared + 1 })
	small.answer(small.authorize(small.request(testComputeId("request-1"), "{}")))
	small.fixture.clock.Advance(time.Millisecond)
	recorder := small.authorize(small.request(testComputeId("request-2"), "{}"))
	if code, _ := testDirectRefusal(t, recorder); code != ComputeRefusalInsufficientQuota {
		t.Errorf("the second call on a small balance: %s", code)
	}
}

// Every seam the route needs fails closed: no signer, no hotkey, a signer that fails (its hold released), no adapter,
// no settlement key, and BAL's unbuilt direct hold, which the real ledger refuses.
func TestAuthorizeFailsClosedWithoutItsSeams(t *testing.T) {
	world := newTestDirectWorld(t, func(world *testDirectWorld) { world.signer.none = true })
	requireDirectRefusal(t, world.authorize(world.request(sidecar.NewId(), "{}")), ComputeRefusalCapacity, ComputeDirectCapacitySigner)

	world = newTestDirectWorld(t, func(world *testDirectWorld) { world.signer.failing = true })
	requireDirectRefusal(t, world.authorize(world.request(sidecar.NewId(), "{}")), ComputeRefusalCapacity, ComputeDirectCapacitySigner)
	if holds, released, openCount := world.ledger.state(); len(holds) != 1 || len(released) != 1 || openCount != 0 {
		t.Errorf("a failed signature's hold: %d held, %d released, %d open", len(holds), len(released), openCount)
	}

	world = newTestDirectWorld(t, nil)
	world.fixture.engine.deps.testDirect.providers = &testDirectProviders{adapter: world.adapter, disabled: true}
	requireDirectRefusal(t, world.authorize(world.request(sidecar.NewId(), "{}")), ComputeRefusalCapacity, ComputeDirectCapacityProvider)

	world = newTestDirectWorld(t, nil)
	world.fixture.engine.deps.testDirect.settlementKeyFile = []byte("key: short\n")
	if code, _ := testDirectRefusal(t, world.authorize(world.request(sidecar.NewId(), "{}"))); code != ComputeRefusalUnavailable {
		t.Errorf("no settlement key: %s", code)
	}
	if holds, _, _ := world.ledger.state(); len(holds) != 0 {
		t.Error("held without a settlement key")
	}

	world = newTestDirectWorld(t, func(world *testDirectWorld) { world.ledger.err = model.ErrComputeHoldPathUnbuilt })
	requireDirectRefusal(t, world.authorize(world.request(sidecar.NewId(), "{}")), ComputeRefusalCapacity, ComputeDirectCapacityLedger)
	if len(world.signer.signed()) != 0 {
		t.Error("signed with no hold")
	}
}

// BAL's direct hold path (BAL-M12-21) checks the hold whole before it asks any store: the ledger over an Env refuses a
// provider's costliest worst case below the declared model's, and holds nothing some other way.
func TestAuthorizeRealLedgerChecksTheDirectHoldBeforeAnyStore(t *testing.T) {
	ledger := NewComputeDirectLedger(nil, nil)
	_, err := ledger.Hold(context.Background(), &ComputeDirectHoldRequest{
		NetworkId: testComputeId("network-a"), RequestId: testComputeId("request-1"), SidecarId: testComputeId("sidecar-a"),
		CatalogId: "engy-glm-5.2", CatalogVersion: 1, Provider: ComputeProviderCodeEngy, PriceRead: 1,
		HoldNanoUsd: 2, CostliestNanoUsd: 1,
	})
	if !errors.Is(err, controller.ErrComputeLedgerArgs) {
		t.Errorf("the direct path: %v", err)
	}
}

// The hash is kept by nonce until it settles, at most 10 minutes: gone at 10 minutes on the broker's clock, while the
// call's record, which names no hash, stays for settlement by nonce.
func TestHashDroppedAfterTenMinutes(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	request := world.request(testComputeId("request-1"), "{}")
	world.answer(world.authorize(request))
	flights := &computeDirectFlights{engine: world.fixture.engine, hotkey: world.signer.key.Public().(ed25519.PublicKey), settings: world.settings.Broker}
	world.fixture.clock.Advance(world.settings.Broker.DirectHashTtl - time.Second)
	if _, found, _ := flights.hash(context.Background(), request.GetNonce()); !found {
		t.Fatal("the hash went before 10 minutes")
	}
	world.fixture.clock.Advance(time.Second)
	if _, found, _ := flights.hash(context.Background(), request.GetNonce()); found {
		t.Fatal("the hash is kept past 10 minutes")
	}
	if _, found, _ := flights.call(context.Background(), request.GetNonce()); !found {
		t.Fatal("the call's record went with the hash")
	}
	for key := range world.fixture.redis.Dump() {
		if strings.Contains(key, hex.EncodeToString(request.GetBodySha256())) {
			t.Errorf("a key names the hash: %s", key)
		}
	}
}

// Neither the hash, the nonce, the signature nor the tag reaches a log line or the service log, on a call signed, on a
// retry refused and on a signer that fails (IC-13, compute-1's never in a log).
func TestAuthorizeLogsNoHash(t *testing.T) {
	world := newTestDirectWorld(t, nil)
	requestId := testComputeId("request-1")
	request := world.request(requestId, `{"secret":"prompt"}`)
	answer := world.answer(world.authorize(request))
	world.fixture.clock.Advance(time.Second)
	world.authorize(world.request(requestId, `{"secret":"prompt"}`))
	world.signer.stateLock.Lock()
	world.signer.failing = true
	world.signer.stateLock.Unlock()
	world.fixture.clock.Advance(time.Millisecond)
	world.authorize(world.request(testComputeId("request-2"), `{"secret":"prompt"}`))

	lines := world.logger.text()
	for _, entry := range world.fixture.serviceLog.lines() {
		lines += "\n" + fmt.Sprintf("%+v", entry)
	}
	for _, forbidden := range []string{
		hex.EncodeToString(request.GetBodySha256()),
		strconv.FormatInt(request.GetNonce(), 10),
		strings.TrimPrefix(answer.GetHeaders().GetSignature(), "0x"),
		hex.EncodeToString(answer.GetSettlementTag()),
	} {
		if strings.Contains(lines, forbidden) {
			t.Errorf("a log line carries %s", forbidden)
		}
	}
	if len(world.fixture.serviceLog.lines()) < 3 {
		t.Errorf("%d service log lines", len(world.fixture.serviceLog.lines()))
	}
}
