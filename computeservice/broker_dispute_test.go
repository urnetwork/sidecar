package computeservice

// POST compute/v1/infer/dispute (INFER-M12-06; DESIGN-COMPUTE §6.7, D-BAL-11, compute-8): the route behind the engine's
// whole guard, with callers in several networks on one fake clock, over a dispute ledger fake that keeps the rule BAL's
// ComputeDispute keeps in SQL: once by request id, at most the ledger settings' 10 a network a UTC day, and the page at 3
// networks past 0.5% of the provider's requests that day. BAL's own statements run on the private stack
// (BAL-M12-14's TestDisputesCountedByNetworkAndCapped).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// BAL's disputes in memory, as ComputeDispute counts them.
type testDisputeLedger struct {
	now      func() time.Time
	settings *model.ComputeLedgerSettings

	stateLock sync.Mutex
	// by request id, with the time each was recorded
	requestDisputes map[sidecar.Id]*controller.ComputeDisputeRequest
	requestTimes    map[sidecar.Id]time.Time
	// the provider's booked requests today, by code
	providerRequests map[int16]int64
}

func newTestDisputeLedger(now func() time.Time) *testDisputeLedger {
	return &testDisputeLedger{
		now:              now,
		settings:         model.DefaultComputeLedgerSettings(),
		requestDisputes:  map[sidecar.Id]*controller.ComputeDisputeRequest{},
		requestTimes:     map[sidecar.Id]time.Time{},
		providerRequests: map[int16]int64{},
	}
}

func (self *testDisputeLedger) Dispute(ctx context.Context, request *controller.ComputeDisputeRequest) (*controller.ComputeDisputeAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.now()
	day := model.ComputeUtcDay(now)
	answer := &controller.ComputeDisputeAnswer{}
	if _, stands := self.requestDisputes[request.RequestId]; !stands {
		count := 0
		for requestId, dispute := range self.requestDisputes {
			if dispute.NetworkId == request.NetworkId && !self.requestTimes[requestId].Before(day) {
				count += 1
			}
		}
		if self.settings.DisputeNetworkDayMaxCount <= count {
			answer.Refusal = controller.ComputeDisputeRefusalLimit
			return answer, nil
		}
		copied := *request
		self.requestDisputes[request.RequestId] = &copied
		self.requestTimes[request.RequestId] = now
		answer.Recorded = true
	}
	networks := map[sidecar.Id]bool{}
	for requestId, dispute := range self.requestDisputes {
		if dispute.Provider == request.Provider && !self.requestTimes[requestId].Before(day) && self.requestTimes[requestId].Before(day.AddDate(0, 0, 1)) {
			answer.ProviderDisputes += 1
			networks[dispute.NetworkId] = true
		}
	}
	answer.ProviderNetworks = int64(len(networks))
	answer.ProviderRequests = self.providerRequests[request.Provider]
	answer.Paging = int64(self.settings.DisputePageNetworkCount) <= answer.ProviderNetworks &&
		answer.ProviderRequests*self.settings.DisputePageBasisPoints < answer.ProviderDisputes*10_000
	return answer, nil
}

// One dispute world: the fixture serving the route, its ledger fake, its log, and a token for a caller in each network
// a test admits.
type testDisputeWorld struct {
	t       *testing.T
	fixture *computeFixture
	ledger  *testDisputeLedger
	catalog *fakeComputeCatalogStore
	logger  *testCapturingLogger
}

func newTestDisputeWorld(t *testing.T) *testDisputeWorld {
	world := &testDisputeWorld{t: t, catalog: &fakeComputeCatalogStore{}, logger: &testCapturingLogger{}}
	var ledger *testDisputeLedger
	world.fixture = newComputeFixture(t, &computeFixtureOptions{
		handlers:     map[string]ComputeHandler{ComputeRouteInferDispute: serveComputeInferDispute},
		log:          world.logger,
		catalogStore: world.catalog,
		editDeps: func(deps *ComputeEngineDeps) {
			ledger = newTestDisputeLedger(nil)
			deps.DisputeLedger = ledger
		},
	})
	ledger.now = world.fixture.clock.Now
	world.ledger = ledger
	return world
}

// A token of a member device in the network of label, admitted, its gate open and its standing standard.
func (self *testDisputeWorld) networkToken(label string) string {
	fixture := self.fixture
	if label == "" {
		return fixture.token()
	}
	networkId, sidecarId := testComputeId("network-"+label), testComputeId("sidecar-"+label)
	clientId, memberId := testComputeId("client-"+label), testComputeId("member-"+label)
	fixture.authState.load(networkId, 0)
	fixture.authState.admit(&ComputeCaller{NetworkId: networkId, ClientId: clientId, SidecarId: sidecarId, MemberId: memberId, Consented: true})
	fixture.gates.AddServiceNetworks(sidecar.ServiceGateCompute, connect.Id(networkId))
	fixture.abuse.Set(connect.Id(networkId), sidecar.AbuseStandingStandard, true)
	connectSidecarId, connectMemberId := connect.Id(sidecarId), connect.Id(memberId)
	return fixture.authenticator.Issue(&sidecar.Principal{
		NetworkId:   connect.Id(networkId),
		ClientId:    connect.Id(clientId),
		SidecarId:   &connectSidecarId,
		MemberId:    &connectMemberId,
		Audience:    ComputeAudience,
		ProjVersion: 1,
		IssuedAt:    fixture.clock.Now(),
		ExpiresAt:   fixture.clock.Now().Add(15 * time.Minute),
	})
}

// A dispute of engy's charge for requestId: 100 tokens counted, 200 charged.
func testDisputeOf(requestId sidecar.Id) *protocol.InferDispute {
	return &protocol.InferDispute{
		RequestId:     requestId.Bytes(),
		Provider:      string(ComputeProviderIdEngy),
		ChargeId:      testComputeId("charge-" + requestId.String()[:4]).Bytes(),
		DeviceUsage:   &protocol.InferDisputeUsage{InputTokens: 100, OutputTokens: 10},
		ProviderUsage: &protocol.InferDisputeUsage{InputTokens: 200, OutputTokens: 10},
	}
}

// Serves dispute as token's caller.
func (self *testDisputeWorld) dispute(token string, dispute *protocol.InferDispute) *httptest.ResponseRecorder {
	self.t.Helper()
	body, err := proto.Marshal(dispute)
	if err != nil {
		self.t.Fatal(err)
	}
	return self.fixture.serve(http.MethodPost, "/v1/infer/dispute", token, string(body), map[string]string{
		"Content-Type": computeContentTypeProtobuf,
	})
}

// Whether a 200 recorded the dispute.
func (self *testDisputeWorld) recorded(recorder *httptest.ResponseRecorder) bool {
	self.t.Helper()
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("answered %d %s", recorder.Code, recorder.Body.String())
	}
	answer := &protocol.InferDisputeAnswer{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), answer); err != nil {
		self.t.Fatal(err)
	}
	return answer.GetRecorded()
}

// A network's disputes count at most 10 a UTC day: the 11th is refused rate_limited until the next UTC day, a repeat
// of one recorded is answered as it stands, and the next day counts afresh.
func TestDisputesCappedPerNetworkPerDay(t *testing.T) {
	world := newTestDisputeWorld(t)
	token := world.networkToken("")
	for i := range 10 {
		if !world.recorded(world.dispute(token, testDisputeOf(testComputeId("request-"+string(rune('a'+i)))))) {
			t.Fatalf("dispute %d was not recorded", i)
		}
	}
	if world.recorded(world.dispute(token, testDisputeOf(testComputeId("request-a")))) {
		t.Fatal("a repeat was recorded again")
	}
	recorder := world.dispute(token, testDisputeOf(testComputeId("request-k")))
	requireDirectRefusal(t, recorder, ComputeRefusalRateLimited, string(controller.ComputeDisputeRefusalLimit))
	now := world.fixture.clock.Now().UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	if retryAfter := recorder.Header().Get("Retry-After"); retryAfter == "" || recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("the refusal named no retry: %d %q", recorder.Code, retryAfter)
	}
	// another network's day is its own
	if !world.recorded(world.dispute(world.networkToken("b"), testDisputeOf(testComputeId("request-k")))) {
		t.Fatal("another network's dispute was capped by this one's")
	}
	world.fixture.clock.AdvanceTo(midnight)
	// a token of the new day: the earlier one has expired
	token = world.networkToken("")
	if !world.recorded(world.dispute(token, testDisputeOf(testComputeId("request-l")))) {
		t.Fatal("the next UTC day's dispute was refused")
	}
}

// The page's signal needs disputes from at least 3 networks past 0.5% of the provider's requests in the UTC day: many
// disputes from one or two networks raise nothing, and three networks under the share raise nothing either.
func TestDisputePageNeedsThreeNetworksPastHalfPercent(t *testing.T) {
	world := newTestDisputeWorld(t)
	engy := int16(ComputeProviderCodeEngy)
	world.ledger.stateLock.Lock()
	world.ledger.providerRequests[engy] = 1000
	world.ledger.stateLock.Unlock()
	paged := func() bool {
		return strings.Contains(world.logger.text(), "passed the page's share")
	}
	first := world.networkToken("")
	for i := range 6 {
		world.recorded(world.dispute(first, testDisputeOf(testComputeId("request-a"+string(rune('a'+i))))))
	}
	world.recorded(world.dispute(world.networkToken("b"), testDisputeOf(testComputeId("request-b"))))
	if paged() {
		t.Fatal("two networks paged, however many disputes")
	}
	world.recorded(world.dispute(world.networkToken("c"), testDisputeOf(testComputeId("request-c"))))
	if !paged() {
		t.Fatal("three networks past 0.5% of the day's requests did not page")
	}

	// the next UTC day, under the share: 3 networks' 3 disputes in 10,000 requests
	world = newTestDisputeWorld(t)
	world.ledger.stateLock.Lock()
	world.ledger.providerRequests[engy] = 10_000
	world.ledger.stateLock.Unlock()
	for _, label := range []string{"", "b", "c"} {
		world.recorded(world.dispute(world.networkToken(label), testDisputeOf(testComputeId("request-"+label+"x"))))
	}
	if strings.Contains(world.logger.text(), "passed the page's share") {
		t.Fatal("three networks under the share paged")
	}
}

// Disputes alone never change the catalog: past the page, no version is published, and the provider is still listed.
func TestDisputeNeverChangesCatalog(t *testing.T) {
	world := newTestDisputeWorld(t)
	world.ledger.stateLock.Lock()
	world.ledger.providerRequests[int16(ComputeProviderCodeEngy)] = 10
	world.ledger.stateLock.Unlock()
	now := world.fixture.clock.Now()
	err := world.catalog.Publish(context.Background(), &ComputeCatalogVersion{
		Version: 1, PublishedTime: now,
		Answer: &protocol.InferCatalogAnswer{Version: 1, PublishedMs: now.UnixMilli(), Models: []*protocol.InferCatalogModel{testDirectCatalogModel()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"", "b", "c", "d"} {
		token := world.networkToken(label)
		for i := range 10 {
			world.recorded(world.dispute(token, testDisputeOf(testComputeId("r-"+label+string(rune('a'+i))))))
		}
	}
	if !strings.Contains(world.logger.text(), "passed the page's share") {
		t.Fatal("the disputes did not page")
	}
	versions, err := world.catalog.Newest(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 || versions[0].Version != 1 || len(versions[0].Answer.GetModels()) != 1 ||
		versions[0].Answer.GetModels()[0].GetProvider() != string(ComputeProviderIdEngy) {
		t.Fatalf("the catalog changed: %+v", versions)
	}
}

// A web search's charge is disputed as a call's is: the search charged against none the device's record holds.
func TestDisputeTakesAWebSearch(t *testing.T) {
	world := newTestDisputeWorld(t)
	requestId, chargeId := testComputeId("search-1"), testComputeId("charge-search-1")
	if !world.recorded(world.dispute(world.networkToken(""), &protocol.InferDispute{
		RequestId: requestId.Bytes(), Provider: sidecar.WebSearchEngineParallel, ChargeId: chargeId.Bytes(),
		DeviceUsage: &protocol.InferDisputeUsage{}, ProviderUsage: &protocol.InferDisputeUsage{Searches: 1},
	})) {
		t.Fatal("a search's dispute was not recorded")
	}
	world.ledger.stateLock.Lock()
	defer world.ledger.stateLock.Unlock()
	held := world.ledger.requestDisputes[requestId]
	if held == nil || held.Provider != int16(ComputeProviderCodeParallel) || held.ChargeId == nil || *held.ChargeId != chargeId ||
		held.DeviceUnits.Searches != 0 || held.ProviderUnits.Searches != 1 {
		t.Fatalf("the ledger holds %+v", held)
	}
}

// A dispute not whole is refused before the ledger is asked.
func TestDisputeRefusesARequestNotWhole(t *testing.T) {
	world := newTestDisputeWorld(t)
	token := world.networkToken("")
	for label, edit := range map[string]func(dispute *protocol.InferDispute){
		"no request id":    func(dispute *protocol.InferDispute) { dispute.RequestId = nil },
		"unknown provider": func(dispute *protocol.InferDispute) { dispute.Provider = "nobody" },
		"a short charge":   func(dispute *protocol.InferDispute) { dispute.ChargeId = []byte{1, 2, 3} },
		"past int64":       func(dispute *protocol.InferDispute) { dispute.ProviderUsage.InputTokens = 1 << 63 },
	} {
		dispute := testDisputeOf(testComputeId("request-1"))
		edit(dispute)
		if code, reason := testDirectRefusal(t, world.dispute(token, dispute)); code != ComputeRefusalInvalid || reason != ComputeDirectInvalidRequest {
			t.Errorf("%s: %s %q", label, code, reason)
		}
	}
	world.ledger.stateLock.Lock()
	recorded := len(world.ledger.requestDisputes)
	world.ledger.stateLock.Unlock()
	if recorded != 0 {
		t.Fatalf("%d refused disputes reached the ledger", recorded)
	}
}
