//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The device's check of kind-6 charges (websearch_charges.go; SRCH-M13-12): a planted charge with no recorded
// authorization disputed once; a search that ran and failed after paying is no surplus; two devices raising one charge
// make one dispute; nothing older than the reach is read; a minute the record cannot be read for is left undisputed;
// and the record's rows and session items read into authorizations. Charges, records and the dispute route are fakes,
// the last a Sidecar's own to a broker behind its transport in one test.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Charges in pages of pageSize.
type testWebSearchCharges struct {
	charges  []*ComputeChargeRow
	pageSize int
	// the pages read
	reads int
}

func (self *testWebSearchCharges) Charges(ctx context.Context, cursor string) (*ComputeCharges, error) {
	self.reads += 1
	start := 0
	if cursor != "" {
		parsed, err := time.ParseDuration(cursor)
		if err != nil {
			return nil, err
		}
		start = int(parsed)
	}
	size := self.pageSize
	if size <= 0 {
		size = len(self.charges)
	}
	end := min(start+size, len(self.charges))
	page := &ComputeCharges{Charges: self.charges[start:end]}
	if end < len(self.charges) {
		page.NextCursor = time.Duration(end).String()
	}
	return page, nil
}

// A record holding searches, its devices' newest entries at written; it notes the span each read asked.
type testWebSearchChargeRecords struct {
	searches *WebSearchRecordedSearches
	written  func() map[Id]time.Time
	asked    [][2]time.Time
}

func (self *testWebSearchChargeRecords) Searches(ctx context.Context, since time.Time, until time.Time) (*WebSearchRecordedSearches, error) {
	self.asked = append(self.asked, [2]time.Time{since, until})
	searches := *self.searches
	searches.Written = self.written()
	return &searches, nil
}

// api's dispute route: one dispute per request id, whoever raises it, or an error for each.
type testWebSearchDisputeRoute struct {
	stateLock sync.Mutex
	err       error
	// each dispute raised, and those api kept, by request id
	raised   []*WebSearchChargeDispute
	disputes map[Id]*WebSearchChargeDispute
}

func (self *testWebSearchDisputeRoute) Dispute(ctx context.Context, dispute *WebSearchChargeDispute) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return self.err
	}
	self.raised = append(self.raised, dispute)
	if self.disputes == nil {
		self.disputes = map[Id]*WebSearchChargeDispute{}
	}
	if _, ok := self.disputes[dispute.Charge.SubjectRef]; !ok {
		self.disputes[dispute.Charge.SubjectRef] = dispute
	}
	return nil
}

// The broker's dispute route: each dispute kept and answered recorded.
type testWebSearchDisputeBroker struct {
	disputes []*protocol.InferDispute
}

// See InferDisputeBroker.
func (self *testWebSearchDisputeBroker) Dispute(ctx context.Context, dispute *protocol.InferDispute) (*protocol.InferDisputeAnswer, error) {
	self.disputes = append(self.disputes, dispute)
	return &protocol.InferDisputeAnswer{Recorded: true}, nil
}

// The check's world: a member, an agent on a device that writes to the record all the time, a clock, and the fakes.
type testWebSearchChargeWorld struct {
	t         *testing.T
	settings  *WebSearchSettings
	clock     *recordTestClock
	memberId  Id
	agentId   Id
	sidecarId Id
	charges   *testWebSearchCharges
	records   *testWebSearchChargeRecords
	route     *testWebSearchDisputeRoute
}

func newTestWebSearchChargeWorld(t *testing.T) *testWebSearchChargeWorld {
	world := &testWebSearchChargeWorld{
		t:         t,
		settings:  DefaultWebSearchSettings(),
		clock:     newRecordTestClock(),
		memberId:  NewId(),
		agentId:   NewId(),
		sidecarId: NewId(),
		charges:   &testWebSearchCharges{},
		route:     &testWebSearchDisputeRoute{},
	}
	// the worlds' charges are minutes old; TestWebSearchChargeAwaitsItsDevice holds the default
	world.settings.ChargeCheckRecordWait = time.Minute
	world.records = &testWebSearchChargeRecords{searches: &WebSearchRecordedSearches{},
		written: func() map[Id]time.Time { return map[Id]time.Time{world.sidecarId: world.clock.Now()} }}
	return world
}

// A check over the world's fakes, its route route.
func (self *testWebSearchChargeWorld) check(route WebSearchChargeDisputes) *WebSearchChargeCheck {
	self.t.Helper()
	check, err := NewWebSearchChargeCheck(&WebSearchChargeCheckArgs{
		Settings: self.settings,
		MemberId: func() (Id, error) { return self.memberId, nil },
		Charges:  self.charges,
		Records:  self.records,
		Disputes: route,
		Clock:    self.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return check
}

// A kind-6 charge of the world's member and agent, its request id requestId, at minute ago before now.
func (self *testWebSearchChargeWorld) charge(requestId Id, ago time.Duration) *ComputeChargeRow {
	minute := self.clock.Now().Add(-ago).UTC().Truncate(time.Minute)
	memberId, agentId := self.memberId, self.agentId
	return &ComputeChargeRow{ChargeId: NewId(), Kind: ComputeChargeKindWebSearch, SubjectRef: requestId, SidecarId: self.sidecarId,
		AgentId: &agentId, MemberId: &memberId, AmountNanoUsd: 12_000_000, StartTime: minute, EndTime: minute,
		SettleTime: minute.Add(30 * time.Minute)}
}

// The record's authorization of requestId by the world's agent at minute ago before now.
func (self *testWebSearchChargeWorld) recorded(requestId Id, ago time.Duration) *WebSearchRecordedAuthorization {
	return &WebSearchRecordedAuthorization{AgentId: self.agentId, MinuteS: self.clock.Now().Add(-ago).UTC().Truncate(time.Minute).Unix(),
		RequestId: hex.EncodeToString(requestId[:]), Attempt: 1}
}

// A minute whose charges outnumber the agent's recorded authorizations disputes the surplus, the charge no recorded
// payment names, once: a second check raises nothing more; another member's, a refund, a search naming no agent and
// another kind are no part of the check.
func TestWebSearchChargeCheckSurplus(t *testing.T) {
	world := newTestWebSearchChargeWorld(t)
	searched, planted := NewId(), NewId()
	honest := world.charge(searched, 10*time.Minute)
	surplus := world.charge(planted, 10*time.Minute)
	surplus.StartTime = honest.StartTime.Add(20 * time.Second)
	otherMember := world.charge(NewId(), 10*time.Minute)
	someone := NewId()
	otherMember.MemberId = &someone
	refund := world.charge(searched, 10*time.Minute)
	refund.AmountNanoUsd = -12_000_000
	terminal := world.charge(NewId(), 10*time.Minute)
	terminal.AgentId = nil
	inference := world.charge(NewId(), 10*time.Minute)
	inference.Kind = ComputeChargeKindInference
	world.charges.charges = []*ComputeChargeRow{honest, otherMember, surplus, refund, terminal, inference}
	world.charges.pageSize = 2
	world.records.searches.Authorizations = []*WebSearchRecordedAuthorization{world.recorded(searched, 10*time.Minute)}
	check := world.check(world.route)
	result, err := check.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.ChargesRead != 2 || len(result.Disputed) != 1 || result.Disputed[0] != surplus || result.Failed != 0 || result.Unverified != 0 {
		t.Fatalf("the result %+v", result)
	}
	if len(world.route.raised) != 1 || world.route.raised[0].Charge != surplus || world.route.raised[0].Recorded != 1 || world.route.raised[0].Charged != 2 {
		t.Fatalf("raised %+v", world.route.raised)
	}
	if world.charges.reads != 3 {
		t.Errorf("pages read %d", world.charges.reads)
	}
	// once per charge
	if result, err = check.Check(context.Background()); err != nil || len(result.Disputed) != 0 || len(world.route.raised) != 1 {
		t.Fatalf("a second check: %+v %v, raised %d", result, err, len(world.route.raised))
	}
	// the record bearing the planted charge out too: no surplus
	world.records.searches.Authorizations = append(world.records.searches.Authorizations, world.recorded(planted, 10*time.Minute))
	fresh := world.check(world.route)
	if result, err = fresh.Check(context.Background()); err != nil || len(result.Disputed) != 0 {
		t.Fatalf("a minute the record bears out: %+v %v", result, err)
	}
}

// A search that ran and failed after its payment left is recorded with that payment (the MCP tool's payment stub), so
// its charge is no surplus; one whose dispute the broker did not take is counted and raised again next check.
func TestWebSearchChargeCheckFailedSearchNoSurplus(t *testing.T) {
	world := newTestWebSearchChargeWorld(t)
	requestId := NewId()
	world.charges.charges = []*ComputeChargeRow{world.charge(requestId, 5*time.Minute)}
	payment := &WebSearchPayment{RequestId: requestId[:], Attempt: 1, Nonce: make([]byte, 32), MinuteS: world.clock.Now().Add(-5 * time.Minute).UTC().Truncate(time.Minute).Unix()}
	stub, err := NewWebSearchPaymentStub("synthetic objective", []string{"synthetic keyword query"}, WebSearchModeFast, &world.agentId, []*WebSearchPayment{payment}).Json()
	if err != nil {
		t.Fatal(err)
	}
	searches, harness := webSearchRecordedFromRows([]*RecordQueryRow{{
		Kind: RecordKindToolCall, TimeMillis: world.clock.Now().UnixMilli(),
		Fields: map[string]any{"tool_name": webSearchRecordMcpToolName, "output": hex.EncodeToString(stub), "exit_code": int64(1)},
	}})
	if len(harness) != 0 || len(searches.Authorizations) != 1 {
		t.Fatalf("the failed search read as %+v %+v", searches, harness)
	}
	world.records.searches = searches
	world.route.err = &ComputeServiceError{Route: "POST /v1/infer/dispute", Status: 429, Code: "rate_limited", Reason: "dispute_limit"}
	check := world.check(world.route)
	result, err := check.Check(context.Background())
	if err != nil || len(result.Disputed) != 0 || result.Failed != 0 {
		t.Fatalf("a failed search: %+v %v", result, err)
	}

	// a surplus whose dispute is refused: counted, nothing held, and asked again next check
	world.records.searches = &WebSearchRecordedSearches{}
	result, err = check.Check(context.Background())
	if err != nil || result.Failed != 1 || len(result.Disputed) != 0 {
		t.Fatalf("a refused dispute: %+v %v", result, err)
	}
	if result, err = check.Check(context.Background()); err != nil || result.Failed != 1 {
		t.Fatalf("asked again: %+v %v", result, err)
	}
}

// A page's transport to api and a broker: api gives a service token, the broker answers disputes with status, and
// everything else is not found.
type testWebSearchDisputeFetch struct {
	stateLock sync.Mutex
	status    int
	disputes  []*protocol.InferDispute
	errs      []error
}

func (self *testWebSearchDisputeFetch) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	body := []byte{}
	if request.Body != nil {
		read, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			return nil, err
		}
		body = read
	}
	answer := func(status int, contentType string, content string) (*http.Response, error) {
		header := http.Header{}
		header.Set("Content-Type", contentType)
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(content)), Request: request}, nil
	}
	switch request.URL.Path {
	case "/oauth/token":
		return answer(http.StatusOK, computeServiceJsonContentType, `{"access_token":"synthetic-service-token","expires_in":900,"scope":""}`)
	case "/v1/infer/dispute":
		dispute := &protocol.InferDispute{}
		if err := proto.Unmarshal(body, dispute); err != nil || request.Method != http.MethodPost {
			self.errs = append(self.errs, errors.Join(err, errors.New("a dispute came as "+request.Method)))
		}
		self.disputes = append(self.disputes, dispute)
		if self.status != http.StatusOK {
			return answer(self.status, computeServiceJsonContentType, `{"code":"rate_limited","reason":"dispute_limit"}`)
		}
		recorded, err := proto.Marshal(&protocol.InferDisputeAnswer{Recorded: true})
		if err != nil {
			return nil, err
		}
		return answer(http.StatusOK, computeServiceProtobufContentType, string(recorded))
	}
	return answer(http.StatusNotFound, computeServiceJsonContentType, "{}")
}

// The disputes the broker was sent.
func (self *testWebSearchDisputeFetch) sent(t *testing.T) []*protocol.InferDispute {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := errors.Join(self.errs...); err != nil {
		t.Fatal(err)
	}
	return slices.Clone(self.disputes)
}

// The check a Sidecar makes for itself raises a surplus at the broker, by the charge's request id and key, with the
// search charged and none on the device's side; one the broker refuses is sent again at the next check, and one it took
// is not.
func TestWebSearchSurplusReachesTheBroker(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	carrier := &testPageCarrier{platform: newTestPagePlatform(t), asked: make(chan string, 16)}
	fetch := &testWebSearchDisputeFetch{status: http.StatusTooManyRequests}
	settings := cheapKeychainSettings()
	testPageSocketless(settings)
	settings.Infer.ComputeServiceUrl = "https://compute.page.example"
	if err := ApplyPageConnect(settings, carrier, fetch); err != nil {
		t.Fatal(err)
	}
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 1))
	component, err := sidecarComputeComponent[webSearchChargesComponent](running, webSearchChargesComponentName)
	if err != nil {
		t.Fatal(err)
	}

	world := newTestWebSearchChargeWorld(t)
	charge := world.charge(NewId(), 5*time.Minute)
	charge.Provider, charge.Units = 8, ComputeUnits{Searches: 1}
	world.charges.charges = []*ComputeChargeRow{charge}
	check := world.check(component.check.disputes)
	if result, err := check.Check(t.Context()); err != nil || result.Failed != 1 || len(result.Disputed) != 0 {
		t.Fatalf("a dispute the broker refused: %+v %v", result, err)
	}
	refused := len(fetch.sent(t))
	if refused == 0 {
		t.Fatal("the broker was sent no dispute")
	}
	func() {
		fetch.stateLock.Lock()
		defer fetch.stateLock.Unlock()
		fetch.status = http.StatusOK
	}()
	if result, err := check.Check(t.Context()); err != nil || result.Failed != 0 || len(result.Disputed) != 1 {
		t.Fatalf("a dispute the broker took: %+v %v", result, err)
	}
	if result, err := check.Check(t.Context()); err != nil || result.Failed != 0 || len(result.Disputed) != 0 {
		t.Fatalf("a charge already disputed: %+v %v", result, err)
	}
	sent := fetch.sent(t)
	if len(sent) != refused+1 {
		t.Fatalf("%d disputes sent, %d of them refused", len(sent), refused)
	}
	want := &protocol.InferDispute{RequestId: charge.SubjectRef.Bytes(), Provider: WebSearchEngineParallel, ChargeId: charge.ChargeId.Bytes(),
		DeviceUsage: &protocol.InferDisputeUsage{}, ProviderUsage: &protocol.InferDisputeUsage{Searches: 1}}
	for _, dispute := range sent {
		if !proto.Equal(dispute, want) {
			t.Fatalf("the dispute %v, not %v", dispute, want)
		}
	}
	// a charge of Brave's names Brave, by its provider's number or, where this build knows none, by its catalog endpoint
	for name, change := range map[string]func(charge *ComputeChargeRow){
		"by its provider": func(charge *ComputeChargeRow) { charge.Provider = 11 },
		"by its endpoint": func(charge *ComputeChargeRow) {
			charge.Provider, charge.CatalogId = 999, "search/brave/context"
		},
	} {
		charge := world.charge(NewId(), 5*time.Minute)
		charge.Units = ComputeUnits{Searches: 1}
		change(charge)
		before := len(fetch.sent(t))
		if err := component.check.disputes.Dispute(t.Context(), &WebSearchChargeDispute{Charge: charge, Charged: 1}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if sent := fetch.sent(t); len(sent) != before+1 || sent[before].Provider != WebSearchEngineBrave {
			t.Fatalf("%s: %v", name, sent[before:])
		}
	}
}

// On a Sidecar a surplus goes to INFER's charge watch, which files it with the provider's slug, the charge and its
// request id; a charge naming a provider this release does not know is not filed.
func TestWebSearchChargeCheckFilesWithTheChargeWatch(t *testing.T) {
	world := newTestWebSearchChargeWorld(t)
	broker := &testWebSearchDisputeBroker{}
	watch, err := NewInferChargeWatch(context.Background(), &InferChargeWatchArgs{Settings: DefaultInferSettings(), Disputes: broker, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	planted, unknown := world.charge(NewId(), 10*time.Minute), world.charge(NewId(), 12*time.Minute)
	planted.Provider, planted.Units.Searches = 8, 1
	unknown.Provider = 99
	world.charges.charges = []*ComputeChargeRow{planted, unknown}
	check := world.check(&webSearchSidecarDisputes{chargeWatch: func() (*InferChargeWatch, error) { return watch, nil }})
	result, err := check.Check(context.Background())
	if err != nil || len(result.Disputed) != 1 || result.Disputed[0] != planted || result.Failed != 1 {
		t.Fatalf("the result %+v %v", result, err)
	}
	if len(broker.disputes) != 1 || !bytes.Equal(broker.disputes[0].GetRequestId(), planted.SubjectRef.Bytes()) ||
		!bytes.Equal(broker.disputes[0].GetChargeId(), planted.ChargeId.Bytes()) || broker.disputes[0].GetProvider() != "parallel" ||
		broker.disputes[0].GetProviderUsage().GetSearches() != 1 || broker.disputes[0].GetDeviceUsage().GetSearches() != 0 {
		t.Fatalf("filed %v", broker.disputes)
	}
	if mismatches := watch.Mismatches(); len(mismatches) != 1 || mismatches[0].RequestId != planted.SubjectRef || !mismatches[0].Disputed {
		t.Fatalf("kept %+v", mismatches)
	}
}

// Two of the member's devices raise the same surplus, and api keeps one dispute for its request id.
func TestWebSearchChargeCheckTwoDevicesOneDispute(t *testing.T) {
	world := newTestWebSearchChargeWorld(t)
	world.charges.charges = []*ComputeChargeRow{world.charge(NewId(), 15*time.Minute)}
	phone, desktop := world.check(world.route), world.check(world.route)
	for _, device := range []*WebSearchChargeCheck{phone, desktop} {
		if result, err := device.Check(context.Background()); err != nil || len(result.Disputed) != 1 {
			t.Fatalf("a device's check: %+v %v", result, err)
		}
	}
	if len(world.route.raised) != 2 || len(world.route.disputes) != 1 {
		t.Fatalf("raised %d, disputes %d", len(world.route.raised), len(world.route.disputes))
	}
}

// A device that searched and went offline before its record left is not disputed: its charge waits, unverified, until the
// device writes again, whatever other devices write, and is disputed after two days of silence.
func TestWebSearchChargeAwaitsItsDevice(t *testing.T) {
	newWorld := func() (*testWebSearchChargeWorld, *ComputeChargeRow, map[Id]time.Time, *WebSearchChargeCheck) {
		world := newTestWebSearchChargeWorld(t)
		world.settings = DefaultWebSearchSettings()
		charge := world.charge(NewId(), time.Minute)
		world.charges.charges = []*ComputeChargeRow{charge}
		written := map[Id]time.Time{world.sidecarId: charge.StartTime.Add(20 * time.Second)}
		world.records.written = func() map[Id]time.Time {
			// another device of the member's is never off
			written[world.memberId] = world.clock.Now()
			return written
		}
		return world, charge, written, world.check(world.route)
	}
	checks := func(world *testWebSearchChargeWorld, check *WebSearchChargeCheck, at time.Time, disputed int, unverified int, what string) {
		t.Helper()
		world.clock.advance(at.Sub(world.clock.Now()))
		result, err := check.Check(t.Context())
		if err != nil || len(result.Disputed) != disputed || result.Unverified != unverified || result.Failed != 0 {
			t.Fatalf("%s: %+v %v", what, result, err)
		}
	}

	func() {
		t.Log("silent")
		world, charge, _, check := newWorld()
		checks(world, check, charge.StartTime.Add(time.Hour), 0, 1, "an hour after")
		checks(world, check, charge.StartTime.Add(48*time.Hour-time.Minute), 0, 1, "just before two days")
		checks(world, check, charge.StartTime.Add(48*time.Hour), 1, 0, "after two days")
		checks(world, check, charge.StartTime.Add(49*time.Hour), 0, 0, "disputed already")
	}()
	func() {
		t.Log("its record comes")
		world, charge, written, check := newWorld()
		checks(world, check, charge.StartTime.Add(time.Hour), 0, 1, "an hour after")
		world.records.searches = &WebSearchRecordedSearches{Authorizations: []*WebSearchRecordedAuthorization{{
			AgentId: world.agentId, MinuteS: charge.StartTime.Unix(), RequestId: hex.EncodeToString(charge.SubjectRef[:]), Attempt: 1}}}
		written[world.sidecarId] = charge.StartTime.Add(30 * time.Hour)
		checks(world, check, charge.StartTime.Add(30*time.Hour), 0, 0, "the search is in the record")
		checks(world, check, charge.StartTime.Add(60*time.Hour), 0, 0, "and stays there")
	}()
	func() {
		t.Log("it did not search")
		world, charge, written, check := newWorld()
		written[world.sidecarId] = charge.StartTime.Add(10*time.Minute - time.Second)
		checks(world, check, charge.StartTime.Add(time.Hour), 0, 1, "its entry may still follow")
		written[world.sidecarId] = charge.StartTime.Add(10 * time.Minute)
		checks(world, check, charge.StartTime.Add(2*time.Hour), 1, 0, "the device wrote on without a search")
	}()
}

// Nothing older than the reach is read: a charge past 72 hours is no part of the check, and the record is asked for the
// reach alone, by the authorization's minute and never the settlement's time.
func TestWebSearchChargeCheckWindow(t *testing.T) {
	world := newTestWebSearchChargeWorld(t)
	old := world.charge(NewId(), 72*time.Hour+time.Minute)
	recent := world.charge(NewId(), 71*time.Hour)
	// settled inside the reach, authorized outside it
	old.SettleTime = world.clock.Now().Add(-time.Hour)
	world.charges.charges = []*ComputeChargeRow{old, recent}
	result, err := world.check(world.route).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.ChargesRead != 1 || len(result.Disputed) != 1 || result.Disputed[0] != recent {
		t.Fatalf("the result %+v", result)
	}
	if len(world.records.asked) != 1 || !world.records.asked[0][0].Equal(world.clock.Now().Add(-72*time.Hour)) || !world.records.asked[0][1].Equal(world.clock.Now()) {
		t.Fatalf("the record was asked %v", world.records.asked)
	}
	// with no charge in reach, the record is not read at all
	world.charges.charges = []*ComputeChargeRow{old}
	if result, err := world.check(world.route).Check(context.Background()); err != nil || result.ChargesRead != 0 || len(world.records.asked) != 1 {
		t.Fatalf("no charge in reach: %+v %v, asked %d", result, err, len(world.records.asked))
	}
}

// A minute a Harness search ran in whose payments the record does not show (a failed call, its payment notes not
// journaled) is left undisputed and counted; another agent's minute is still checked; a check with no member's
// records refuses.
func TestWebSearchChargeCheckUnreadMinute(t *testing.T) {
	world := newTestWebSearchChargeWorld(t)
	inSpan := world.charge(NewId(), 30*time.Minute)
	otherAgent := world.charge(NewId(), 30*time.Minute)
	other := NewId()
	otherAgent.AgentId = &other
	world.charges.charges = []*ComputeChargeRow{inSpan, otherAgent}
	agentId := world.agentId
	world.records.searches.Unread = []*WebSearchUnreadSpan{{AgentId: &agentId, FromS: inSpan.StartTime.Unix() + 30, ToS: inSpan.StartTime.Unix() + 50}}
	result, err := world.check(world.route).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Unverified != 1 || len(result.Disputed) != 1 || result.Disputed[0] != otherAgent {
		t.Fatalf("the result %+v", result)
	}
	noMember, err := NewWebSearchChargeCheck(&WebSearchChargeCheckArgs{
		MemberId: func() (Id, error) { return Id{}, ErrWebSearchChargeCheckNoMember },
		Charges:  world.charges, Records: world.records, Disputes: world.route, Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noMember.Check(context.Background()); !errors.Is(err, ErrWebSearchChargeCheckNoMember) {
		t.Fatalf("no member: %v", err)
	}
}

// The record's rows: an MCP entry's stub gives each payment naming an agent, one naming none left out; a Harness entry
// is a call to find in its run's session; a row whose body is not held, or whose stub does not read, is an unread span;
// a session item's keep: false stub gives its payments by its call's id, and a Harness call with none is unread.
func TestWebSearchRecordedFromRows(t *testing.T) {
	agentId, runId := NewId(), NewId()
	requestId := NewId()
	payment := &WebSearchPayment{RequestId: requestId[:], Attempt: 2, Nonce: make([]byte, 32), MinuteS: 1767225600}
	answer := testWebSearchToolAnswer()
	stub := NewWebSearchStub("synthetic objective", []string{"synthetic keyword query"}, answer)
	stub.Payments = []*WebSearchStubPayment{NewWebSearchStubPayment(payment, &agentId), NewWebSearchStubPayment(payment, nil)}
	encoded, err := stub.Json()
	if err != nil {
		t.Fatal(err)
	}
	rows := []*RecordQueryRow{
		{Kind: RecordKindToolCall, Fields: map[string]any{"tool_name": webSearchRecordMcpToolName, "output": hex.EncodeToString(encoded)}},
		{Kind: RecordKindToolCall, AgentId: &agentId, RunId: &runId, Fields: map[string]any{"tool_name": webSearchRecordHarnessToolName,
			"tool_use_id": "call-1", "started_millis": int64(1767225610_000), "ended_millis": int64(1767225640_000)}},
		{Kind: RecordKindToolCall, AgentId: &agentId, RunId: &runId, Fields: map[string]any{"tool_name": webSearchRecordHarnessToolName,
			"tool_use_id": "call-2", "started_millis": int64(1767225700_000), "ended_millis": int64(1767225720_000)}},
		{Kind: RecordKindToolCall, TimeMillis: 1767225800_000, Stub: true},
		{Kind: RecordKindToolCall, TimeMillis: 1767225900_000, Fields: map[string]any{"tool_name": webSearchRecordMcpToolName, "output": "not hex"}},
		{Kind: RecordKindToolCall, Fields: map[string]any{"tool_name": "ur/search"}},
	}
	searches, calls := webSearchRecordedFromRows(rows)
	if len(searches.Authorizations) != 1 || searches.Authorizations[0].AgentId != agentId || searches.Authorizations[0].MinuteS != 1767225600 ||
		searches.Authorizations[0].RequestId != hex.EncodeToString(requestId[:]) || searches.Authorizations[0].Attempt != 2 {
		t.Fatalf("the authorizations %+v", searches.Authorizations)
	}
	if len(searches.Unread) != 2 || searches.Unread[0].FromS != 1767225800 || searches.Unread[1].FromS != 1767225900 {
		t.Fatalf("the unread spans %+v", searches.Unread)
	}
	if len(calls) != 2 || calls[0].callId != "call-1" || calls[0].fromS != 1767225610 || calls[0].toS != 1767225640 || *calls[0].agentId != agentId {
		t.Fatalf("the Harness calls %+v", calls)
	}

	// the session's item for call-1, as session_exceptions.go keeps a keep: false result
	stubValue := map[string]any{}
	if err := json.Unmarshal(encoded, &stubValue); err != nil {
		t.Fatal(err)
	}
	item, err := json.Marshal(map[string]any{"type": "message", "message": map[string]any{"role": "toolResult", "toolCallId": "call-1",
		"content": []any{map[string]any{"type": "text", "text": "[web_search result not kept]"}},
		"details": map[string]any{"stub": map[string]any{"tool": "web_search", "toolCallId": "call-1", "search": stubValue}}}})
	if err != nil {
		t.Fatal(err)
	}
	stubs := webSearchStubsOfItem(item)
	if len(stubs) != 1 || stubs["call-1"] == nil || len(stubs["call-1"].Payments) != 2 {
		t.Fatalf("the item's stubs %+v", stubs)
	}
	opened := []Id{}
	webSearchHarnessAuthorizations(searches, calls, 1, func(id Id) (map[string]*WebSearchStub, error) {
		opened = append(opened, id)
		return stubs, nil
	})
	if !slices.Equal(opened, []Id{runId}) || len(searches.Authorizations) != 2 || len(searches.Unread) != 3 ||
		searches.Unread[2].FromS != 1767225700 || *searches.Unread[2].AgentId != agentId {
		t.Fatalf("after the session: %+v unread %+v", searches.Authorizations, searches.Unread)
	}
	// past the runs' bound, or a session that does not read: every call of the run unread
	unread := &WebSearchRecordedSearches{}
	webSearchHarnessAuthorizations(unread, calls, 0, func(id Id) (map[string]*WebSearchStub, error) {
		t.Fatal("a run opened past the bound")
		return nil, nil
	})
	if len(unread.Unread) != 2 || len(unread.Authorizations) != 0 {
		t.Fatalf("past the bound %+v", unread)
	}
}

// A harness shell's `ur web-search`, its printed output left in the shell tool's entry as the ingest's stub text, is
// the record's search, so its charge is no surplus; a copy naming no stub leaves its span unread; and one payment the
// record holds twice, an MCP search's call entry and its harness's hook copy, counts once, so it hides no surplus.
func TestWebSearchChargeCheckShellSearchNoSurplus(t *testing.T) {
	world := newTestWebSearchChargeWorld(t)
	shellRequest, mcpRequest, planted := NewId(), NewId(), NewId()
	minuteS := world.clock.Now().Add(-20 * time.Minute).UTC().Truncate(time.Minute).Unix()
	stubOf := func(requestId Id) []byte {
		payment := &WebSearchPayment{RequestId: requestId[:], Attempt: 1, Nonce: make([]byte, 32), MinuteS: minuteS}
		stub := NewWebSearchStub("synthetic objective", []string{"synthetic keyword query"}, testWebSearchToolAnswer())
		stub.Payments = []*WebSearchStubPayment{NewWebSearchStubPayment(payment, &world.agentId)}
		encoded, err := stub.Json()
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	shellPayload, err := json.Marshal(map[string]any{"tool_response": map[string]any{"stdout": SessionSearchStubText(stubOf(shellRequest)), "stderr": ""}})
	if err != nil {
		t.Fatal(err)
	}
	mcpStub := stubOf(mcpRequest)
	hookPayload, err := json.Marshal(map[string]any{"tool_response": SessionSearchStubText(mcpStub)})
	if err != nil {
		t.Fatal(err)
	}
	unknownPayload, err := json.Marshal(map[string]any{"tool_response": SessionSearchStubText(nil)})
	if err != nil {
		t.Fatal(err)
	}
	other := NewId()
	rows := []*RecordQueryRow{
		{Kind: RecordKindToolCall, Fields: map[string]any{"tool_name": "Bash", "output": hex.EncodeToString(shellPayload)}},
		{Kind: RecordKindToolCall, Fields: map[string]any{"tool_name": webSearchRecordMcpToolName, "output": hex.EncodeToString(mcpStub)}},
		{Kind: RecordKindToolCall, Fields: map[string]any{"tool_name": "mcp__ur__web_search", "output": hex.EncodeToString(hookPayload)}},
		{Kind: RecordKindToolCall, AgentId: &other, TimeMillis: minuteS * 1000, Fields: map[string]any{"tool_name": "Bash", "output": hex.EncodeToString(unknownPayload)}},
		{Kind: RecordKindToolCall, Fields: map[string]any{"tool_name": "Read", "output": hex.EncodeToString([]byte(`{"tool_response":"a file's text"}`))}},
	}
	searches, harness := webSearchRecordedFromRows(rows)
	if len(harness) != 0 || len(searches.Authorizations) != 3 || len(searches.Unread) != 1 || *searches.Unread[0].AgentId != other {
		t.Fatalf("the rows read as %+v unread %+v", searches.Authorizations, searches.Unread)
	}
	world.records.searches = searches
	shell, mcp, surplus := world.charge(shellRequest, 20*time.Minute), world.charge(mcpRequest, 20*time.Minute), world.charge(planted, 20*time.Minute)
	world.charges.charges = []*ComputeChargeRow{shell, mcp, surplus}
	result, err := world.check(world.route).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Disputed) != 1 || result.Disputed[0] != surplus || result.Unverified != 0 {
		t.Fatalf("the result %+v", result)
	}
	// the copy naming no stub leaves its agent's minute unverified
	otherCharge := world.charge(NewId(), 20*time.Minute)
	otherCharge.AgentId = &other
	world.charges.charges = []*ComputeChargeRow{otherCharge}
	if result, err = world.check(world.route).Check(context.Background()); err != nil || result.Unverified != 1 || len(result.Disputed) != 0 {
		t.Fatalf("an unknown copy: %+v %v", result, err)
	}
}
