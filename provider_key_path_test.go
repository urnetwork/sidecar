//go:build !ios_extension && !sidecar_http

// A call on the person's own key, from the router's checks to its settled cost (DESIGN-THIRD-PASS §56.6 to §56.9; OWN-3,
// OWN-5 to OWN-9). The router, its checks and the key's store are the real ones; the provider is a TLS server on
// loopback, and the clock of a call is one a test drives.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A clock whose waits end at once and whose bounds a test lets pass.
type testProviderKeyCallClock struct {
	RealClock
	stateLock sync.Mutex
	waited    []time.Duration
	// the bound that runs now, and what it was
	bound func()
	armed []time.Duration
}

func (self *testProviderKeyCallClock) Now() time.Time { return testInferDisclosureSince.Add(time.Hour) }

func (self *testProviderKeyCallClock) After(timeout time.Duration) <-chan time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.waited = append(self.waited, timeout)
	fired := make(chan time.Time, 1)
	fired <- self.Now().Add(timeout)
	return fired
}

func (self *testProviderKeyCallClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bound = function
	self.armed = append(self.armed, timeout)
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.bound = nil
		return true
	}
}

// Lets the bound that runs now pass.
func (self *testProviderKeyCallClock) pass() {
	bound := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.bound
	}()
	if bound != nil {
		bound()
	}
}

// The broker's catalog, which a key's call never asks for.
type testProviderKeyBroker struct {
	stateLock sync.Mutex
	asked     int
}

func (self *testProviderKeyBroker) Entries(ctx context.Context) ([]*InferCatalogEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	return []*InferCatalogEntry{testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh)}, nil
}

// A person's router with an Anthropic key and one of an address, each answered by its fake.
type testProviderKeyCallWorld struct {
	*testInferCheckWorld
	online   *testProviderKeyNet
	seals    *testDeviceSealWorld
	desktop  *testProviderKeyDevice
	laptop   *testProviderKeyDevice
	entry    *ProviderKeyEntry
	work     *ProviderKeyEntry
	path     *providerKeyPath
	spending *providerKeySpending
	broker   *testProviderKeyBroker
	calls    *testProviderKeyCallClock

	stateLock sync.Mutex
	allowErr  error
	// what the calls' path answers, in turn; the last stays
	answers []http.HandlerFunc
}

const (
	testProviderKeyOpus = "anthropickey-claude-opus-5-5-high"
	testProviderKeyQwen = "workkey-qwen3-8-27b-off"
)

// See testProviderKeyCallWorld. answers are what the calls' path answers in turn.
func newTestProviderKeyCallWorld(t *testing.T, answers ...http.HandlerFunc) *testProviderKeyCallWorld {
	t.Helper()
	world := &testProviderKeyCallWorld{answers: answers, broker: &testProviderKeyBroker{}, calls: &testProviderKeyCallClock{}}
	world.online = newTestProviderKeyNet(t)
	answer := func(writer http.ResponseWriter, request *http.Request) {
		handler := func() http.HandlerFunc {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			handler := world.answers[0]
			if 1 < len(world.answers) {
				world.answers = world.answers[1:]
			}
			return handler
		}()
		handler(writer, request)
	}
	list := testProviderKeyAnthropicList
	world.online.serve(testProviderKeyAnthropicHost, func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			answer(writer, request)
			return
		}
		list(writer, request)
	})
	world.online.serve("models.acme-hosting.example.com", answer)
	world.seals, _, world.desktop, world.laptop = newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{net: world.online})
	// the laptop joins while the desktop writes the keys: it holds no copy until it asks
	world.seals.unseen(world.laptop.id)
	typed := testProviderKeySave(testProviderKeyCanary)
	typed.Choices = &ProviderKeyChoices{LimitNanoUsd: 20_000_000_000, Models: []*ProviderKeyModel{
		testProviderKeyModel("claude-opus-5-5", testProviderKeyTwoPrices()), testProviderKeyModel("claude-haiku-5-5", nil),
	}}
	world.entry = world.desktop.save(t, typed)
	typed = testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1", testProviderKeyCanaryWork)
	unpriced := testProviderKeyModel("qwen3-8-27b", nil)
	unpriced.Efforts = nil
	typed.Choices = &ProviderKeyChoices{NoLimit: true, Models: []*ProviderKeyModel{unpriced}}
	world.work = world.desktop.save(t, typed)
	world.spending = world.desktop.spending(t)
	world.path = &providerKeyPath{
		clock: world.calls, log: NewNoopLogger(),
		keys:     func() (*ProviderKeyStore, error) { return world.desktop.keys, nil },
		spending: func() (*providerKeySpending, error) { return world.spending, nil },
		allowed: func(provider string) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return world.allowErr
		},
	}
	world.testInferCheckWorld = newTestInferCheckWorld(t, func(checks *testInferCheckWorld) {
		checks.keyPath = world.path
		checks.acks.versions["key:anthropic"], checks.acks.versions["key:custom"] = 1, 1
	})
	world.router.remoteCatalog = world.broker
	return world
}

// A stream answered whole.
func testProviderKeyStreams(stream string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(writer, stream)
	}
}

// Calls model, answering its events and its refusal or terminal error, nil for an answer that ended.
func (self *testProviderKeyCallWorld) ask(t *testing.T, ctx context.Context, model string) ([]*InferEvent, *InferError) {
	t.Helper()
	request := testProviderKeyAsk()
	request.Model = model
	events, err := self.router.Infer(ctx, request)
	if err != nil {
		return nil, inferErrorOf(err)
	}
	all := testInferDrain(t, events)
	if last := all[len(all)-1]; last.Kind == InferEventError {
		return all, last.Error
	}
	return all, nil
}

// How many calls a host got, its checks left out.
func (self *testProviderKeyCallWorld) sent(host string) int {
	return len(slices.DeleteFunc(self.online.requests(host), func(request *testProviderKeyRequest) bool { return request.Method != http.MethodPost }))
}

// What the key's month has spent and holds.
func (self *testProviderKeyCallWorld) month(entry *ProviderKeyEntry) (int64, int64) {
	meter := self.spending.meter
	meter.stateLock.Lock()
	defer meter.stateLock.Unlock()
	for _, month := range meter.state.Months {
		if month.RepoId == entry.RepoId {
			return month.spent()
		}
	}
	return 0, 0
}

// The usage event of events, nil for none.
func testProviderKeyUsageOf(events []*InferEvent) *InferUsage {
	for _, event := range events {
		if event.Kind == InferEventUsage {
			return event.Usage
		}
	}
	return nil
}

// A call goes from this device to the provider with the person's key and to nobody else: no broker, no gate for remote
// work and no budget of the compute balance is asked, and it goes the same with no compute policy at all. What it cost is
// on the key, and the key is out of memory after it.
func TestProviderKeyCall(t *testing.T) {
	for _, policyErr := range []error{nil, errors.New("no policy was ever seen")} {
		testProviderKeyCallOwn(t, policyErr)
	}
}

// One call of TestProviderKeyCall, with no policy where policyErr says why.
func testProviderKeyCallOwn(t *testing.T, policyErr error) {
	t.Helper()
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
	if policyErr != nil {
		world.policy.setPolicy(nil, policyErr)
	}
	events, failed := world.ask(t, t.Context(), testProviderKeyOpus)
	if failed != nil {
		t.Fatalf("with the policy's error %v: %v", policyErr, failed)
	}
	if text := testInferText(events); text != "I'll look." || events[len(events)-1].Kind != InferEventEnd {
		t.Errorf("the answer %q, %v", text, testInferKinds(events))
	}
	price := testProviderKeyTwoPrices()
	want := price.cost(&InferUsage{InputTokens: 4312, CachedTokens: 4000, CacheWriteTokens: 300, OutputTokens: 89})
	usage := testProviderKeyUsageOf(events)
	if usage == nil || usage.InputTokens != 4312 || usage.OutputTokens != 89 || int64(usage.ChargeNanoUsd) != want || want <= 0 || usage.modelExit != ModelEgressDevice.onLeg(modelEgressInPage) {
		t.Errorf("counted %+v, want %d", usage, want)
	}
	if spent, held := world.month(world.entry); spent != want || held != 0 {
		t.Errorf("the key's month has %d spent and %d held, want %d", spent, held, want)
	}
	requests := world.online.requests(testProviderKeyAnthropicHost)
	if len(requests) != 1 || requests[0].Path != "/v1/messages" || requests[0].Header.Get("Authorization") != "Bearer "+testProviderKeyCanary ||
		!strings.Contains(string(requests[0].Body), `"model":"claude-opus-5-5"`) {
		t.Errorf("the provider got %+v", requests)
	}
	if world.broker.asked != 0 || world.dispatched() != 0 || world.budgets.asked != 0 || len(world.policy.operations) != 0 {
		t.Errorf("the broker was asked %d times, other paths %d, the budgets %d and the gate %v", world.broker.asked, world.dispatched(), world.budgets.asked, world.policy.operations)
	}
	if held, _ := world.desktop.keys.CustodyCredentials(t.Context()); len(held) != 0 {
		t.Errorf("the key is still open after the call")
	}
}

// What a call holds to, each refusing before anything is sent, held or asked of the provider, and with what it is told.
func TestProviderKeyCallRefused(t *testing.T) {
	// a call leaves by the device, or by an exit where the build can't, so each build is refused the other way out
	otherExit := AclComputeModelEgressAuto
	if modelEgressInPage {
		otherExit = AclComputeModelEgressDevice
	}
	for name, test := range map[string]struct {
		model  string
		change func(t *testing.T, world *testProviderKeyCallWorld)
		code   InferErrorCode
		reason string
	}{
		"allow leaves it out": {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.key.read.Key.Allow = []string{"engy-*"} }, code: InferErrorModelRefused, reason: "allow"},
		"TEE only":            {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.key.read.Key.TeeOnly = true }, code: InferErrorModelRefused, reason: "tier"},
		"the network's floor": {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.block.network.Floor = ComputeLabelAp }, code: InferErrorModelRefused, reason: "floor"},
		"a list without keys": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.block.network.Providers = []string{"engy", "anthropic"}
		}, code: InferErrorModelRefused, reason: "provider"},
		"a list without addresses": {model: testProviderKeyQwen, change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.block.network.Providers = []string{"workkey", "anthropickey"}
		}, code: InferErrorModelRefused, reason: "provider"},
		"the network's rule on exits": {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.block.network.Egress = otherExit }, code: InferErrorModelRefused, reason: inferRefusedRuleModelEgress},
		"the models key doesn't read": {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.key.err = errors.New("no") }, code: InferErrorModelRefused, reason: "allow"},
		"the provider is turned off":  {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.allowErr = ErrProviderKeyOff }, code: InferErrorModelRefused, reason: inferRefusedRuleKeyProviderOff},
		"a policy that doesn't read":  {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.allowErr = ErrProviderKeyPolicyUnread }, code: InferErrorModelRefused, reason: inferRefusedRuleKeyUnread},
		"nobody said yes to its text": {change: func(t *testing.T, world *testProviderKeyCallWorld) { delete(world.acks.versions, "key:anthropic") }, code: InferErrorDisclosureRequired, reason: InferDisclosureReasonUnacknowledged},
		"only an organization did":    {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.acks.scope = InferAcknowledgmentNetwork }, code: InferErrorDisclosureRequired, reason: InferDisclosureReasonUnacknowledged},
		"a limit and no price":        {model: "anthropickey-claude-haiku-5-5-high", code: InferErrorModelRefused, reason: inferRefusedRuleKeyPriceUnknown},
		"the limit is reached":        {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.spend(t, 20_000_000_000) }, code: InferErrorKeyLimit, reason: InferKeyLimitReasonLimit},
		"the call itself doesn't fit": {change: func(t *testing.T, world *testProviderKeyCallWorld) { world.spend(t, 19_999_000_000) }, code: InferErrorKeyLimit, reason: InferKeyLimitReasonLimit},
		"the provider refused the key": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			if err := world.desktop.keys.Refused(t.Context(), world.entry.RepoId, world.entry.Generation); err != nil {
				t.Fatal(err)
			}
		}, code: InferErrorKeyRefused},
		"no copy on this device yet": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.path.keys = func() (*ProviderKeyStore, error) { return world.laptop.keys, nil }
		}, code: InferErrorKeyRefused, reason: InferKeyRefusedReasonWaiting},
		"the spending doesn't read": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.path.spending = func() (*providerKeySpending, error) { return nil, ErrProviderKeyMeterUnreadable }
		}, code: InferErrorModelRefused, reason: inferRefusedRuleKeyUnread},
	} {
		t.Log(name)
		world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
		before, _ := world.month(world.entry)
		if test.change != nil {
			test.change(t, world)
			before, _ = world.month(world.entry)
		}
		model := test.model
		if model == "" {
			model = testProviderKeyOpus
		}
		_, failed := world.ask(t, t.Context(), model)
		if failed == nil || failed.Code != test.code || failed.Reason != test.reason {
			t.Fatalf("%s: %+v", name, failed)
		}
		if test.code == InferErrorKeyLimit && failed.RetryAtMs == 0 {
			t.Errorf("no word of when the month ends")
		}
		if sent := world.sent(testProviderKeyAnthropicHost) + world.sent("models.acme-hosting.example.com"); sent != 0 {
			t.Errorf("it was sent %d times", sent)
		}
		if spent, held := world.month(world.entry); spent != before || held != 0 {
			t.Errorf("a refused call left %d spent and %d held", spent-before, held)
		}
		if failed.ProviderText.Shown() != "" || strings.Contains(failed.Error(), "acme") {
			t.Errorf("the refusal says %s", failed)
		}
	}
}

// Counts nanoUsd as spent on the Anthropic key.
func (self *testProviderKeyCallWorld) spend(t *testing.T, nanoUsd int64) {
	t.Helper()
	call, err := self.spending.hold(t.Context(), self.entry, nanoUsd)
	if err != nil {
		t.Fatal(err)
	}
	if err := self.spending.settle(self.entry.RepoId, call, nanoUsd); err != nil {
		t.Fatal(err)
	}
}

// An unknown price without a limit runs, and customkey in a network's list stands for the address. A run that read a
// connected service under limited use and another harness's call reach no key, whatever else would let them.
func TestProviderKeyCallMarksAndGateway(t *testing.T) {
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyEvents(
		`{"id":"1","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":"stop"}]}`, `{"id":"1","choices":[],"usage":{"prompt_tokens":7,"completion_tokens":2}}`, "[DONE]")))
	world.block.network.Providers = []string{"customkey"}
	events, failed := world.ask(t, t.Context(), testProviderKeyQwen)
	if failed != nil {
		t.Fatal(failed)
	}
	if usage := testProviderKeyUsageOf(events); usage == nil || usage.InputTokens != 7 || usage.ChargeNanoUsd != 0 {
		t.Errorf("counted %+v", usage)
	}
	if strings.Contains(string(world.online.requests("models.acme-hosting.example.com")[0].Body), "reasoning") {
		t.Errorf("an address was sent an effort nobody said it knows")
	}
	world.block.network.Providers = []string{computeEveryProvider}
	runId := NewId()
	world.marks.mark(runId, inferMarkLimitedUse)
	for name, test := range map[string]struct {
		request *InferRequest
		code    InferErrorCode
	}{
		"limited use": {request: &InferRequest{Model: testProviderKeyOpus, RunId: &runId, Messages: testProviderKeyAsk().Messages}, code: InferErrorServiceModel},
		"the gateway": {request: &InferRequest{Model: testProviderKeyOpus, Binding: &InferBinding{Handle: "h"}, Messages: testProviderKeyAsk().Messages}, code: InferErrorModelRefused},
	} {
		if _, err := world.router.Infer(t.Context(), test.request); InferErrorCodeOf(err) != test.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if world.sent(testProviderKeyAnthropicHost) != 0 {
		t.Errorf("a refused call was sent")
	}
	catalog, err := world.router.Catalog(context.WithValue(t.Context(), planCatalogGrantKey{}, func(string) bool { return true }))
	if err != nil || slices.ContainsFunc(catalog.Entries(), func(entry *InferCatalogEntry) bool { return entry.Kind == InferCatalogKindKey }) {
		t.Errorf("another harness's list has a key's model: %v", err)
	}
}

// What changes while the exit opens counts: nothing is sent, the call says it cost nothing, and so its run's budget is
// given back.
func TestProviderKeyCallCheckedAgain(t *testing.T) {
	for name, test := range map[string]struct {
		change func(t *testing.T, world *testProviderKeyCallWorld)
		code   InferErrorCode
	}{
		"allow": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Allow: []string{}}}
		}, code: InferErrorModelRefused},
		"the limit": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.choose(t, func(choices *ProviderKeyChoices) { choices.LimitNanoUsd = 1 })
		}, code: InferErrorKeyLimit},
		"the model": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.choose(t, func(choices *ProviderKeyChoices) { choices.Models = choices.Models[1:] })
		}, code: InferErrorModelRefused},
		"the key": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
		}, code: InferErrorModelRefused},
		"removed": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			if err := world.desktop.keys.Remove(t.Context(), "anthropickey", true); err != nil {
				t.Error(err)
			}
		}, code: InferErrorKeyRefused},
		"turned off": {change: func(t *testing.T, world *testProviderKeyCallWorld) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.allowErr = ErrProviderKeyOff
		}, code: InferErrorModelRefused},
	} {
		t.Log(name)
		world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
		world.online.opening = func() { test.change(t, world) }
		events, failed := world.ask(t, t.Context(), testProviderKeyOpus)
		if failed == nil || failed.Code != test.code || !harnessRunBudgetUnsent(failed) || testProviderKeyUsageOf(events) != nil {
			t.Errorf("%s: %+v after %v", name, failed, testInferKinds(events))
		}
		if world.sent(testProviderKeyAnthropicHost) != 0 || len(world.online.dialed()) != 0 {
			t.Errorf("%s: it was sent", name)
		}
		if spent, held := world.month(world.entry); spent != 0 || held != 0 {
			t.Errorf("%s: %d spent and %d held", name, spent, held)
		}
	}
}

// Changes the Anthropic key's choices as the person.
func (self *testProviderKeyCallWorld) choose(t *testing.T, change func(choices *ProviderKeyChoices)) {
	t.Helper()
	if _, err := self.desktop.keys.SetChoices(t.Context(), "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		change(choices)
		return nil
	}); err != nil {
		t.Error(err)
	}
}

// What each answer of the provider's comes to: how often the call was sent, what it waited, what it cost, and whether
// the key stands after it.
func TestProviderKeyCallAnswers(t *testing.T) {
	whole := testProviderKeyStreams(testProviderKeyMessagesStream)
	refused := testProviderKeyAnswer(http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error","message":"invalid key `+testProviderKeyCanary+`"}}`)
	busy := func(wait string) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			if wait != "" {
				writer.Header().Set("Retry-After", wait)
			}
			testProviderKeyAnswer(http.StatusTooManyRequests, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`)(writer, request)
		}
	}
	cut, _, _ := strings.Cut(testProviderKeyMessagesStream, `data: {"type":"message_delta"`)
	for name, test := range map[string]struct {
		answers []http.HandlerFunc
		// the key was typed again elsewhere, so the check refuses it
		ended  bool
		code   InferErrorCode
		reason string
		sent   int
		waited []time.Duration
		// it costs the most it could
		most  bool
		until bool
		// the provider's answer doesn't say whether it is charged, though the key's month counts nothing
		unsaid bool
	}{
		"busy, then answered":           {answers: []http.HandlerFunc{busy("2"), whole}, sent: 2, waited: []time.Duration{2 * time.Second}},
		"busy without a time":           {answers: []http.HandlerFunc{busy("")}, code: InferErrorCapacity, sent: 1},
		"busy for an hour":              {answers: []http.HandlerFunc{busy("3600")}, code: InferErrorKeyLimit, reason: InferKeyLimitReasonProvider, sent: 1, until: true},
		"busy again and again":          {answers: []http.HandlerFunc{busy("40")}, code: InferErrorCapacity, sent: 2, waited: []time.Duration{40 * time.Second}, until: true},
		"refused, and the check is not": {answers: []http.HandlerFunc{refused, whole}, sent: 2},
		"refused twice":                 {answers: []http.HandlerFunc{refused}, code: InferErrorKeyRefused, sent: 2},
		"refused by the check too":      {answers: []http.HandlerFunc{refused}, ended: true, code: InferErrorKeyRefused, sent: 1},
		"no money there":                {answers: []http.HandlerFunc{testProviderKeyAnswer(http.StatusPaymentRequired, `{"type":"error","error":{"type":"billing_error","message":"no credit"}}`)}, code: InferErrorKeyLimit, reason: InferKeyLimitReasonProvider, sent: 1},
		"it failed":                     {answers: []http.HandlerFunc{testProviderKeyAnswer(http.StatusInternalServerError, `{"type":"error","error":{"type":"api_error","message":"oops"}}`)}, code: InferErrorEngineFailed, sent: 1, unsaid: true},
		"it has no room":                {answers: []http.HandlerFunc{testProviderKeyAnswer(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"api_error","message":"later"}}`)}, code: InferErrorEngineFailed, sent: 1},
		"cut short":                     {answers: []http.HandlerFunc{testProviderKeyStreams(cut)}, code: InferErrorEngineFailed, sent: 1, most: true},
		"the connection drops":          {answers: []http.HandlerFunc{func(writer http.ResponseWriter, request *http.Request) { panic(http.ErrAbortHandler) }}, code: InferErrorEngineFailed, sent: 1, most: true},
		"an error inside the answer":    {answers: []http.HandlerFunc{testProviderKeyStreams(cut + testProviderKeyEvents(`{"type":"error","error":{"type":"overloaded_error","message":"later"}}`))}, sent: 1, most: true, code: InferErrorEngineFailed},
	} {
		t.Log(name)
		world := newTestProviderKeyCallWorld(t, test.answers...)
		if test.ended {
			world.online.serve(testProviderKeyAnthropicHost, func(writer http.ResponseWriter, request *http.Request) { refused(writer, request) })
		}
		events, failed := world.ask(t, t.Context(), testProviderKeyOpus)
		code, reason := InferErrorCode(""), ""
		if failed != nil {
			code, reason = failed.Code, failed.Reason
			if testProviderKeyShows(failed.ProviderText.Shown()+failed.Error(), testProviderKeyCanary) {
				t.Errorf("the error shows the key")
			}
		}
		if code != test.code || reason != test.reason || failed != nil && test.until != (failed.RetryAtMs != 0) {
			t.Errorf("%s: %+v", name, failed)
		}
		if sent := world.sent(testProviderKeyAnthropicHost); sent != test.sent || !slices.Equal(world.calls.waited, test.waited) {
			t.Errorf("%s: sent %d times, waited %v", name, sent, world.calls.waited)
		}
		spent, held := world.month(world.entry)
		usage := testProviderKeyUsageOf(events)
		answered := test.code == "" || test.most
		if held != 0 || (0 < spent) != answered || (usage != nil) != answered || usage != nil && int64(usage.ChargeNanoUsd) != spent {
			t.Errorf("%s: %d spent, %d held, counted %+v", name, spent, held, usage)
		}
		if failed != nil && failed.unspent == answered {
			t.Errorf("%s: it says unspent %t", name, failed.unspent)
		}
		if failed != nil && failed.MaybeCharged() != (answered || test.unsaid) {
			t.Errorf("%s: it says that it may be charged: %t", name, failed.MaybeCharged())
		}
		if test.most && (spent < testProviderKeyTwoPrices().worst(1, 32_000) || usage.InputTokens != 0) {
			t.Errorf("%s: a cut answer cost %d and counts %+v", name, spent, usage)
		}
		entry, err := world.desktop.keys.Get(t.Context(), "anthropickey")
		if err != nil || (entry.Usable() != nil) != test.ended {
			t.Errorf("%s: the key afterwards: %v, %v", name, entry.Usable(), err)
		}
	}
}

// A provider that says nothing for the settings' while ends the call as its own failure, and one the person stops ends as
// theirs. Either may have cost what the answer could.
func TestProviderKeyCallEndsWaiting(t *testing.T) {
	for name, late := range map[string]bool{"silent": true, "stopped": false} {
		t.Log(name)
		func() {
			begun, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			world := newTestProviderKeyCallWorld(t, func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "text/event-stream")
				first, _, _ := strings.Cut(testProviderKeyMessagesStream, `data: {"type":"content_block_start"`)
				_, _ = io.WriteString(writer, first)
				writer.(http.Flusher).Flush()
				close(begun)
				select {
				case <-release:
				case <-request.Context().Done():
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				<-begun
				if late {
					world.calls.pass()
				} else {
					cancel()
				}
			}()
			_, failed := world.ask(t, ctx, testProviderKeyOpus)
			want := InferErrorCanceled
			if late {
				want = InferErrorEngineFailed
			}
			if failed == nil || failed.Code != want {
				t.Errorf("%s: %+v", name, failed)
			}
			// the stream ends with its caller, and the call settles right after
			for deadline := time.Now().Add(testInferWait); ; runtime.Gosched() {
				spent, held := world.month(world.entry)
				if held == 0 && testProviderKeyTwoPrices().worst(1, 32_000) <= spent {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d spent and %d held", spent, held)
				}
			}
			settings := world.desktop.keys.settings
			if armed := world.calls.armed; len(armed) < 2 || armed[0] != settings.ConnectTimeout || armed[1] != settings.AnswerIdleTimeout {
				t.Errorf("the bounds were %v", armed)
			}
		}()
	}
}

// Words that never come.
type testProviderKeySilentBody struct {
	ctx context.Context
}

func (self *testProviderKeySilentBody) Read(buffer []byte) (int, error) {
	<-self.ctx.Done()
	return 0, self.ctx.Err()
}

func (self *testProviderKeySilentBody) Close() error {
	return nil
}

// A failure whose words never come keeps its status, which says that the call may have been charged. A person who stops
// meanwhile ends it as theirs.
func TestProviderKeyFailureKeepsItsStatusWithoutItsWords(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		ctx, cancel := context.WithCancel(t.Context())
		for _, stopped := range []bool{false, true} {
			if stopped {
				cancel()
			}
			watch := newProviderKeyWatch(ctx, RealClock{})
			watch.within(time.Millisecond)
			response := &http.Response{StatusCode: status, Header: http.Header{}, Body: &testProviderKeySilentBody{ctx: watch.ctx}}
			err := readProviderKeyRefusal(ctx, watch, response, ProviderKeyAnthropic, []byte(testProviderKeyCanary), DefaultProviderKeySettings())
			answered := (*ProviderKeyError)(nil)
			if stopped != errors.Is(err, context.Canceled) || !stopped && (!errors.As(err, &answered) || answered.Status != status) {
				t.Errorf("%d, stopped %t: %v", status, stopped, err)
			}
			watch.stop()
		}
		cancel()
	}
}

// A list greys a key's row with why. A lookup of the one model leaves a stopped key's row, so its call says why it
// stopped, and asks the broker nothing. No one is asked anything.
func TestProviderKeyRowsLimited(t *testing.T) {
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
	world.spend(t, 20_000_000_000)
	delete(world.acks.versions, "key:custom")
	why := func(catalog *InferCatalog, model string) string {
		t.Helper()
		_, err := catalog.Resolve(model, "")
		if err == nil {
			return ""
		}
		if !errors.Is(err, ErrInferModelUnavailable) {
			t.Fatal(err)
		}
		return err.Error()
	}
	named, err := world.router.catalogForModel(t.Context(), testProviderKeyOpus)
	if err != nil || why(named, testProviderKeyOpus) != "" || world.broker.asked != 0 {
		t.Errorf("the one model: %v, the broker asked %d times", err, world.broker.asked)
	}
	all, err := world.router.Catalog(t.Context())
	if err != nil || world.broker.asked != 1 {
		t.Fatalf("the list: %v, the broker asked %d times", err, world.broker.asked)
	}
	if text := why(all, testProviderKeyOpus); !strings.Contains(text, "your Anthropic key reached the monthly limit") {
		t.Errorf("the greyed row says %q", text)
	}
	if text := why(all, "anthropickey-claude-haiku-5-5-high"); !strings.Contains(text, "costs") {
		t.Errorf("the row without a price says %q", text)
	}
	if text := why(all, testProviderKeyQwen); text != "" {
		t.Errorf("a row whose text waits for a yes says %q", text)
	}
	if len(world.asker.asked()) != 0 {
		t.Errorf("a list asked the person")
	}
	if name, entry := all.Recommended(); entry != nil && entry.Kind == InferCatalogKindKey {
		t.Errorf("a key's %s is recommended", name)
	}
}

// Nobody watches a scheduled run, so its key needs a limit and its model a price before anything else is judged.
func TestProviderKeyCallUnattended(t *testing.T) {
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
	checker := world.router.checker.(*inferSourceChecker)
	ctx := context.WithValue(t.Context(), approvalScheduleContextKey{}, &programScheduledRun{})
	for _, test := range []struct {
		entry *ProviderKeyEntry
		model int
		want  error
	}{
		{entry: world.work, model: 0, want: ErrProviderKeyNoLimit}, {entry: world.entry, model: 1, want: ErrProviderKeyPriceUnknown}, {entry: world.entry, model: 0, want: nil},
	} {
		if _, err := checker.admitKeyMoney(ctx, &InferCall{}, world.path, test.entry, test.entry.Choices.Models[test.model], false); !errors.Is(err, test.want) || (err == nil) != (test.want == nil) {
			t.Errorf("%s: %v, want %v", test.entry.Choices.Models[test.model].Id, err, test.want)
		}
	}
	if scheduled := scheduledPlanError(testProviderKeyQwen, providerKeyInferError(ErrProviderKeyNoLimit, testProviderKeyQwen, "your key", time.Now())); !errors.Is(scheduled, ErrScheduledKeyUnbounded) {
		t.Errorf("the schedule stops with %v", scheduled)
	}
}
