//go:build !ios_extension && !sidecar_http

package sidecar_test

// The direct path on the device (INFER-M12-03; DESIGN-COMPUTE §6.6, §18's names and direct path row): on CTEST's fake
// provider, engy-like, which verifies btauth/1 for real, signs receipts and keeps each call, with a test broker signing as
// K_P does (computetest's FakeBtauthSigner), a test egress dialing the fake provider's listener, and an OpenAI-shaped
// half standing in for engy's, which PROV-M12-02 lands. Every test runs on one fake clock, which the provider's window
// and the path's call bound read.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The test model, as the fake provider serves it and the policy pins it.
const (
	testDirectPathModel = "glm-5.2"
	testDirectPathName  = "engy-glm-5.2-off"
)

// The broker as a test runs it: K_P's signature over each request ask builds, the answers' material recorded, a refusal
// or a late answer where a test sets one.
type testDirectBroker struct {
	clock    *sidecartest.FakeClock
	signer   *computetest.FakeBtauthSigner
	receiver string
	method   string
	target   string

	stateLock sync.Mutex
	requests  []*protocol.InferAuthorizeRequest
	answers   []*protocol.InferAuthorizeAnswer
	// the n-th ask's refusal, nil to sign it
	refuse func(n int) error
	// after the n-th answer is made, before the device has it: a slow link's delay
	after func(n int)
}

func (self *testDirectBroker) Authorize(ctx context.Context, ask func(version uint64, brokerNow time.Time) *protocol.InferAuthorizeRequest) (*protocol.InferAuthorizeAnswer, error) {
	self.stateLock.Lock()
	n := len(self.requests)
	refuse, after := self.refuse, self.after
	self.stateLock.Unlock()
	request := ask(7, self.clock.Now())
	self.stateLock.Lock()
	self.requests = append(self.requests, request)
	self.stateLock.Unlock()
	if refuse != nil {
		if err := refuse(n); err != nil {
			return nil, err
		}
	}
	header, err := self.signer.Sign(self.method, self.target, request.GetBodySha256(), request.GetNonce(), self.receiver)
	if err != nil {
		return nil, err
	}
	tag := sha256.Sum256([]byte("tag " + strconv.FormatInt(request.GetNonce(), 10)))
	opKey := sha256.Sum256([]byte("op " + strconv.Itoa(n)))
	answer := &protocol.InferAuthorizeAnswer{
		Headers: &protocol.InferBtauthHeaders{
			Version:   header.Get("X-Bittensor-Version"),
			Hotkey:    header.Get("X-Bittensor-Hotkey"),
			Receiver:  header.Get("X-Bittensor-Receiver"),
			Nonce:     request.GetNonce(),
			Crypto:    header.Get("X-Bittensor-Crypto"),
			Signature: header.Get("X-Bittensor-Signature"),
		},
		Method:          self.method,
		Target:          self.target,
		OpKey:           opKey[:16],
		SettlementTag:   tag[:],
		SettlementEpoch: 680,
		BrokerTimeMs:    self.clock.Now().UnixMilli(),
	}
	self.stateLock.Lock()
	self.answers = append(self.answers, answer)
	self.stateLock.Unlock()
	if after != nil {
		after(n)
	}
	return answer, nil
}

func (self *testDirectBroker) asked() []*protocol.InferAuthorizeRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

func (self *testDirectBroker) answered() []*protocol.InferAuthorizeAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.answers)
}

// The policy's gate as a test sets it.
type testDirectGate struct {
	stateLock sync.Mutex
	lapsed    error
	asked     []sidecar.ComputeRemoteOperation
}

func (self *testDirectGate) RemoteWork(ctx context.Context, operation sidecar.ComputeRemoteOperation) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, operation)
	return self.lapsed
}

// Auto egress as a test runs it: each window an exit of its own, the fake provider's host resolved to a documentation
// address and dialed at its listener; every window's arguments and dial recorded.
type testDirectEgress struct {
	provider *computetest.FakeInferenceProvider

	stateLock sync.Mutex
	sessions  []*sidecar.ServiceEgressDialArgs
	exits     []sidecar.Id
	dials     int
	refused   bool
	// what a dial answers in place of a connection, nil to connect
	dialErr error
	// the connections made, in order
	conns []net.Conn
}

// Breaks every connection made, as an exit that goes away does.
func (self *testDirectEgress) cut() {
	conns := func() []net.Conn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.conns)
	}()
	for _, conn := range conns {
		conn.Close()
	}
}

func (self *testDirectEgress) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *args
	copied.Exclude = slices.Clone(args.Exclude)
	self.sessions = append(self.sessions, &copied)
	if self.refused {
		return nil, sidecar.ErrServiceEgressUnavailable
	}
	exit := sidecar.NewId()
	self.exits = append(self.exits, exit)
	return &testDirectEgressSession{egress: self, exit: exit}, nil
}

func (self *testDirectEgress) state() (sessions []*sidecar.ServiceEgressDialArgs, exits []sidecar.Id, dials int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sessions), slices.Clone(self.exits), self.dials
}

type testDirectEgressSession struct {
	egress *testDirectEgress
	exit   sidecar.Id
}

func (self *testDirectEgressSession) Exit() (sidecar.Id, string) {
	return self.exit, ""
}

func (self *testDirectEgressSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if host != self.egress.provider.Host() {
		return nil, fmt.Errorf("no such host %s", host)
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
}

func (self *testDirectEgressSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	dialErr := func() error {
		self.egress.stateLock.Lock()
		defer self.egress.stateLock.Unlock()
		self.egress.dials += 1
		return self.egress.dialErr
	}()
	if dialErr != nil {
		return nil, dialErr
	}
	conn, err := self.egress.provider.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	self.egress.stateLock.Lock()
	defer self.egress.stateLock.Unlock()
	self.egress.conns = append(self.egress.conns, conn)
	return conn, nil
}

func (self *testDirectEgressSession) Close() error {
	return nil
}

// An upload rate a test sets.
type testDirectMeter struct {
	rate float64
}

func (self *testDirectMeter) Rate() (float64, bool)                           { return self.rate, true }
func (self *testDirectMeter) Observe(byteCount int64, duration time.Duration) {}

// The settlement keeper and the reporter, recording; the keeper answers the charge a test planted.
type testDirectSettlement struct {
	stateLock sync.Mutex
	calls     []*sidecar.InferDirectCall
	charge    *sidecar.InferDirectCharge
}

func (self *testDirectSettlement) Keep(ctx context.Context, call *sidecar.InferDirectCall) *sidecar.InferDirectCharge {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
	return self.charge
}

func (self *testDirectSettlement) setCharge(charge *sidecar.InferDirectCharge) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.charge = charge
}

func (self *testDirectSettlement) kept() []*sidecar.InferDirectCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

type testDirectReporter struct {
	stateLock sync.Mutex
	reports   []*sidecar.InferDirectReceiptReport
}

func (self *testDirectReporter) ReportReceipt(ctx context.Context, report *sidecar.InferDirectReceiptReport) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reports = append(self.reports, report)
}

func (self *testDirectReporter) filed() []*sidecar.InferDirectReceiptReport {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reports)
}

// An OpenAI-shaped half, engy's in shape: the body from the policy's pins and the call's messages, the salt the system
// text's first line, the caller value in user; the SSE stream with its usage chunk and engy's receipt comment; the
// receipt verified under the fake provider's key over the body's hash. What PROV-M12-02's half is held to once it lands.
type testDirectHalf struct {
	receiptKey ed25519.PublicKey
	// a path other than the policy's, for the refusal
	path string
	// each answer's end names a token limit, as a provider's finish_reason length does
	cut bool

	stateLock sync.Mutex
	args      []*sidecar.InferProviderRequestArgs
	bodies    [][]byte
}

func (self *testDirectHalf) Provider() string {
	return "engy"
}

func (self *testDirectHalf) Efforts() map[sidecar.InferEffort]string {
	return map[sidecar.InferEffort]string{sidecar.InferEffortOff: "none"}
}

func (self *testDirectHalf) BuildRequest(args *sidecar.InferProviderRequestArgs) (*sidecar.InferProviderRequest, error) {
	system := args.CacheSaltLine
	messages := []map[string]any{}
	for _, message := range args.Call.Request.Messages {
		if message.Role == sidecar.InferRoleSystem {
			system += "\n" + message.Text()
			continue
		}
		messages = append(messages, map[string]any{"role": string(message.Role), "content": message.Text()})
	}
	value := map[string]any{
		"model":            args.ProviderModelId,
		"stream":           true,
		"user":             hex.EncodeToString(args.CallerValue),
		"reasoning_effort": args.EffortParameter,
		"messages":         append([]map[string]any{{"role": "system", "content": system}}, messages...),
	}
	if args.ZeroRetention {
		value["provider"] = map[string]any{"zdr": true}
	}
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	path := "/v1/chat/completions"
	if self.path != "" {
		path = self.path
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *args
	self.args = append(self.args, &copied)
	self.bodies = append(self.bodies, body)
	return &sidecar.InferProviderRequest{
		Method: http.MethodPost,
		Path:   path,
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   body,
	}, nil
}

func (self *testDirectHalf) built() ([]*sidecar.InferProviderRequestArgs, [][]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.args), slices.Clone(self.bodies)
}

func (self *testDirectHalf) ReadStream(ctx context.Context, answer *sidecar.InferProviderAnswer, emit sidecar.InferEmit) (*sidecar.InferProviderStreamEnd, error) {
	if answer.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(answer.Body, 64*1024))
		code := sidecar.InferErrorEngineFailed
		switch answer.StatusCode {
		case http.StatusPaymentRequired, http.StatusTooManyRequests, http.StatusServiceUnavailable:
			code = sidecar.InferErrorCapacity
		case http.StatusNotFound:
			code = sidecar.InferErrorModelRefused
		}
		return nil, &sidecar.InferError{Code: code, Message: "the provider answered " + strconv.Itoa(answer.StatusCode)}
	}
	end := &sidecar.InferProviderStreamEnd{CutByLength: self.cut}
	scanner := bufio.NewScanner(answer.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "data: [DONE]":
			end.Complete = true
		case strings.HasPrefix(line, ": engy-receipt "):
			end.Receipt = []byte(strings.TrimPrefix(line, ": engy-receipt "))
		case strings.HasPrefix(line, "data: "):
			chunk := struct {
				Model   string `json:"model"`
				Choices []struct {
					Delta struct {
						Content string `json:"content"`
					} `json:"delta"`
				} `json:"choices"`
				Usage *struct {
					PromptTokens        uint64 `json:"prompt_tokens"`
					CompletionTokens    uint64 `json:"completion_tokens"`
					PromptTokensDetails struct {
						CachedTokens uint64 `json:"cached_tokens"`
					} `json:"prompt_tokens_details"`
				} `json:"usage"`
			}{}
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk); err != nil {
				return end, &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: "a chunk that does not read"}
			}
			end.ServedModelId = chunk.Model
			for _, choice := range chunk.Choices {
				if choice.Delta.Content != "" {
					emit(&sidecar.InferEvent{Kind: sidecar.InferEventText, Text: choice.Delta.Content})
				}
			}
			if chunk.Usage != nil {
				end.Usage = &sidecar.InferUsage{InputTokens: chunk.Usage.PromptTokens, OutputTokens: chunk.Usage.CompletionTokens, CachedTokens: chunk.Usage.PromptTokensDetails.CachedTokens}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return end, err
	}
	if err := scanner.Err(); err != nil {
		return end, &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: "the stream broke"}
	}
	return end, nil
}

func (self *testDirectHalf) CheckReceipt(args *sidecar.InferProviderReceiptArgs) (*sidecar.InferProviderReceipt, error) {
	parsed, err := computetest.ParseFakeInferenceReceipt(string(args.Receipt), self.receiptKey, args.BodyHash)
	if err != nil {
		return nil, &sidecar.InferError{Code: sidecar.InferErrorModelRefused, Message: "the receipt does not verify"}
	}
	counts := parsed.UsageCounts()
	return &sidecar.InferProviderReceipt{
		ServedModelId:   parsed.Model,
		ZeroRetention:   parsed.Served.Zdr,
		Usage:           &sidecar.InferUsage{InputTokens: counts.InputTokens, OutputTokens: counts.OutputTokens, CachedTokens: counts.CachedInputTokens, ReasoningTokens: counts.ReasoningTokens},
		ChargeNanoGamma: parsed.ChargedMicro * 1000,
	}, nil
}

func (self *testDirectHalf) Envelope() sidecar.InferProviderEnvelope {
	return nil
}

// One direct path on the fakes.
type testDirectPathWorld struct {
	t          *testing.T
	clock      *sidecartest.FakeClock
	settings   *sidecar.InferSettings
	provider   *computetest.FakeInferenceProvider
	signer     *computetest.FakeBtauthSigner
	broker     *testDirectBroker
	gate       *testDirectGate
	salts      *sidecar.InferRunSalts
	egress     *testDirectEgress
	settlement *testDirectSettlement
	reporter   *testDirectReporter
	half       *testDirectHalf
	policy     *sidecar.ComputePolicy
	path       *sidecar.InferDirectPath
	runId      sidecar.Id
}

// What a test changes before the path is built.
type testDirectPathOptions struct {
	settings func(settings *sidecar.InferSettings)
	model    func(model *computetest.FakeInferenceModel)
	policy   func(policy *sidecar.ComputePolicy)
	meter    sidecar.InferUploadMeter
	egress   func(provider *computetest.FakeInferenceProvider) sidecar.ServiceEgressDialer
	// the settlement keeper on the world's clock in place of the recording one
	settlement func(clock *sidecartest.FakeClock) sidecar.InferDirectSettlement
	// the policy's gate on the world's clock in place of the test's
	gate func(clock *sidecartest.FakeClock) sidecar.InferDirectGate
}

func newTestDirectPathWorld(t *testing.T, options *testDirectPathOptions) *testDirectPathWorld {
	if options == nil {
		options = &testDirectPathOptions{}
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	signer := computetest.NewFakeBtauthSigner("infer-direct", "k_p")
	model := &computetest.FakeInferenceModel{
		ModelId:                  testDirectPathModel,
		Aliases:                  []string{"glm-5.2-1017"},
		ContextWindow:            200_000,
		MaxOutput:                32_000,
		InputMicroUsdPerMillion:  500_000,
		OutputMicroUsdPerMillion: 2_000_000,
		ZeroRetention:            true,
	}
	if options.model != nil {
		options.model(model)
	}
	provider, err := computetest.NewFakeInferenceProvider(&computetest.FakeInferenceProviderArgs{
		Kind:    computetest.FakeInferenceProviderEngy,
		Seed:    "infer-direct",
		Clock:   clock,
		Models:  []*computetest.FakeInferenceModel{model},
		Senders: []*computetest.FakeBtauthSigner{signer},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	provider.SetBalance(signer.Hotkey(), 1_000_000_000)
	direct := provider.PolicyDirect()
	policy := &sidecar.ComputePolicy{Version: 1, Direct: sidecar.ComputePolicyDirectLine{Providers: []*sidecar.ComputePolicyDirect{direct}}}
	if options.policy != nil {
		options.policy(policy)
	}
	settings := sidecar.DefaultInferSettings()
	if options.settings != nil {
		options.settings(settings)
	}
	salts, err := sidecar.NewInferRunSalts(settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	world := &testDirectPathWorld{
		t:        t,
		clock:    clock,
		settings: settings,
		provider: provider,
		signer:   signer,
		broker: &testDirectBroker{
			clock:    clock,
			signer:   signer,
			receiver: direct.ReceiverHotkey,
			method:   http.MethodPost,
			target:   "/v1/chat/completions",
		},
		gate:       &testDirectGate{},
		salts:      salts,
		egress:     &testDirectEgress{provider: provider},
		settlement: &testDirectSettlement{},
		reporter:   &testDirectReporter{},
		half:       &testDirectHalf{receiptKey: provider.ReceiptKey()},
		policy:     policy,
		runId:      sidecar.NewId(),
	}
	egress := sidecar.ServiceEgressDialer(world.egress)
	if options.egress != nil {
		egress = options.egress(provider)
	}
	var settlement sidecar.InferDirectSettlement = world.settlement
	if options.settlement != nil {
		settlement = options.settlement(clock)
	}
	var gate sidecar.InferDirectGate = world.gate
	if options.gate != nil {
		gate = options.gate(clock)
	}
	path, err := sidecar.NewInferDirectPath(&sidecar.InferDirectPathArgs{
		Settings:   settings,
		Broker:     world.broker,
		Gate:       gate,
		Salts:      salts,
		Egress:     egress,
		Meter:      options.meter,
		Settlement: settlement,
		Reporter:   world.reporter,
		RootCAs:    provider.RootCAs(),
		Clock:      clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.SetInferDirectPathHalvesForTest(path, map[string]sidecar.InferProviderHalfConstructor{
		"engy": func(settings *sidecar.InferSettings) (sidecar.InferProviderHalf, error) { return world.half, nil },
	})
	world.path = path
	return world
}

// The call the router would hand the path for the test model in the world's run, with message's text.
func (self *testDirectPathWorld) call(text string) *sidecar.InferCall {
	runId := self.runId
	return &sidecar.InferCall{
		Request: &sidecar.InferRequest{
			Model: testDirectPathName,
			Messages: []*sidecar.InferMessage{
				{Role: sidecar.InferRoleSystem, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: "You help."}}},
				{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: text}}},
			},
			RunId: &runId,
		},
		Entry: &sidecar.InferCatalogEntry{
			Provider:      "engy",
			Model:         testDirectPathModel,
			Kind:          sidecar.InferCatalogKindDirect,
			Label:         sidecar.ComputeLabelNone,
			Efforts:       []sidecar.InferEffort{sidecar.InferEffortOff},
			DefaultEffort: sidecar.InferEffortOff,
			ContextWindow: 200_000,
			MaxOutput:     32_000,
			Remote:        &sidecar.InferRemoteModel{ProviderModelId: testDirectPathModel},
		},
		Effort: sidecar.InferEffortOff,
		Name:   testDirectPathName,
		Policy: self.policy,
		Floor:  sidecar.ComputeLabelNone,
	}
}

// Runs call, its events gathered.
func (self *testDirectPathWorld) infer(call *sidecar.InferCall) ([]*sidecar.InferEvent, error) {
	events := []*sidecar.InferEvent{}
	eventsLock := sync.Mutex{}
	err := self.path.Infer(context.Background(), call, func(event *sidecar.InferEvent) {
		eventsLock.Lock()
		defer eventsLock.Unlock()
		events = append(events, event)
	})
	eventsLock.Lock()
	defer eventsLock.Unlock()
	return events, err
}

// A turn of text and usage.
func testDirectTurn() *computetest.FakeInferenceTurn {
	return &computetest.FakeInferenceTurn{
		Deltas: []string{"Hel", "lo"},
		Usage:  &computetest.FakeInferenceUsage{InputTokens: 20, OutputTokens: 2},
	}
}

// The text events' text, joined.
func testDirectText(events []*sidecar.InferEvent) string {
	text := ""
	for _, event := range events {
		if event.Kind == sidecar.InferEventText {
			text += event.Text
		}
	}
	return text
}

// The body comes from the policy's models map alone: the provider's model id, its zero-retention flag, whatever the
// unsigned catalog's entry says.
func TestDirectBodyFromPolicyMapOnly(t *testing.T) {
	world := newTestDirectPathWorld(t, &testDirectPathOptions{policy: func(policy *sidecar.ComputePolicy) {
		policy.Direct.Providers[0].Models[0].ZeroRetention = true
	}})
	world.provider.Script(testDirectTurn())
	call := world.call("hello")
	call.Entry.Remote.ProviderModelId = "a-costlier-model-the-catalog-names"
	events, err := world.infer(call)
	if err != nil {
		t.Fatal(err)
	}
	if testDirectText(events) != "Hello" {
		t.Errorf("text %q", testDirectText(events))
	}
	calls := world.provider.Calls()
	if len(calls) != 1 || calls[0].DeclaredModel != testDirectPathModel || !calls[0].ZeroRetentionAsked {
		t.Fatalf("the provider was asked %+v", calls)
	}
	args, _ := world.half.built()
	if len(args) != 1 || args[0].ProviderModelId != testDirectPathModel || !args[0].ZeroRetention ||
		args[0].EffortParameter != "none" || !slices.Equal(args[0].Upstreams, world.policy.Direct.Providers[0].Models[0].Upstreams) {
		t.Fatalf("the half was given %+v", args)
	}
}

// The body carries 16 random bytes in user, new each call, and the run's direct salt as the system text's first line;
// the broker is given its hash, which is the hash of the bytes the provider received.
func TestDirectBodyCarriesRandomUserAndDirectSalt(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn(), testDirectTurn())
	for range 2 {
		if _, err := world.infer(world.call("hello")); err != nil {
			t.Fatal(err)
		}
		// a nonce is the broker's clock in nanoseconds, which the fake clock holds still: move it
		world.clock.Advance(time.Millisecond)
	}
	calls := world.provider.Calls()
	if len(calls) != 2 {
		t.Fatalf("%d calls", len(calls))
	}
	userPattern := regexp.MustCompile(`^[0-9a-f]{32}$`)
	if !userPattern.MatchString(calls[0].User) || !userPattern.MatchString(calls[1].User) || calls[0].User == calls[1].User {
		t.Errorf("users %q and %q", calls[0].User, calls[1].User)
	}
	salt, _, err := world.salts.SaltRequest(world.call("hello").Request)
	if err != nil {
		t.Fatal(err)
	}
	_, bodies := world.half.built()
	asked := world.broker.asked()
	for i, body := range bodies {
		if system := testDirectSystemText(t, body); !strings.HasPrefix(system, salt+"\n") {
			t.Errorf("call %d's system text starts %q", i, system)
		}
		hash := sha256.Sum256(body)
		if !bytes.Equal(asked[i].GetBodySha256(), hash[:]) || !bytes.Equal(calls[i].BodySha256, hash[:]) {
			t.Errorf("call %d: the hash the broker and the provider saw", i)
		}
	}
}

// The system text a body sends, failing the test where the body's first message is no system message.
func testDirectSystemText(t *testing.T, body []byte) string {
	t.Helper()
	parsed := struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}{}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Messages) == 0 || parsed.Messages[0].Role != "system" {
		t.Fatalf("the body's messages: %+v", parsed.Messages)
	}
	return parsed.Messages[0].Content
}

// A Harness's run sends its recorded system text as it stands: the salt, its first line, once, and the same for each of
// the run's calls; another run of the same member sends another salt; and the call the router checked is left as it was.
func TestDirectSendsTheRunsRecordedSalt(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn(), testDirectTurn(), testDirectTurn())
	runIds := []sidecar.Id{world.runId, world.runId, sidecar.NewId()}
	runSystemTexts := map[sidecar.Id]string{}
	sent := []string{}
	for _, runId := range runIds {
		if _, recorded := runSystemTexts[runId]; !recorded {
			line, err := sidecar.NewInferCacheSalt(nil)
			if err != nil {
				t.Fatal(err)
			}
			runSystemTexts[runId] = line + "\nYou help."
		}
		call := world.call("hello")
		call.Request.RunId = &runId
		call.Request.Messages[0].Parts[0].Text = runSystemTexts[runId]
		if _, err := world.infer(call); err != nil {
			t.Fatal(err)
		}
		if text := call.Request.Messages[0].Text(); text != runSystemTexts[runId] {
			t.Errorf("the call's own system text was changed: %q", text)
		}
		// a nonce is the broker's clock in nanoseconds, which the fake clock holds still: move it
		world.clock.Advance(time.Millisecond)
	}
	_, bodies := world.half.built()
	if len(bodies) != len(runIds) {
		t.Fatalf("%d bodies", len(bodies))
	}
	for i, body := range bodies {
		system := testDirectSystemText(t, body)
		if system != runSystemTexts[runIds[i]] {
			t.Errorf("call %d sent %q, the record holds %q", i, system, runSystemTexts[runIds[i]])
		}
		line, _ := sidecar.InferCacheSaltCut(system)
		sent = append(sent, line)
	}
	if sent[0] == "" || sent[0] != sent[1] || sent[0] == sent[2] {
		t.Errorf("the runs sent the salts %q", sent)
	}
}

// The device sends the very bytes hashed, once: one call at the provider, under the broker's nonce, and its settlement
// material kept.
func TestDirectSendsHashedBytesOnce(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn())
	events, err := world.infer(world.call("hello"))
	if err != nil {
		t.Fatal(err)
	}
	calls := world.provider.Calls()
	asked := world.broker.asked()
	if len(calls) != 1 || len(asked) != 1 || len(world.provider.Refusals()) != 0 {
		t.Fatalf("%d calls, %d asks, refusals %v", len(calls), len(asked), world.provider.Refusals())
	}
	if calls[0].Nonce != asked[0].GetNonce() || !bytes.Equal(calls[0].BodySha256, asked[0].GetBodySha256()) {
		t.Fatal("the provider's call is not the one authorized")
	}
	if asked[0].GetModel() != testDirectPathName || asked[0].GetCatalogVersion() != 7 || len(asked[0].GetRequestId()) != 16 ||
		asked[0].GetMaxOutputTokens() != 32_000 {
		t.Errorf("asked %v", asked[0])
	}
	kept := world.settlement.kept()
	if len(kept) != 1 || kept[0].Nonce != calls[0].Nonce || !bytes.Equal(kept[0].BodySha256, calls[0].BodySha256) ||
		len(kept[0].SettlementTag) == 0 || kept[0].Receipt == nil || !kept[0].Complete || kept[0].CatalogVersion != 7 {
		t.Fatalf("kept %+v", kept)
	}
	usage := events[len(events)-1]
	if usage.Kind != sidecar.InferEventUsage || usage.Usage.InputTokens != 20 || usage.Usage.OutputTokens != 2 || !usage.Usage.ChargeUnknown() {
		t.Errorf("the last event %+v", usage)
	}
	// the start names the id the broker charges the call under, for a call that ends before its usage (§6.8)
	if events[0].Kind != sidecar.InferEventStart || !bytes.Equal(sidecar.InferEventRequestIdForTest(events[0]).Bytes(), asked[0].GetRequestId()) {
		t.Errorf("the first event %s names the request %s, not the one asked for", events[0].Kind, sidecar.InferEventRequestIdForTest(events[0]))
	}
	body, err := kept[0].ModelCall(world.call("hello"))
	if err != nil || body.GetRoute() != sidecar.RecordModelCallRouteDirect || body.GetCatalogVersion() != 7 {
		t.Errorf("model_call %v %v", body, err)
	}
	// a recorder that has the usage event alone, as the Harness and the daemon have, names the version too, and the id
	// the broker charges the call under
	requestId, err := sidecar.IdFromBytes(asked[0].GetRequestId())
	if err != nil {
		t.Fatal(err)
	}
	body, err = sidecar.InferModelCall(&sidecar.InferModelCallArgs{Call: world.call("hello"), Usage: usage.Usage})
	if err != nil || body.GetRoute() != sidecar.RecordModelCallRouteDirect || body.GetCatalogVersion() != 7 || body.GetRequestId() != requestId.String() {
		t.Errorf("model_call of the usage event %v %v, want the request %s", body, err, requestId)
	}
}

// An answer the provider ended at a token limit shows that in its usage, though the receipt's counts, which name no such
// end, take the stream's place there; one the model ended shows none.
func TestDirectUsageShowsALengthStop(t *testing.T) {
	for _, cut := range []bool{true, false} {
		world := newTestDirectPathWorld(t, nil)
		world.half.cut = cut
		world.provider.Script(testDirectTurn())
		events, err := world.infer(world.call("hello"))
		if err != nil {
			t.Fatal(err)
		}
		usage := events[len(events)-1]
		if usage.Kind != sidecar.InferEventUsage || usage.Usage.OutputTokens != 2 || usage.Usage.CutByLength(0) != cut {
			t.Fatalf("cut %v: the last event %+v", cut, usage)
		}
	}
}

// A provider's answer cut in its middle names the exit the call left by.
func TestDirectBrokenAnswerNamesItsExit(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	turn := testDirectTurn()
	turn.CutAfterDeltas = 1
	world.provider.Script(turn)
	call := world.call("hello")
	call.Egress = sidecar.ModelEgressAuto
	_, err := world.infer(call)
	var failure *sidecar.InferError
	if !errors.As(err, &failure) || failure.Code != sidecar.InferErrorEngineFailed || !strings.Contains(failure.Error(), "the call left by auto") {
		t.Fatalf("a cut answer reads %v", err)
	}
}

// An exit that goes away before the answer begins, or before the provider is reached, is named too: the provider may have
// had no part in it. A caller that chose none is told of none.
func TestDirectUnansweredCallNamesItsExit(t *testing.T) {
	for _, c := range []struct {
		egress sidecar.ModelEgress
		dialed bool
	}{{egress: sidecar.ModelEgressDevice, dialed: true}, {egress: sidecar.ModelEgressDevice}, {dialed: true}, {}} {
		world := newTestDirectPathWorld(t, nil)
		if c.dialed {
			turn := testDirectTurn()
			turn.OnAccept = func(string, []byte) { world.egress.cut() }
			world.provider.Script(turn)
		} else {
			world.egress.dialErr = errors.New("no route")
		}
		call := world.call("hello")
		call.Egress = c.egress
		events, err := world.infer(call)
		named := strings.Contains(fmt.Sprint(err), "the call left by "+string(c.egress))
		if sidecar.InferErrorCodeOf(err) != sidecar.InferErrorCapacity || !strings.Contains(err.Error(), "did not answer") || named != (c.egress != "") || len(events) != 0 {
			t.Fatalf("by %q, dialed %t: %d events, %v", c.egress, c.dialed, len(events), err)
		}
	}
}

// A receipt naming a model the policy does not give the entry is refused model_refused naming the receipt, files a
// report, and ends the run's use of the model; an alias the gate recorded is no such receipt.
func TestDirectReceiptOtherModelRefused(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	turn := testDirectTurn()
	turn.ServedModel = "a-model-nobody-declared"
	world.provider.Script(turn)
	_, err := world.infer(world.call("hello"))
	var refused *sidecar.InferError
	if !errors.As(err, &refused) || refused.Code != sidecar.InferErrorModelRefused || refused.Reason != sidecar.InferRefusedRuleReceipt {
		t.Fatalf("err %v", err)
	}
	testDirectMaybeCharged(t, err, true)
	reports := world.reporter.filed()
	if len(reports) != 1 || reports[0].ServedModelId != "a-model-nobody-declared" || reports[0].Name != testDirectPathName {
		t.Fatalf("reports %+v", reports)
	}
	if len(world.settlement.kept()) != 1 {
		t.Error("the refused call's settlement material was not kept")
	}
	// the run uses the model no more, before anything leaves the device
	_, err = world.infer(world.call("again"))
	if !errors.As(err, &refused) || refused.Reason != sidecar.InferRefusedRuleReceipt || len(world.broker.asked()) != 1 {
		t.Fatalf("the run's next call: %v, %d asks", err, len(world.broker.asked()))
	}
	// an alias is the same model
	world = newTestDirectPathWorld(t, nil)
	alias := testDirectTurn()
	alias.ServedModel = "glm-5.2-1017"
	world.provider.Script(alias)
	if _, err := world.infer(world.call("hello")); err != nil {
		t.Fatalf("an alias: %v", err)
	}
}

// Where the policy requires zero retention, a receipt whose served.zdr is false is refused and reported.
func TestDirectReceiptWithoutZeroRetentionRefused(t *testing.T) {
	world := newTestDirectPathWorld(t, &testDirectPathOptions{policy: func(policy *sidecar.ComputePolicy) {
		policy.Direct.Providers[0].Models[0].ZeroRetention = true
	}})
	turn := testDirectTurn()
	turn.ZeroRetentionBroken = true
	world.provider.Script(turn)
	_, err := world.infer(world.call("hello"))
	var refused *sidecar.InferError
	if !errors.As(err, &refused) || refused.Code != sidecar.InferErrorModelRefused || refused.Reason != sidecar.InferRefusedRuleReceipt {
		t.Fatalf("err %v", err)
	}
	if reports := world.reporter.filed(); len(reports) != 1 || reports[0].ZeroRetentionShown {
		t.Fatalf("reports %+v", reports)
	}
}

// No byte reaches the broker or the provider before the path's checks pass: a policy that pins no model, a target the
// policy does not list, a run whose receipt failed, a provider no half serves.
func TestDirectNoByteBeforeChecks(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(world *testDirectPathWorld, call *sidecar.InferCall)
		code sidecar.InferErrorCode
	}{
		{name: "no model in the policy", code: sidecar.InferErrorModelRefused, edit: func(world *testDirectPathWorld, call *sidecar.InferCall) {
			world.policy.Direct.Providers[0].Models = nil
		}},
		{name: "no direct provider", code: sidecar.InferErrorModelRefused, edit: func(world *testDirectPathWorld, call *sidecar.InferCall) {
			call.Policy = &sidecar.ComputePolicy{Version: 1}
		}},
		{name: "a target the policy does not list", code: sidecar.InferErrorModelRefused, edit: func(world *testDirectPathWorld, call *sidecar.InferCall) {
			world.half.path = "/v1/admin"
		}},
		{name: "no half", code: sidecar.InferErrorModelRefused, edit: func(world *testDirectPathWorld, call *sidecar.InferCall) {
			sidecar.SetInferDirectPathHalvesForTest(world.path, map[string]sidecar.InferProviderHalfConstructor{})
		}},
		{name: "an effort the half does not take", code: sidecar.InferErrorModelRefused, edit: func(world *testDirectPathWorld, call *sidecar.InferCall) {
			call.Entry.Efforts = []sidecar.InferEffort{sidecar.InferEffortHigh}
			call.Effort = sidecar.InferEffortHigh
		}},
	} {
		world := newTestDirectPathWorld(t, nil)
		call := world.call("hello")
		c.edit(world, call)
		_, err := world.infer(call)
		if sidecar.InferErrorCodeOf(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
		if sessions, _, _ := world.egress.state(); len(sessions) != 0 || len(world.broker.asked()) != 0 {
			t.Errorf("%s: %d windows, %d asks", c.name, len(sessions), len(world.broker.asked()))
		}
	}
}

// The policy's gate lapsing between the router's check and the send refuses the call before anything leaves.
func TestDirectGateLapseRefuses(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.gate.lapsed = &sidecar.ComputeRemoteLapsedError{Operation: sidecar.ComputeRemoteModelCallDirect, Reason: sidecar.ComputeRemoteLapseTicketExpired}
	_, err := world.infer(world.call("hello"))
	var refused *sidecar.InferError
	if !errors.As(err, &refused) || refused.Code != sidecar.InferErrorModelRefused || refused.Reason != sidecar.InferRefusedRulePolicy {
		t.Fatalf("err %v", err)
	}
	if sessions, _, _ := world.egress.state(); len(sessions) != 0 || len(world.broker.asked()) != 0 {
		t.Error("something left the device")
	}
	if !slices.Equal(world.gate.asked, []sidecar.ComputeRemoteOperation{sidecar.ComputeRemoteModelCallDirect}) {
		t.Errorf("asked %v", world.gate.asked)
	}
}

// The broker's refusals map onto §6.6's errors, nothing going to another model: a budget, held with its time, the floor's
// rule, capacity, and an egress that opens no window.
func TestDirectBrokerRefusalsMapToCallErrors(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		code   sidecar.InferErrorCode
		reason string
	}{
		{name: "budget", err: &sidecar.ComputeServiceError{Code: "insufficient_quota", Reason: "budget"}, code: sidecar.InferErrorInsufficientQuota, reason: "budget"},
		{name: "held", err: &sidecar.ComputeServiceError{Code: "insufficient_quota", Reason: "held", RetryAfter: time.Second}, code: sidecar.InferErrorInsufficientQuota, reason: "held"},
		{name: "floor", err: &sidecar.ComputeServiceError{Code: "model_refused", Reason: "floor"}, code: sidecar.InferErrorModelRefused, reason: "floor"},
		{name: "capacity", err: &sidecar.ComputeServiceError{Code: "capacity", Reason: "lookup", RetryAfter: time.Minute}, code: sidecar.InferErrorCapacity},
	} {
		world := newTestDirectPathWorld(t, nil)
		world.broker.refuse = func(n int) error { return c.err }
		_, err := world.infer(world.call("hello"))
		var refused *sidecar.InferError
		if !errors.As(err, &refused) || refused.Code != c.code || refused.Reason != c.reason {
			t.Errorf("%s: %v", c.name, err)
		}
		if len(world.provider.Calls()) != 0 {
			t.Errorf("%s: the provider was called", c.name)
		}
	}
	world := newTestDirectPathWorld(t, nil)
	world.egress.refused = true
	if _, err := world.infer(world.call("hello")); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorCapacity || len(world.broker.asked()) != 0 {
		t.Errorf("no egress: %v", err)
	}
}

// Fails unless err says that its call may have been paid as want does (decision 1246).
func testDirectMaybeCharged(t *testing.T, err error, want bool) {
	t.Helper()
	var failure *sidecar.InferError
	if !errors.As(err, &failure) || failure.MaybeCharged() != want {
		t.Errorf("%v says that it may be charged: %t", err, !want)
	}
}
