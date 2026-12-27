//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol"
)

// Credentials a test scripts: each token in turn after a forget, and proofs that name what they sign.
type testComputeCredentials struct {
	stateLock sync.Mutex
	tokens    []string
	forgotten int
	tokenErr  error
}

func (self *testComputeCredentials) token(ctx context.Context) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.tokenErr != nil {
		return "", self.tokenErr
	}
	return self.tokens[min(self.forgotten, len(self.tokens)-1)], nil
}

func (self *testComputeCredentials) forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgotten += 1
}

func (self *testComputeCredentials) proof(method string, url string, accessToken string) (string, error) {
	return "proof " + method + " " + url + " " + dpopAth(accessToken), nil
}

// One request a test broker saw.
type testComputeRequest struct {
	method        string
	path          string
	authorization string
	dpop          string
	contentType   string
	// every header it carried
	header http.Header
	body   []byte
}

// A broker over TLS that answers each request by script, recording what it saw.
type testComputeBroker struct {
	server *httptest.Server

	stateLock sync.Mutex
	requests  []*testComputeRequest
	answer    func(index int, request *testComputeRequest, writer http.ResponseWriter)
}

func newTestComputeBroker(t *testing.T, answer func(index int, request *testComputeRequest, writer http.ResponseWriter)) *testComputeBroker {
	broker := &testComputeBroker{answer: answer}
	broker.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		seen := &testComputeRequest{
			method:        request.Method,
			path:          request.URL.Path,
			authorization: request.Header.Get("Authorization"),
			dpop:          request.Header.Get(computeServiceDpopHeader),
			contentType:   request.Header.Get("Content-Type"),
			header:        request.Header.Clone(),
			body:          body,
		}
		broker.stateLock.Lock()
		index := len(broker.requests)
		broker.requests = append(broker.requests, seen)
		broker.stateLock.Unlock()
		broker.answer(index, seen, writer)
	}))
	t.Cleanup(broker.server.Close)
	return broker
}

// What the broker saw.
func (self *testComputeBroker) seen() []*testComputeRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*testComputeRequest{}, self.requests...)
}

// A client of broker with credentials, on clock.
func newTestComputeServiceClient(t *testing.T, broker *testComputeBroker, credentials *testComputeCredentials, settings *InferSettings, clock Clock) *ComputeServiceClient {
	t.Helper()
	if settings == nil {
		settings = DefaultInferSettings()
	}
	client, err := newComputeServiceClient(&computeServiceClientArgs{
		BaseUrl:     broker.server.URL,
		Credentials: credentials,
		Settings:    settings,
		HttpClient:  broker.server.Client(),
		Clock:       clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// Writes message as the broker's protobuf answer, its clock at brokerTime.
func testComputeAnswer(writer http.ResponseWriter, message proto.Message, brokerTime time.Time) {
	body, _ := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	writer.Header().Set("Content-Type", computeServiceProtobufContentType)
	writer.Header().Set(ComputeServiceTimeHeader, strconv.FormatInt(brokerTime.UnixMilli(), 10))
	writer.WriteHeader(http.StatusOK)
	writer.Write(body)
}

// Writes the broker's refusal.
func testComputeRefuse(writer http.ResponseWriter, status int, body string) {
	writer.Header().Set("Content-Type", computeServiceJsonContentType)
	writer.WriteHeader(status)
	writer.Write([]byte(body))
}

// A host whose dials go through a proxy, as ur's do under HTTPS_PROXY, reaches the broker through it too (DESIGN
// §18.9's rung 2), by api's transport with its roots; a host with none leaves the client its own.
func TestComputeClientDialsThroughTheHostsProxy(t *testing.T) {
	chain := newServiceTlsTestChain(t, serviceTlsTestEcdsaKey(t, elliptic.P384()), serviceTlsTestEcdsaKey(t, elliptic.P384()))
	broker := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		io.WriteString(writer, "broker")
	}))
	broker.TLS = &tls.Config{Certificates: []tls.Certificate{chain.leaf}}
	broker.StartTLS()
	defer broker.Close()

	stateLock := sync.Mutex{}
	asked := []string{}
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			asked = append(asked, request.Method+" "+request.Host)
		}()
		upstream, err := net.Dial("tcp", request.Host)
		if err != nil {
			http.Error(writer, "no upstream", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, buffered, err := http.NewResponseController(writer).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() {
			io.Copy(upstream, buffered)
			upstream.Close()
		}()
		io.Copy(conn, upstream)
	}))
	defer proxy.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	settings := validSidecarSettings()
	strategySettings := settings.Connect.ClientStrategySettings
	strategySettings.TlsConfig = strategySettings.TlsConfig.Clone()
	strategySettings.TlsConfig.RootCAs = chain.roots
	if client := sidecarComputeServiceHttpClient(&Sidecar{settings: settings}); client != nil {
		t.Fatal("a host with no proxy gave the compute client a transport")
	}
	strategySettings.ProxySettings = &connect.ProxySettings{Network: "tcp", Address: proxy.Listener.Addr().String(), Protocol: connect.ProxyProtocolHttpConnect}
	api, err := newSidecarApi(settings, newSidecarApiTransport(ctx, connect.NewClientStrategy(ctx, strategySettings), serviceKeyExchangeGroups(nil)), testApiClock)
	if err != nil {
		t.Fatal(err)
	}
	client := sidecarComputeServiceHttpClient(&Sidecar{settings: settings, sidecarApi: api})
	if client == nil {
		t.Fatal("the compute client dials around the host's proxy")
	}
	response, err := client.Get(broker.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, err := io.ReadAll(response.Body); err != nil || string(body) != "broker" {
		t.Fatalf("answer %q, %v", body, err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(asked, []string{"CONNECT " + broker.Listener.Addr().String()}) {
		t.Errorf("the proxy was asked %q", asked)
	}
}

// Each request carries the compute token as its bearer and the ClientKey's proof of its method, url and token, over
// https alone, and the client keeps the broker's clock from the answer.
func TestComputeClientCarriesDpopAndReadsClock(t *testing.T) {
	clock := newTestEnvelopeClock()
	brokerTime := clock.Now().Add(3*time.Second + 250*time.Millisecond)
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		testComputeAnswer(writer, &protocol.InferCatalogAnswer{Version: 7}, brokerTime)
	})
	credentials := &testComputeCredentials{tokens: []string{"compute-token-1"}}
	client := newTestComputeServiceClient(t, broker, credentials, nil, clock)
	if _, known := client.BrokerNow(); known {
		t.Error("a broker clock before any answer")
	}
	answer := &protocol.InferCatalogAnswer{}
	if err := client.Get(context.Background(), "/v1/catalog", answer, 0); err != nil {
		t.Fatal(err)
	}
	if answer.GetVersion() != 7 {
		t.Errorf("answered %v", answer)
	}
	seen := broker.seen()
	if len(seen) != 1 {
		t.Fatalf("%d requests", len(seen))
	}
	url := broker.server.URL + "/v1/catalog"
	if seen[0].authorization != "Bearer compute-token-1" || seen[0].dpop != "proof GET "+url+" "+dpopAth("compute-token-1") {
		t.Errorf("the request's credentials: %q, %q", seen[0].authorization, seen[0].dpop)
	}
	brokerNow, known := client.BrokerNow()
	if !known || !brokerNow.Equal(brokerTime) {
		t.Errorf("the broker's clock reads %v (%t), the broker's %v", brokerNow, known, brokerTime)
	}
	clock.Advance(time.Minute)
	if brokerNow, _ := client.BrokerNow(); !brokerNow.Equal(brokerTime.Add(time.Minute)) {
		t.Errorf("a minute on, the broker's clock reads %v", brokerNow)
	}

	// a POST's body is protobuf, and http is refused before anything is sent
	if err := client.Post(context.Background(), "/v1/infer/dispute", &protocol.InferCatalogAnswer{Version: 1}, nil, 0); err != nil {
		t.Fatal(err)
	}
	if seen := broker.seen(); seen[1].method != http.MethodPost || seen[1].contentType != computeServiceProtobufContentType || len(seen[1].body) == 0 {
		t.Errorf("the POST: %+v", seen[1])
	}
	for _, base := range []string{"http://compute.example", "https://user@compute.example", "https://compute.example/v1", "compute.example"} {
		if _, err := newComputeServiceClient(&computeServiceClientArgs{BaseUrl: base, Credentials: credentials, Settings: DefaultInferSettings()}); err == nil {
			t.Errorf("%s was taken", base)
		}
	}
	unconfigured, err := newComputeServiceClient(&computeServiceClientArgs{Credentials: credentials, Settings: DefaultInferSettings()})
	if err != nil {
		t.Fatal(err)
	}
	if err := unconfigured.Get(context.Background(), "/v1/catalog", answer, 0); !errors.Is(err, ErrComputeServiceUnconfigured) {
		t.Errorf("with no url: %v", err)
	}
	if err := client.Get(context.Background(), "/elsewhere", answer, 0); !errors.Is(err, ErrComputeServiceRequest) {
		t.Errorf("a path off compute/v1: %v", err)
	}
}

// A 401 drops the token and asks once more under a new one; a 503 is asked again within the retries; any other
// refusal goes back at once with the broker's code, which errors.Is matches; and an answer past its bound is refused.
func TestComputeClientRenewsTokenRetriesAndBounds(t *testing.T) {
	clock := newTestEnvelopeClock()
	settings := DefaultInferSettings()
	// no wait between tries, so the fake clock never has to move
	settings.ComputeServiceRetryInterval = 0
	settings.ComputeServiceRetryAfterMaxDuration = 0
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		switch {
		case request.path == "/v1/renew" && request.authorization == "Bearer old":
			testComputeRefuse(writer, http.StatusUnauthorized, `{"code":"unauthenticated"}`)
		case request.path == "/v1/renew":
			testComputeAnswer(writer, &protocol.InferCatalogAnswer{Version: 2}, clock.Now())
		case request.path == "/v1/busy" && index < 4:
			testComputeRefuse(writer, http.StatusServiceUnavailable, `{"code":"unavailable","retry_after_ms":1000}`)
		case request.path == "/v1/busy":
			testComputeAnswer(writer, &protocol.InferCatalogAnswer{Version: 3}, clock.Now())
		case request.path == "/v1/stale":
			testComputeRefuse(writer, http.StatusConflict, `{"code":"catalog_stale"}`)
		case request.path == "/v1/odd":
			testComputeRefuse(writer, http.StatusConflict, `{"code":"Not A Code <script>"}`)
		default:
			testComputeAnswer(writer, &protocol.InferCatalogAnswer{Version: 4, Models: []*protocol.InferCatalogModel{{Provider: strings.Repeat("x", 4096)}}}, clock.Now())
		}
	})
	credentials := &testComputeCredentials{tokens: []string{"old", "new"}}
	client := newTestComputeServiceClient(t, broker, credentials, settings, clock)
	answer := &protocol.InferCatalogAnswer{}
	if err := client.Get(context.Background(), "/v1/renew", answer, 0); err != nil || answer.GetVersion() != 2 || credentials.forgotten != 1 {
		t.Errorf("after a 401: %v, %v, forgotten %d", answer, err, credentials.forgotten)
	}
	if err := client.Get(context.Background(), "/v1/busy", answer, 0); err != nil || answer.GetVersion() != 3 {
		t.Errorf("after two 503s: %v, %v", answer, err)
	}
	err := client.Get(context.Background(), "/v1/stale", answer, 0)
	var refusal *ComputeServiceError
	if !errors.As(err, &refusal) || refusal.Code != "catalog_stale" || refusal.Status != http.StatusConflict ||
		!errors.Is(err, &ComputeServiceError{Code: "catalog_stale"}) || errors.Is(err, &ComputeServiceError{Code: "capacity"}) {
		t.Errorf("a refusal: %v", err)
	}
	if err := client.Get(context.Background(), "/v1/odd", answer, 0); !errors.As(err, &refusal) || refusal.Code != "status_409" ||
		strings.Contains(err.Error(), "script") {
		t.Errorf("a refusal whose code is no word: %v", err)
	}
	if err := client.Get(context.Background(), "/v1/large", answer, 1024); !errors.Is(err, ErrComputeServiceAnswer) {
		t.Errorf("an answer past its bound: %v", err)
	}
	settings.ComputeServiceRequestMaxByteCount = 8
	if err := client.Post(context.Background(), "/v1/large", &protocol.InferCatalogAnswer{Version: 1, PublishedMs: 1 << 40}, nil, 0); !errors.Is(err, ErrComputeServiceRequest) {
		t.Errorf("a request past its bound: %v", err)
	}
	credentials.tokenErr = ErrSidecarServiceTokenLocked
	before := len(broker.seen())
	if err := client.Get(context.Background(), "/v1/renew", answer, 0); !errors.Is(err, ErrSidecarServiceTokenLocked) || len(broker.seen()) != before {
		t.Errorf("with no token: %v, %d requests sent", err, len(broker.seen())-before)
	}
}

// A refusal that ended the operation at the broker is asked again as every 503 is, and the retry reads only that the
// operation ended. The reason kept is the first one's, which says what stopped it; another code's own reason stands.
func TestComputeClientKeepsTheReasonThatEndedTheOperation(t *testing.T) {
	clock := newTestEnvelopeClock()
	settings := DefaultInferSettings()
	settings.ComputeServiceRetryAfterMaxDuration = 0
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		reason := `{"code":"capacity","reason":"ledger","retry_after_ms":7000}`
		if index == 0 {
			reason = `{"code":"capacity","reason":"stopped","retry_after_ms":5000}`
		}
		testComputeRefuse(writer, http.StatusServiceUnavailable, reason)
	})
	client := newTestComputeServiceClient(t, broker, &testComputeCredentials{tokens: []string{"token"}}, settings, clock)
	var refusal *ComputeServiceError
	err := client.Post(t.Context(), "/v1/ended", &protocol.InferCatalogAnswer{}, nil, 0)
	if !errors.As(err, &refusal) || refusal.Code != "capacity" || refusal.Reason != "stopped" || refusal.RetryAfter != 7*time.Second ||
		len(broker.seen()) != 1+settings.ComputeServiceRetryCount {
		t.Fatalf("the refusal %+v after %d calls", err, len(broker.seen()))
	}

	another := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		if index == 0 {
			testComputeRefuse(writer, http.StatusServiceUnavailable, `{"code":"capacity","reason":"stopped","retry_after_ms":5000}`)
			return
		}
		testComputeRefuse(writer, http.StatusConflict, `{"code":"catalog_stale","reason":"price"}`)
	})
	client = newTestComputeServiceClient(t, another, &testComputeCredentials{tokens: []string{"token"}}, settings, clock)
	if err := client.Post(t.Context(), "/v1/other", &protocol.InferCatalogAnswer{}, nil, 0); !errors.As(err, &refusal) ||
		refusal.Code != "catalog_stale" || refusal.Reason != "price" {
		t.Fatalf("another refusal after the first: %+v", err)
	}
}

// Only the word that an operation had ended gives way to a reason before it: whatever else the broker says last is what
// the caller hears, after a load balancer's 503 with no reason or a state that has moved on since.
func TestComputeClientAnswersTheBrokersLastReason(t *testing.T) {
	settings := DefaultInferSettings()
	settings.ComputeServiceRetryAfterMaxDuration, settings.ComputeServiceRetryInterval = 0, 0
	capacity := func(reason string) string {
		return `{"code":"capacity","reason":"` + reason + `","retry_after_ms":5000}`
	}
	for _, test := range []struct {
		name    string
		answers []string
		reason  string
	}{
		{name: "no reason first", answers: []string{`{"code":"capacity"}`, capacity("beacon"), capacity("beacon")}, reason: "beacon"},
		{name: "another reason since", answers: []string{capacity("beacon"), capacity("beacon"), capacity("stopped")}, reason: "stopped"},
		{name: "no reason since", answers: []string{capacity("beacon"), capacity("beacon"), `{"code":"capacity"}`}},
		{name: "ended by the second", answers: []string{capacity("beacon"), capacity("stopped"), capacity("ledger")}, reason: "stopped"},
		{name: "ended by no reason given", answers: []string{`{"code":"capacity"}`, capacity("ledger"), capacity("ledger")}, reason: "ledger"},
	} {
		broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
			testComputeRefuse(writer, http.StatusServiceUnavailable, test.answers[min(index, len(test.answers)-1)])
		})
		client := newTestComputeServiceClient(t, broker, &testComputeCredentials{tokens: []string{"token"}}, settings, newTestEnvelopeClock())
		var refusal *ComputeServiceError
		if err := client.Post(t.Context(), "/v1/ended", &protocol.InferCatalogAnswer{}, nil, 0); !errors.As(err, &refusal) ||
			refusal.Code != "capacity" || refusal.Reason != test.reason || len(broker.seen()) != len(test.answers) {
			t.Errorf("%s: %v after %d calls, want reason %q", test.name, err, len(broker.seen()), test.reason)
		}
	}
}

// A stop comes straight back to the device, with the original retry time and no automatic retries.
func TestComputeClientPaused(t *testing.T) {
	clock := newTestEnvelopeClock()
	settings := DefaultInferSettings()
	settings.ComputeServiceRetryAfterMaxDuration = 0
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		testComputeRefuse(writer, http.StatusServiceUnavailable, `{"code":"paused","retry_after_ms":900000}`)
	})
	client := newTestComputeServiceClient(t, broker, &testComputeCredentials{tokens: []string{"token"}}, settings, clock)
	err := client.Get(t.Context(), "/v1/paused", &protocol.InferCatalogAnswer{}, 0)
	if !errors.Is(err, &ComputeServiceError{Code: ComputeRefusalPaused}) || len(broker.seen()) != 1 {
		t.Fatalf("refusal %v, calls %d", err, len(broker.seen()))
	}
	call := &InferCall{Name: "test"}
	for _, refusal := range []*InferError{inferDirectBrokerError(call, err, clock.Now()), inferTeeBrokerError(call, err, clock.Now())} {
		if refusal.Code != InferErrorPaused || refusal.RetryAtMs != clock.Now().Add(15*time.Minute).UnixMilli() || refusal.Reason != "" || !strings.Contains(refusal.Message, "local model or your plan") {
			t.Fatalf("inference pause %+v", refusal)
		}
	}
	if refusal, ok := webSearchBrokerRefusal(err); !ok || refusal.Code != WebSearchCodePaused || refusal.RetryAfter != 15*time.Minute {
		t.Fatalf("search pause %+v", refusal)
	}
}

// A budget's refusal keeps the budget and period the broker named, so the Harness can offer that budget's raise
// (§6.6, §7.4). Words that are not code words carry nothing into the error.
func TestComputeClientBudgetRefusalNamesItsLine(t *testing.T) {
	clock := newTestEnvelopeClock()
	bodies := []string{
		`{"code":"insufficient_quota","reason":"budget","budget":"agent","period":"day"}`,
		`{"code":"insufficient_quota","reason":"budget","budget":"The Agent","period":"day"}`,
	}
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		testComputeRefuse(writer, http.StatusPaymentRequired, bodies[index])
	})
	client := newTestComputeServiceClient(t, broker, &testComputeCredentials{tokens: []string{"token"}}, DefaultInferSettings(), clock)
	call := &InferCall{Name: "test"}
	named := inferDirectBrokerError(call, client.Get(t.Context(), "/v1/held", &protocol.InferCatalogAnswer{}, 0), clock.Now())
	if named.Code != InferErrorInsufficientQuota || named.Reason != InferQuotaReasonBudget || named.Budget != ComputeBudgetNameAgent ||
		named.Period != ComputeBudgetPeriodDay.String() || !strings.Contains(named.Message, "the agent budget for the day ran out") {
		t.Errorf("a refusal of the agent's day: %+v", named)
	}
	unnamed := inferDirectBrokerError(call, client.Get(t.Context(), "/v1/held", &protocol.InferCatalogAnswer{}, 0), clock.Now())
	if unnamed.Reason != InferQuotaReasonBudget || unnamed.Budget != "" || unnamed.Period != "" {
		t.Errorf("a refusal whose budget is no code word: %+v", unnamed)
	}
}

// A paid refusal is terminal for that call. The device can still take a local model chosen by the person.
func TestPausedLocalAndPlanGoOn(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		return newInferError(InferErrorPaused, "paused")
	}
	events, err := world.router.Infer(t.Context(), testInferRequest("engy-glm-5.2-off", ""))
	if err != nil {
		t.Fatal(err)
	}
	all := testInferDrain(t, events)
	last := all[len(all)-1]
	if last.Kind != InferEventError || last.Error.Code != InferErrorPaused || len(world.engine.called()) != 0 {
		t.Fatal("a paused call fell back without a choice")
	}
	events, err = world.router.Infer(t.Context(), testInferRequest("local-gemma-4-e4b-off", ""))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testInferText(testInferDrain(t, events)); answer != "local" || len(world.direct.called()) != 1 || len(world.tee.called()) != 0 {
		t.Fatalf("local answer %q", answer)
	}
	_, _, _, desktop := newTestPlanWorld(t)
	if _, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("renewal-canary", "access-canary", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	opened, err := desktop.plans.Open(t.Context(), PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Clear()
	if string(opened.AccessToken()) != "access-canary" {
		t.Fatal("the person's own plan did not open")
	}
}
