// Chutes' broker half (broker_chutes.go) inside the broker's real prepare and invoke (broker_tee_prepare_test.go's
// relay world: scripted authority, durable-claim fake, real prepaid account and bounded relay), against a synthetic
// Chutes API on an in-process TLS listener under a .test host. The API answers in the provider's published shapes; it
// is no capture of Chutes' live API, whose interoperability stays unconfirmed.
package computeservice

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The synthetic API's host, the invocation id header the tests confirm for it, and the API key.
const (
	testChutesTeeHost         = "api.chutes.test"
	testChutesTeeInvocationId = "X-Test-Invocation-Id"
	testChutesTeeApiKey       = "cpk_test_synthetic"
)

// One request the synthetic API received.
type testChutesTeeReceived struct {
	method string
	host   string
	path   string
	header http.Header
	body   []byte
}

// A synthetic Chutes API: the instance list, the invoke route and the evidence route, each with a way to misbehave.
type testChutesTeeApi struct {
	server *httptest.Server
	// the instance list's answer; nil answers the relay world's keys
	list func(writer http.ResponseWriter)
	// the invoke route's answer; nil answers body under the invocation id served
	answer func(writer http.ResponseWriter)
	body   string
	// the evidence route's answer, which takes no key; nil answers one entry an instance of the relay world's keys
	evidence func(writer http.ResponseWriter, request *http.Request)
	// the public model list's answer, which takes no key; nil answers 404
	models func(writer http.ResponseWriter)

	stateLock sync.Mutex
	received  []*testChutesTeeReceived
}

// A synthetic API serving keys, its invoke route answering body.
func newTestChutesTeeApi(t *testing.T, keys []*ComputeInstanceKey, body string) *testChutesTeeApi {
	t.Helper()
	api := &testChutesTeeApi{body: body}
	api.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		read, _ := io.ReadAll(io.LimitReader(request.Body, 1<<20))
		api.stateLock.Lock()
		api.received = append(api.received, &testChutesTeeReceived{
			method: request.Method, host: request.Host, path: request.URL.Path, header: request.Header.Clone(), body: read,
		})
		list, answer, evidence, models, body := api.list, api.answer, api.evidence, api.models, api.body
		api.stateLock.Unlock()
		if request.Method == http.MethodGet && request.URL.Path == "/v1/models" {
			if models == nil {
				writer.WriteHeader(http.StatusNotFound)
				return
			}
			models(writer)
			return
		}
		if request.Host == testChutesTeeHost && request.Method == http.MethodGet &&
			request.URL.Path == "/chutes/chute-test-0001/evidence" {
			if evidence != nil {
				evidence(writer, request)
				return
			}
			entries := []map[string]any{}
			for _, key := range keys {
				entries = append(entries, testChutesTeeEvidenceEntry(key.InstanceId, request.URL.Query().Get("nonce")))
			}
			json.NewEncoder(writer).Encode(map[string]any{"evidence": entries, "failed_instance_ids": []string{}})
			return
		}
		if request.Header.Get("Authorization") != "Bearer "+testChutesTeeApiKey || request.Host != testChutesTeeHost {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/e2e/instances/chute-test-0001":
			if list != nil {
				list(writer)
				return
			}
			instances := []map[string]any{}
			for _, key := range keys {
				instances = append(instances, map[string]any{
					"instance_id": key.InstanceId,
					"e2e_pubkey":  base64.StdEncoding.EncodeToString(key.E2ePublicKey),
					"nonces":      key.Nonces,
					"chutes_only": "a member the broker does not read",
				})
			}
			json.NewEncoder(writer).Encode(map[string]any{"instances": instances})
		case request.Method == http.MethodPost && request.URL.Path == "/e2e/invoke":
			if answer != nil {
				answer(writer)
				return
			}
			writer.Header().Set(testChutesTeeInvocationId, "served")
			writer.Header().Set("Content-Type", "text/event-stream")
			writer.WriteHeader(http.StatusOK)
			io.WriteString(writer, body)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(api.server.Close)
	return api
}

// One instance's entry of the synthetic evidence answer, in Chutes' published members, for the nonce asked.
func testChutesTeeEvidenceEntry(instanceId string, nonce string) map[string]any {
	return map[string]any{
		"instance_id": instanceId, "tee_type": "tdx", "quote": "c3ludGhldGlj", "certificate": "synthetic",
		"signature": "c2lnbmVk", "attested_body": base64.StdEncoding.EncodeToString([]byte(`{"nonce":"` + nonce + `"}`)),
	}
}

// Answers the invoke route's body as body from now on.
func (self *testChutesTeeApi) setBody(body string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.body = body
}

// Answers the evidence route with evidence from now on.
func (self *testChutesTeeApi) setEvidence(evidence func(writer http.ResponseWriter, request *http.Request)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.evidence = evidence
}

// Answers the instance list with list from now on.
func (self *testChutesTeeApi) setList(list func(writer http.ResponseWriter)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.list = list
}

// Answers the invoke route with answer from now on.
func (self *testChutesTeeApi) setAnswer(answer func(writer http.ResponseWriter)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer = answer
}

// What the API received.
func (self *testChutesTeeApi) requests() []*testChutesTeeReceived {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.received)
}

// A transport that reaches the API for any host, with the API's test root and its certificate's name.
func (self *testChutesTeeApi) transport() http.RoundTripper {
	transport := self.server.Client().Transport.(*http.Transport).Clone()
	address := self.server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network string, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	transport.TLSClientConfig.ServerName = "example.com"
	return transport
}

// Settings with the invocation id header these tests confirm for the synthetic API.
func testChutesTeeSettings() *ComputeChutesTeeSettings {
	settings := DefaultComputeChutesTeeSettings()
	settings.InvocationIdHeader = testChutesTeeInvocationId
	return settings
}

// The relay world's adapter, recording what the Chutes adapter submitted, as the world's authority reads it.
type testChutesTeeRecorded struct {
	adapter *computeChutesTeeAdapter
	relay   *testTeeRelay
}

// See computeTeeAdapter.
func (self *testChutesTeeRecorded) route() computeTeeRoute {
	return self.adapter.route()
}

// See computeTeeAdapter.
func (self *testChutesTeeRecorded) instanceKeys(ctx context.Context, route computeTeeRoute, until time.Time,
	limits computePrepareInstanceLimits) ([]*ComputeInstanceKey, time.Time, error) {
	return self.adapter.instanceKeys(ctx, route, until, limits)
}

// See computeTeeAdapter.
func (self *testChutesTeeRecorded) invoke(ctx context.Context, dispatch computeTeeDispatch, until time.Time,
	call ComputeInvoke) (*ComputeInvokeStream, computeTeeDispatch, error) {
	stream, submitted, err := self.adapter.invoke(ctx, dispatch, until, call)
	self.relay.submitted = submitted
	return stream, submitted, err
}

// Puts w on Chutes' documented routes under the synthetic API's host, its policy's Chutes line pinning them and the
// evidence route, and serves them from a synthetic API.
func testChutesTeeOnRelay(t *testing.T, w *testTeeRelay) *testChutesTeeApi {
	t.Helper()
	pinTestChutesTeeRoute(w)
	return newTestChutesTeeApi(t, w.keys, w.body)
}

// Both payment fixtures must use the same model and endpoints in the grant and the policy.
func pinTestChutesTeeRoute(w *testTeeRelay) {
	w.pinned.instances = sidecar.ComputePolicyTeeEndpoint{Host: testChutesTeeHost, Path: "/e2e/instances/" + w.pinned.modelId}
	w.pinned.invoke = sidecar.ComputePolicyTeeEndpoint{Host: testChutesTeeHost, Path: "/e2e/invoke"}
	w.terms.route = w.pinned
	transport := w.policy.Providers[0].Transport
	transport.InstanceList = sidecar.ComputePolicyTeeEndpoint{Host: testChutesTeeHost, Path: "/e2e/instances/{model}"}
	transport.Invoke = w.pinned.invoke
	transport.Evidence = sidecar.ComputePolicyTeeEndpoint{Host: testChutesTeeHost, Path: "/chutes/{model}/evidence"}
	w.body = "event: e2e_init\ndata: opaque-init\n\nevent: e2e\ndata: opaque-chunk\n\n"
}

// The relay world on Chutes' documented routes under the synthetic API's host, its broker calling a Chutes adapter
// over the API.
func newTestChutesTeeWorld(t *testing.T) (*testTeeRelay, *testChutesTeeApi, *computeChutesTeeAdapter) {
	t.Helper()
	w := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, w)
	adapter, err := newComputeChutesTeeAdapter(&computeChutesTeeArgs{
		settings:  testChutesTeeSettings(),
		route:     w.pinned,
		apiKey:    func(ctx context.Context) (string, error) { return testChutesTeeApiKey, nil },
		canInvoke: func(context.Context) bool { return true },
		transport: api.transport(),
		now:       w.operations.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.broker.adapter = &testChutesTeeRecorded{adapter: adapter, relay: w}
	return w, api, adapter
}

// The broker's prepare reads the chute's instance list through the Chutes adapter: one GET of the pinned list with
// URnetwork's key, every instance's key and nonces granted, expiring Chutes' documented nonce lifetime after the ask;
// then the call the device makes on one of them goes once to /e2e/invoke with the envelope unread and the four headers,
// its frames relayed byte for byte, and settles from the authority's record of the invocation the API named.
func TestComputeChutesTeeAdapterServesThroughTheBroker(t *testing.T) {
	w, api, _ := newTestChutesTeeWorld(t)
	prepared, err := w.broker.prepare(context.Background(), w.terms.request)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.instances) != 2 || prepared.instances[0].InstanceId != "first" || string(prepared.instances[1].E2ePublicKey) != "\x04" ||
		!slices.Equal(prepared.instances[0].Nonces, []string{"same", "second"}) || len(w.operations.grants) != 3 ||
		!prepared.expires.Equal(w.now.Add(60*time.Second)) {
		t.Fatalf("prepared %d instances expiring %s with %d grants", len(prepared.instances), prepared.expires, len(w.operations.grants))
	}
	received := api.requests()
	if len(received) != 1 || received[0].method != http.MethodGet || received[0].host != testChutesTeeHost ||
		received[0].path != "/e2e/instances/chute-test-0001" || len(received[0].body) != 0 {
		t.Fatalf("the API received %d requests", len(received))
	}

	charge, err := w.run(t)
	if err != nil || charge == nil || charge.usage.RequestId != "served" {
		t.Fatalf("the call did not settle: %v", err)
	}
	received = api.requests()
	if len(received) != 2 {
		t.Fatalf("the API received %d requests", len(received))
	}
	invoke := received[1]
	header := invoke.header
	if invoke.method != http.MethodPost || invoke.host != testChutesTeeHost || invoke.path != "/e2e/invoke" ||
		string(invoke.body) != "\xff\x00\x01" || header.Get("Content-Type") != "application/octet-stream" ||
		header.Get("X-Chute-Id") != "chute-test-0001" || header.Get("X-Instance-Id") != "first" ||
		header.Get("X-E2E-Nonce") != "same" || header.Get("X-E2E-Stream") != "true" ||
		header.Get("X-E2E-Path") != "/v1/chat/completions" || header.Get("X-E2EE-Usage-Passthrough") != "" ||
		header.Get("Authorization") != "Bearer "+testChutesTeeApiKey {
		t.Fatalf("the invoke went as %s %s%s with %v", invoke.method, invoke.host, invoke.path, header)
	}
	if !w.operations.finished || w.submitted != w.confirmed {
		t.Fatal("the call's operation did not finish under the dispatch the adapter submitted")
	}
}

// An instance list that is not whole refuses the prepare with nothing granted, and its answer's redirect is not
// followed: an error status, a redirect, JSON that does not read or has data after it, an instance without its id, key
// or nonces, a key that is not base64, no list, too many instances, an answer past its bound, and one that arrives
// after its nonces lapsed.
func TestComputeChutesTeeAdapterRefusesAListThatIsNotWhole(t *testing.T) {
	answers := []func(writer http.ResponseWriter){
		func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusTooManyRequests) },
		func(writer http.ResponseWriter) {
			writer.Header().Set("Location", "https://"+testChutesTeeHost+"/e2e/instances/chute-other")
			writer.WriteHeader(http.StatusFound)
		},
		func(writer http.ResponseWriter) { io.WriteString(writer, `{"instances":`) },
		func(writer http.ResponseWriter) { io.WriteString(writer, `{"instances":[]} {}`) },
		func(writer http.ResponseWriter) {
			io.WriteString(writer, `{"instances":[{"instance_id":"first","e2e_pubkey":"Aw=="}]}`)
		},
		func(writer http.ResponseWriter) {
			io.WriteString(writer, `{"instances":[{"e2e_pubkey":"Aw==","nonces":["same"]}]}`)
		},
		func(writer http.ResponseWriter) {
			io.WriteString(writer, `{"instances":[{"instance_id":"first","e2e_pubkey":"not base64!","nonces":["same"]}]}`)
		},
		func(writer http.ResponseWriter) { io.WriteString(writer, `{"other":[]}`) },
		func(writer http.ResponseWriter) {
			io.WriteString(writer, `{"instances":[`+strings.Repeat(`{"instance_id":"i","e2e_pubkey":"Aw==","nonces":["n"]},`, 256)+
				`{"instance_id":"j","e2e_pubkey":"Aw==","nonces":["n"]}]}`)
		},
		func(writer http.ResponseWriter) {
			io.WriteString(writer, `{"instances":[],"pad":"`+strings.Repeat("x", 1024*1024)+`"}`)
		},
	}
	for i, answer := range answers {
		w, api, _ := newTestChutesTeeWorld(t)
		api.setList(answer)
		prepared, err := w.broker.prepare(context.Background(), w.terms.request)
		if err == nil || prepared.instances != nil || len(w.operations.grants) != 0 {
			t.Fatalf("answer %d: a list that is not whole was granted", i)
		}
		if received := api.requests(); len(received) != 1 {
			t.Fatalf("answer %d: the API received %d requests", i, len(received))
		}
	}

	// a list that arrives after its nonces lapsed, on the adapter's clock, which steps past their lifetime once asked
	w, api, _ := newTestChutesTeeWorld(t)
	asked := 0
	late, err := newComputeChutesTeeAdapter(&computeChutesTeeArgs{
		settings:  testChutesTeeSettings(),
		route:     w.pinned,
		apiKey:    func(ctx context.Context) (string, error) { return testChutesTeeApiKey, nil },
		canInvoke: func(context.Context) bool { return true },
		transport: api.transport(),
		now: func() time.Time {
			asked += 1
			if asked == 1 {
				return w.now
			}
			return w.now.Add(time.Minute)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if keys, _, err := late.instanceKeys(context.Background(), w.pinned, w.now.Add(time.Hour), w.broker.settings.Instances); err == nil || keys != nil {
		t.Fatal("a list that arrived after its nonces lapsed was taken")
	}
	if received := api.requests(); len(received) != 1 {
		t.Fatalf("the API received %d requests", len(received))
	}
}

// The adapter sends nothing for a call it is not bound to: another route, chute, instance or nonce than the dispatch
// names, no envelope, or a deadline already passed; and it asks no list for another route or past its deadline.
func TestComputeChutesTeeAdapterSendsNothingOffItsRoute(t *testing.T) {
	w, api, adapter := newTestChutesTeeWorld(t)
	ctx := context.Background()
	route := adapter.route()
	other := route
	other.invoke.Path = "/e2e/other"
	if _, _, err := adapter.instanceKeys(ctx, other, w.now.Add(time.Hour), w.broker.settings.Instances); err == nil {
		t.Fatal("a list for another route was asked")
	}
	if _, _, err := adapter.instanceKeys(ctx, route, w.now, w.broker.settings.Instances); err == nil {
		t.Fatal("a list past its deadline was asked")
	}
	call := ComputeInvoke{ModelId: route.modelId, InstanceId: "first", E2eNonce: "same", Stream: true, Envelope: []byte{1}}
	dispatch := computeTeeDispatch{route: route, instance: "first", nonceHash: testChutesTeeNonceHash("same")}
	for i, change := range []func(dispatch *computeTeeDispatch, call *ComputeInvoke, until *time.Time){
		func(dispatch *computeTeeDispatch, call *ComputeInvoke, until *time.Time) { dispatch.route = other },
		func(dispatch *computeTeeDispatch, call *ComputeInvoke, until *time.Time) {
			call.ModelId = "chute-other"
		},
		func(dispatch *computeTeeDispatch, call *ComputeInvoke, until *time.Time) { call.InstanceId = "other" },
		func(dispatch *computeTeeDispatch, call *ComputeInvoke, until *time.Time) { call.E2eNonce = "second" },
		func(dispatch *computeTeeDispatch, call *ComputeInvoke, until *time.Time) { call.Envelope = nil },
		func(dispatch *computeTeeDispatch, call *ComputeInvoke, until *time.Time) { *until = w.now },
	} {
		changedDispatch, changedCall, until := dispatch, call, w.now.Add(time.Minute)
		change(&changedDispatch, &changedCall, &until)
		if stream, submitted, err := adapter.invoke(ctx, changedDispatch, until, changedCall); err == nil || stream != nil || submitted != (computeTeeDispatch{}) {
			t.Fatalf("change %d: a call off the adapter's route was sent", i)
		}
	}
	if received := api.requests(); len(received) != 0 {
		t.Fatalf("the API received %d requests", len(received))
	}

	// a status that says Chutes refused the call is a refusal under no dispatch, so the broker still has both holds
	api.setAnswer(func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusTooManyRequests) })
	var refusal *computeTeeRefusal
	if stream, submitted, err := adapter.invoke(ctx, dispatch, w.now.Add(time.Minute), call); !errors.As(err, &refusal) ||
		refusal.status != http.StatusTooManyRequests || stream != nil || submitted != (computeTeeDispatch{}) {
		t.Fatalf("Chutes' refusal read %v", err)
	}

	// once sent, any other answer than a 200 naming one invocation is a failure under the dispatch it went out under,
	// and a redirect is not followed
	for i, answer := range []func(writer http.ResponseWriter){
		func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusBadGateway) },
		func(writer http.ResponseWriter) {
			writer.Header().Set("Location", "https://"+testChutesTeeHost+"/e2e/other")
			writer.WriteHeader(http.StatusTemporaryRedirect)
		},
		func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusOK) },
		func(writer http.ResponseWriter) {
			writer.Header().Add(testChutesTeeInvocationId, "one")
			writer.Header().Add(testChutesTeeInvocationId, "two")
			writer.WriteHeader(http.StatusOK)
		},
	} {
		api.setAnswer(answer)
		before := len(api.requests())
		stream, submitted, err := adapter.invoke(ctx, dispatch, w.now.Add(time.Minute), call)
		if err == nil || stream != nil || submitted != dispatch {
			t.Fatalf("answer %d: a failed invoke was taken", i)
		}
		if received := api.requests(); len(received) != before+1 {
			t.Fatalf("answer %d: the API received %d requests", i, len(received)-before)
		}
	}
}

// The SHA-256 of a nonce's text, as a dispatch names it.
func testChutesTeeNonceHash(nonce string) [sha256.Size]byte {
	return sha256.Sum256([]byte(nonce))
}

// The defaults validate but for how a call's usage is told, which no real call confirms yet, so the adapter does not
// build on them: it takes the counts in the stream, the invocation id header or both. Each bound no adapter could serve
// or measure under is refused, as is an adapter missing a dependency or a whole route.
func TestComputeChutesTeeSettingsValidate(t *testing.T) {
	if DefaultComputeChutesTeeSettings().Validate() == nil {
		t.Fatal("the defaults validated without a confirmed way of telling usage")
	}
	streamed := DefaultComputeChutesTeeSettings()
	streamed.Usage = ComputeChutesUsageStream
	if err := streamed.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := testChutesTeeSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	for i, change := range []func(settings *ComputeChutesTeeSettings){
		func(settings *ComputeChutesTeeSettings) { settings.InstanceListMaxByteCount = 0 },
		func(settings *ComputeChutesTeeSettings) { settings.NonceLifetime = 0 },
		func(settings *ComputeChutesTeeSettings) { settings.InvocationIdMaxByteCount = -1 },
		func(settings *ComputeChutesTeeSettings) { settings.InvocationIdHeader = "Bad Header" },
		func(settings *ComputeChutesTeeSettings) { settings.InvocationIdHeader = "" },
		func(settings *ComputeChutesTeeSettings) { settings.Usage = "header" },
		func(settings *ComputeChutesTeeSettings) { settings.PieceMinByteCount = 0 },
		func(settings *ComputeChutesTeeSettings) { settings.PieceSlackByteCount = 0 },
		func(settings *ComputeChutesTeeSettings) { settings.PieceBytesPerToken = 0 },
		func(settings *ComputeChutesTeeSettings) { settings.RequestFixedByteCount = 0 },
		func(settings *ComputeChutesTeeSettings) { settings.RequestBytesPerToken = math.NaN() },
	} {
		settings := testChutesTeeSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Errorf("change %d validated", i)
		}
	}
	w := newTestTeeRelay(t)
	whole := computeChutesTeeArgs{
		settings:  testChutesTeeSettings(),
		route:     w.pinned,
		apiKey:    func(ctx context.Context) (string, error) { return testChutesTeeApiKey, nil },
		canInvoke: func(context.Context) bool { return true },
		transport: http.DefaultTransport,
		now:       w.operations.now,
	}
	if _, err := newComputeChutesTeeAdapter(&whole); err != nil {
		t.Fatal(err)
	}
	for i, change := range []func(args *computeChutesTeeArgs){
		func(args *computeChutesTeeArgs) { args.settings = DefaultComputeChutesTeeSettings() },
		func(args *computeChutesTeeArgs) { args.apiKey = nil },
		func(args *computeChutesTeeArgs) { args.canInvoke = nil },
		func(args *computeChutesTeeArgs) { args.transport = nil },
		func(args *computeChutesTeeArgs) { args.now = nil },
		func(args *computeChutesTeeArgs) { args.route.modelId = "" },
		func(args *computeChutesTeeArgs) { args.route.invoke.Host = "" },
	} {
		args := whole
		change(&args)
		if adapter, err := newComputeChutesTeeAdapter(&args); err == nil || adapter != nil {
			t.Errorf("an adapter built with change %d", i)
		}
	}
	if _, err := newComputeChutesTeeAdapter(nil); err == nil {
		t.Error("an adapter built from nothing")
	}
}
