//go:build !ios_extension && !sidecar_http

// The free check of a person's own key and the connection it goes over (DESIGN-THIRD-PASS §56.2 to §56.4; R-OWN-7), against
// TLS servers on loopback that answer in each provider's documented form: where the key goes, what is asked, what a
// provider's refusal means and what is left of its words, and the ways an address could lead the key elsewhere.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Answers status with body.
func testProviderKeyAnswer(status int, body string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		_, _ = io.WriteString(writer, body)
	}
}

// Two models as Anthropic lists them, one to a page.
func testProviderKeyAnthropicList(writer http.ResponseWriter, request *http.Request) {
	switch {
	case request.Header.Get("Authorization") != "Bearer "+testProviderKeyCanary:
		testProviderKeyAnswer(http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"},"request_id":"req_1"}`)(writer, request)
	case request.URL.Query().Get("after_id") == "":
		testProviderKeyAnswer(http.StatusOK, `{"data":[{"type":"model","id":"claude-opus-5-5","display_name":"Claude Opus 5.5","max_input_tokens":1000000,"max_tokens":128000,
			"capabilities":{"effort":{"supported":true,"low":{"supported":true},"high":{"supported":true},"max":{"supported":false}},"image_input":{"supported":true}}}],
			"has_more":true,"first_id":"claude-opus-5-5","last_id":"claude-opus-5-5"}`)(writer, request)
	default:
		testProviderKeyAnswer(http.StatusOK, `{"data":[{"type":"model","id":"claude-haiku-5-5","display_name":"Claude Haiku 5.5"}],"has_more":false,"last_id":"claude-haiku-5-5"}`)(writer, request)
	}
}

// A desktop on a test internet.
func newTestProviderKeyOnline(t *testing.T, settings *ProviderKeySettings) (*testProviderKeyNet, *testProviderKeyDevice) {
	t.Helper()
	online := newTestProviderKeyNet(t)
	_, _, desktop, _ := newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{net: online, settings: settings})
	return online, desktop
}

// Each provider's key goes to its own host alone, in the header its reference names, on requests that ask for the key's
// page and the list of models and for nothing else.
func TestProviderKeyCheckAsksEachProvider(t *testing.T) {
	for _, test := range []struct {
		provider string
		host     string
		key      string
		handler  http.HandlerFunc
		// each request: its path and query
		requests []string
		header   map[string]string
		models   []string
	}{
		{
			provider: ProviderKeyAnthropic, host: testProviderKeyAnthropicHost, key: testProviderKeyCanary, handler: testProviderKeyAnthropicList,
			requests: []string{"/v1/models?limit=1000", "/v1/models?limit=1000&after_id=claude-opus-5-5"},
			header:   map[string]string{"Authorization": "Bearer " + testProviderKeyCanary, "Anthropic-Version": "2026-10-21"},
			models:   []string{"claude-opus-5-5", "claude-haiku-5-5"},
		},
		{
			provider: ProviderKeyOpenAi, host: testProviderKeyOpenAiHost, key: testProviderKeyCanaryWork,
			handler:  testProviderKeyAnswer(http.StatusOK, `{"object":"list","data":[{"id":"gpt-6.1-terra","object":"model","created":1,"owned_by":"openai"}]}`),
			requests: []string{"/v1/models?"},
			header:   map[string]string{"Authorization": "Bearer " + testProviderKeyCanaryWork},
			models:   []string{"gpt-6.1-terra"},
		},
		{
			provider: ProviderKeyGemini, host: testProviderKeyGeminiHost, key: testProviderKeyCanaryWork,
			handler: func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Query().Get("pageToken") == "" {
					testProviderKeyAnswer(http.StatusOK, `{"models":[{"name":"models/gemini-4-carbon","displayName":"Gemini 4 Carbon","inputTokenLimit":1048576,"outputTokenLimit":65536,"supportedGenerationMethods":["generateContent"]}],"nextPageToken":"a b"}`)(writer, request)
					return
				}
				testProviderKeyAnswer(http.StatusOK, `{"models":[{"name":"models/embedding-9","supportedGenerationMethods":["embedContent"]}]}`)(writer, request)
			},
			requests: []string{"/v1beta/models?pageSize=1000", "/v1beta/models?pageSize=1000&pageToken=a+b"},
			header:   map[string]string{"X-Goog-Api-Key": testProviderKeyCanaryWork, "Authorization": ""},
			models:   []string{"gemini-4-carbon", "embedding-9"},
		},
		{
			provider: ProviderKeyXai, host: testProviderKeyXaiHost, key: testProviderKeyCanaryWork,
			handler:  testProviderKeyAnswer(http.StatusOK, `{"object":"list","data":[{"id":"grok-5","context_length":256000}]}`),
			requests: []string{"/v1/models?"},
			header:   map[string]string{"Authorization": "Bearer " + testProviderKeyCanaryWork},
			models:   []string{"grok-5"},
		},
		{
			provider: ProviderKeyOpenRouter, host: testProviderKeyOpenRouterHost, key: testProviderKeyCanaryWork,
			handler: func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/api/v1/key" {
					testProviderKeyAnswer(http.StatusOK, `{"data":{"label":"sk-or-v1-abc...123","limit":null,"usage":0}}`)(writer, request)
					return
				}
				testProviderKeyAnswer(http.StatusOK, `{"data":[{"id":"moonshotai/kimi-k3","name":"Kimi K3","context_length":262144,"supported_parameters":["tools"]}]}`)(writer, request)
			},
			requests: []string{"/api/v1/key?", "/api/v1/models?"},
			header:   map[string]string{"Authorization": "Bearer " + testProviderKeyCanaryWork},
			models:   []string{"moonshotai/kimi-k3"},
		},
	} {
		t.Log(test.provider)
		online, desktop := newTestProviderKeyOnline(t, nil)
		online.serve(test.host, test.handler)
		checked, err := desktop.keys.CheckTyped(t.Context(), &ProviderKeySaveArgs{Confirmed: true, Provider: test.provider, Key: []byte(test.key)})
		if err != nil || checked.Check != ProviderKeyCheckPassed {
			t.Fatalf("the check: %+v %v", checked, err)
		}
		asked := []string{}
		for _, request := range online.requests(test.host) {
			asked = append(asked, request.Path+"?"+request.Query)
			if request.Method != http.MethodGet || request.Host != test.host || len(request.Body) != 0 {
				t.Errorf("%s %s to %s with %d bytes", request.Method, request.Path, request.Host, len(request.Body))
			}
			for name, want := range test.header {
				if got := request.Header.Get(name); got != want {
					t.Errorf("%s: %s is %q", request.Path, name, got)
				}
			}
			if strings.Contains(request.Path+request.Query, test.key) {
				t.Errorf("the key is in the URL")
			}
		}
		if !slices.Equal(asked, test.requests) {
			t.Errorf("asked %q", asked)
		}
		models := []string{}
		for _, model := range checked.Models {
			models = append(models, model.Id)
		}
		if !slices.Equal(models, test.models) {
			t.Errorf("the models: %q", models)
		}
		// nothing was saved, and the key is out of the matcher
		if entries, err := desktop.keys.List(t.Context()); err != nil || len(entries) != 0 {
			t.Errorf("a check saved %v: %v", entries, err)
		}
		if held, _ := desktop.keys.CustodyCredentials(t.Context()); len(held) != 0 {
			t.Errorf("a checked key is still held")
		}
	}
}

// A workspace goes along with every request of a key that needs one, and a key that names none is told so.
func TestProviderKeyCheckNamesTheWorkspace(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve(testProviderKeyAnthropicHost, func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("anthropic-workspace-id") != "wrkspc_01Test" {
			testProviderKeyAnswer(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"This API key is not scoped to a workspace, so this request must include the anthropic-workspace-id header"}}`)(writer, request)
			return
		}
		testProviderKeyAnthropicList(writer, request)
	})
	args := testProviderKeySave(testProviderKeyCanary)
	judged := (*ProviderKeyError)(nil)
	if _, err := desktop.keys.CheckTyped(t.Context(), args); !errors.As(err, &judged) || judged.Fault != ProviderKeyFaultWorkspace {
		t.Errorf("without a workspace: %v", err)
	}
	args.Workspace = "wrkspc_01Test"
	if checked, err := desktop.keys.CheckTyped(t.Context(), args); err != nil || len(checked.Models) != 2 {
		t.Errorf("with it: %v %v", checked, err)
	}
}

// An address that answers its list to anyone proves nothing about the key, and one with no list can still be saved.
func TestProviderKeyCheckOfAnAddress(t *testing.T) {
	list := testProviderKeyAnswer(http.StatusOK, `{"object":"list","data":[{"id":"open-large"},{"id":"two words"},{"id":""}]}`)
	for name, test := range map[string]struct {
		handler http.HandlerFunc
		check   ProviderKeyCheckState
		fault   ProviderKeyFault
		models  int
		// the Authorization of each request
		sent []string
	}{
		"it judges the key": {
			handler: func(writer http.ResponseWriter, request *http.Request) {
				if request.Header.Get("Authorization") == "" {
					testProviderKeyAnswer(http.StatusUnauthorized, `{"error":"no key"}`)(writer, request)
					return
				}
				list(writer, request)
			},
			check: ProviderKeyCheckPassed, models: 1, sent: []string{"Bearer " + testProviderKeyCanaryWork, ""},
		},
		"it answers anyone":     {handler: list, check: ProviderKeyCheckOpen, models: 1, sent: []string{"Bearer " + testProviderKeyCanaryWork, ""}},
		"it has no list":        {handler: testProviderKeyAnswer(http.StatusNotFound, "not found"), check: ProviderKeyCheckUnchecked, sent: []string{"Bearer " + testProviderKeyCanaryWork}},
		"it refuses the key":    {handler: testProviderKeyAnswer(http.StatusUnauthorized, `{"error":{"message":"no"}}`), fault: ProviderKeyFaultRefused, sent: []string{"Bearer " + testProviderKeyCanaryWork}},
		"it answers a web page": {handler: testProviderKeyAnswer(http.StatusOK, "<html>"), sent: []string{"Bearer " + testProviderKeyCanaryWork}},
	} {
		t.Log(name)
		online, desktop := newTestProviderKeyOnline(t, nil)
		online.serve("models.acme-hosting.example.com", test.handler)
		checked, err := desktop.keys.CheckTyped(t.Context(), testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com:8443/v1", testProviderKeyCanaryWork))
		judged := (*ProviderKeyError)(nil)
		switch {
		case test.check != "":
			if err != nil || checked.Check != test.check || len(checked.Models) != test.models {
				t.Errorf("the check: %+v %v", checked, err)
			}
		case test.fault != "":
			if !errors.As(err, &judged) || judged.Fault != test.fault {
				t.Errorf("the refusal: %v", err)
			}
		default:
			if !errors.Is(err, ErrProviderKeyUnreachable) {
				t.Errorf("an answer that is no list: %+v %v", checked, err)
			}
		}
		sent := []string{}
		for _, request := range online.requests("models.acme-hosting.example.com") {
			sent = append(sent, request.Header.Get("Authorization"))
			if request.Path != "/v1/models" || request.Host != "models.acme-hosting.example.com:8443" {
				t.Errorf("asked %s at %s", request.Path, request.Host)
			}
		}
		if !slices.Equal(sent, test.sent) {
			t.Errorf("the keys sent: %q", sent)
		}
	}
}

// A redirect is an answer and never followed, so a service can't send the key, or the request, on to another host.
func TestProviderKeyFollowsNoRedirect(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve("elsewhere.acme-hosting.example.com", testProviderKeyAnswer(http.StatusOK, `{"data":[]}`))
	for _, status := range []int{301, 302, 303, 307, 308} {
		online.serve("models.acme-hosting.example.com", func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, "https://elsewhere.acme-hosting.example.com/v1/models", status)
		})
		_, err := desktop.keys.CheckTyped(t.Context(), testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1", testProviderKeyCanaryWork))
		judged := (*ProviderKeyError)(nil)
		if !errors.As(err, &judged) || judged.Status != status || judged.Fault != ProviderKeyFaultServer {
			t.Errorf("a %d: %v", status, err)
		}
	}
	if requests := online.requests("elsewhere.acme-hosting.example.com"); len(requests) != 0 {
		t.Errorf("the other host took %d requests", len(requests))
	}
	if dialed := online.dialed(); slices.Contains(dialed, "elsewhere.acme-hosting.example.com") {
		t.Errorf("dialed %q", dialed)
	}
}

// A name is looked up and judged for every request: one that answers a private address, alone or beside a public one, at
// once or only the second time, is never dialed for that request.
func TestProviderKeyNameThatTurnsPrivate(t *testing.T) {
	public, private := testProviderKeyPublicAddr, netip.MustParseAddr("192.168.1.1")
	mapped := netip.MustParseAddr("::ffff:169.254.169.254")
	for name, test := range map[string]struct {
		answers [][]netip.Addr
		dials   int
	}{
		"private from the start":  {answers: [][]netip.Addr{{private}}},
		"private beside public":   {answers: [][]netip.Addr{{public, private}}},
		"hidden in IPv6":          {answers: [][]netip.Addr{{mapped}}},
		"private the second time": {answers: [][]netip.Addr{{public}, {private}}, dials: 1},
		"no address":              {answers: [][]netip.Addr{{}}},
	} {
		t.Log(name)
		online, desktop := newTestProviderKeyOnline(t, nil)
		// the check asks twice: with the key, and once without
		online.serve("models.acme-hosting.example.com", testProviderKeyAnswer(http.StatusOK, `{"data":[]}`))
		online.answer("models.acme-hosting.example.com", test.answers...)
		client := desktop.keys.client(&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.acme-hosting.example.com"}, nil)
		var err error
		for range test.answers {
			var response *http.Response
			if response, err = client.send(t.Context(), &providerKeyRequest{method: http.MethodGet, path: "/models", key: []byte(testProviderKeyCanaryWork)}); err == nil {
				response.Body.Close()
			}
		}
		refusal := (*ProviderKeyAddressError)(nil)
		if !errors.As(err, &refusal) || refusal.Code != ProviderKeyAddressCodePrivate {
			t.Errorf("the last request: %v", err)
		}
		if dialed := online.dialed(); len(dialed) != test.dials || len(online.requests("models.acme-hosting.example.com")) != test.dials {
			t.Errorf("dialed %q", dialed)
		}
	}
}

// The provider is who its certificate says it is, under the platform's authorities alone, and the key isn't sent before
// that is known.
func TestProviderKeyNeedsTheProvidersCertificate(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	stranger, strangerKey := testProviderKeyAuthority(t)
	answer := testProviderKeyAnswer(http.StatusOK, `{"data":[]}`)
	online.serveAs(testProviderKeyOpenAiHost, "elsewhere.acme-hosting.example.com", online.ca, online.caKey, answer)
	online.serveAs(testProviderKeyXaiHost, testProviderKeyXaiHost, stranger, strangerKey, answer)
	for provider, host := range map[string]string{ProviderKeyOpenAi: testProviderKeyOpenAiHost, ProviderKeyXai: testProviderKeyXaiHost} {
		_, err := desktop.keys.CheckTyped(t.Context(), &ProviderKeySaveArgs{Confirmed: true, Provider: provider, Key: []byte(testProviderKeyCanaryWork)})
		if !errors.Is(err, ErrProviderKeyUnreachable) {
			t.Errorf("%s: %v", host, err)
		}
		if requests := online.requests(host); len(requests) != 0 {
			t.Errorf("%s took %d requests", host, len(requests))
		}
	}
	// no proxy the device names is ever asked
	client := desktop.keys.client(&ProviderKeySource{Provider: ProviderKeyOpenAi}, nil)
	if transport := client.transport(nil, nil); transport.Proxy != nil || !transport.DisableKeepAlives || transport.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("the transport: %+v", transport)
	}
}

// Where the provider or the exit can't be reached, nothing is known about the key: the check says so without a word of
// the dialer's, and within its time.
func TestProviderKeyCheckThatReachesNobody(t *testing.T) {
	settings := DefaultProviderKeySettings()
	settings.CheckTimeout = 50 * time.Millisecond
	online := newTestProviderKeyNet(t)
	world, member, _, _ := newTestProviderKeyWorld(t, nil)
	desktop := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}, net: online, settings: settings})
	desktop.keys.clock = RealClock{}
	args := &ProviderKeySaveArgs{Confirmed: true, Provider: ProviderKeyOpenAi, Key: []byte(testProviderKeyCanaryWork)}

	if _, err := desktop.keys.CheckTyped(t.Context(), args); !errors.Is(err, ErrProviderKeyUnreachable) {
		t.Errorf("a name with no address: %v", err)
	}
	online.openErr = errors.New("dial 192.0.2.7: refused")
	if _, err := desktop.keys.CheckTyped(t.Context(), args); !errors.Is(err, ErrProviderKeyUnreachable) || strings.Contains(err.Error(), "192.0.2.7") {
		t.Errorf("no exit: %v", err)
	}
	online.openErr = nil

	release := make(chan struct{})
	online.serve(testProviderKeyOpenAiHost, func(writer http.ResponseWriter, request *http.Request) {
		select {
		case <-request.Context().Done():
		case <-release:
		}
	})
	if _, err := desktop.keys.CheckTyped(t.Context(), args); !errors.Is(err, ErrProviderKeyUnreachable) {
		t.Errorf("a provider that never answers: %v", err)
	}
	close(release)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := desktop.keys.CheckTyped(ended, args); !errors.Is(err, context.Canceled) {
		t.Errorf("a check the person ended: %v", err)
	}
}

// What nobody may check is never sent: no request leaves for a key that looks like another provider's, an address
// refused, or an act nobody confirmed.
func TestProviderKeyCheckSendsNothingRefused(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve(testProviderKeyOpenAiHost, testProviderKeyAnswer(http.StatusOK, `{"data":[]}`))
	online.serve("models.acme-hosting.example.com", testProviderKeyAnswer(http.StatusOK, `{"data":[]}`))
	unconfirmed := testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com", testProviderKeyCanaryWork)
	unconfirmed.Confirmed = false
	for _, args := range []*ProviderKeySaveArgs{
		unconfirmed,
		{Confirmed: true, Provider: ProviderKeyOpenAi, Key: []byte(testProviderKeyCanary)},
		testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com", testProviderKeyCanary),
		testProviderKeySaveAddress("work", "https://192.168.1.1", testProviderKeyCanaryWork),
	} {
		if _, err := desktop.keys.CheckTyped(t.Context(), args); err == nil {
			t.Errorf("%s at %q was checked", args.Provider, args.Address)
		}
	}
	if dialed := online.dialed(); len(dialed) != 0 {
		t.Errorf("dialed %q", dialed)
	}
}

// A saved key checked again is refused on every device where the provider says so, and left as it is where the provider
// can't be reached.
func TestProviderKeyCheckedAgain(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	served := online.serve(testProviderKeyAnthropicHost, testProviderKeyAnthropicList)
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	if checked, err := desktop.keys.CheckSaved(t.Context(), entry.RepoId); err != nil || len(checked.Models) != 2 {
		t.Fatalf("the check: %v %v", checked, err)
	}
	state := func() ProviderKeyState {
		entry, err := desktop.keys.Get(t.Context(), "anthropickey")
		if err != nil {
			t.Fatal(err)
		}
		return entry.State
	}
	online.answer(testProviderKeyAnthropicHost, []netip.Addr{netip.MustParseAddr("10.0.0.1")})
	if _, err := desktop.keys.CheckSaved(t.Context(), entry.RepoId); err == nil || state() != ProviderKeyStateActive {
		t.Errorf("a provider that isn't reached: %v, %s", err, state())
	}
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnswer(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"busy"}}`))
	if _, err := desktop.keys.CheckSaved(t.Context(), entry.RepoId); err == nil || state() != ProviderKeyStateActive {
		t.Errorf("a provider that fails: %v, %s", err, state())
	}
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnswer(http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error","message":"invalid"}}`))
	if _, err := desktop.keys.CheckSaved(t.Context(), entry.RepoId); !errors.Is(err, ErrProviderKeyRefused) || state() != ProviderKeyStateRefused {
		t.Errorf("a provider that refuses it: %v, %s", err, state())
	}
	// the person fixed it at the provider: the same key passes again
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnthropicList)
	if _, err := desktop.keys.CheckSaved(t.Context(), entry.RepoId); err != nil || state() != ProviderKeyStateActive {
		t.Errorf("a key that works again: %v, %s", err, state())
	}
	if len(served.requests) == 0 || !slices.Equal(slices.Compact(slices.Clone(online.slugs)), []string{"anthropickey"}) {
		t.Errorf("the exits were asked for %q", online.slugs)
	}
}

// What an answer means, by the statuses and codes each provider documents.
func TestProviderKeyAnswersJudged(t *testing.T) {
	for _, test := range []struct {
		provider string
		status   int
		body     string
		want     ProviderKeyFault
	}{
		{provider: ProviderKeyAnthropic, status: 401, body: `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`, want: ProviderKeyFaultRefused},
		{provider: ProviderKeyAnthropic, status: 402, body: `{"type":"error","error":{"type":"billing_error","message":"m"}}`, want: ProviderKeyFaultLimit},
		{provider: ProviderKeyAnthropic, status: 403, body: `{"type":"error","error":{"type":"permission_error","message":"m"}}`, want: ProviderKeyFaultModel},
		{provider: ProviderKeyAnthropic, status: 404, body: `{"type":"error","error":{"type":"not_found_error","message":"model: x"}}`, want: ProviderKeyFaultModel},
		{provider: ProviderKeyAnthropic, status: 429, body: `{"type":"error","error":{"type":"rate_limit_error","message":"m"}}`, want: ProviderKeyFaultBusy},
		{provider: ProviderKeyAnthropic, status: 429, body: `{"type":"error","error":{"type":"rate_limit_error","message":"m","details":{"error_code":"enforced_spend_limit_reached"}}}`, want: ProviderKeyFaultLimit},
		{provider: ProviderKeyAnthropic, status: 400, body: `{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens: required"}}`, want: ProviderKeyFaultRequest},
		{provider: ProviderKeyAnthropic, status: 413, body: `{"type":"error","error":{"type":"request_too_large","message":"m"}}`, want: ProviderKeyFaultRequest},
		{provider: ProviderKeyAnthropic, status: 529, body: `{"type":"error","error":{"type":"overloaded_error","message":"m"}}`, want: ProviderKeyFaultServer},
		{provider: ProviderKeyAnthropic, status: 200, body: `{"type":"error","error":{"type":"overloaded_error","message":"m"}}`, want: ProviderKeyFaultServer},
		{provider: ProviderKeyOpenAi, status: 401, body: `{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}`, want: ProviderKeyFaultRefused},
		{provider: ProviderKeyOpenAi, status: 429, body: `{"error":{"message":"m","type":"insufficient_quota","param":null,"code":"credit_balance_exhausted"}}`, want: ProviderKeyFaultLimit},
		{provider: ProviderKeyOpenAi, status: 429, body: `{"error":{"message":"m","type":"insufficient_quota","code":"project_spend_limit_exceeded"}}`, want: ProviderKeyFaultLimit},
		{provider: ProviderKeyOpenAi, status: 429, body: `{"error":{"message":"m","type":"requests","code":"rate_limit_exceeded"}}`, want: ProviderKeyFaultBusy},
		{provider: ProviderKeyOpenAi, status: 404, body: `{"error":{"message":"m","code":"model_not_found"}}`, want: ProviderKeyFaultModel},
		{provider: ProviderKeyOpenAi, status: 403, body: `{"error":{"message":"Country, region, or territory not supported"}}`, want: ProviderKeyFaultRegion},
		{provider: ProviderKeyOpenAi, status: 400, body: `{"error":{"message":"m","code":"context_length_exceeded"}}`, want: ProviderKeyFaultRequest},
		{provider: ProviderKeyGemini, status: 400, body: `[{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT","details":[{"@type":"x","reason":"API_KEY_INVALID"}]}}]`, want: ProviderKeyFaultRefused},
		{provider: ProviderKeyGemini, status: 400, body: `{"error":{"code":400,"message":"API key not valid.","status":"INVALID_ARGUMENT"}}`, want: ProviderKeyFaultRefused},
		{provider: ProviderKeyGemini, status: 401, body: `{"error":{"code":"authentication","message":"m"}}`, want: ProviderKeyFaultRefused},
		{provider: ProviderKeyGemini, status: 429, body: `{"error":{"code":"quota_exceeded","message":"m"}}`, want: ProviderKeyFaultLimit},
		{provider: ProviderKeyGemini, status: 429, body: `{"error":{"code":"rate_limit_exceeded","message":"m"}}`, want: ProviderKeyFaultBusy},
		{provider: ProviderKeyXai, status: 400, body: `{"code":"Client specified an invalid argument","error":"Incorrect API key provided: xa***yz. You can obtain an API key"}`, want: ProviderKeyFaultRefused},
		{provider: ProviderKeyXai, status: 403, body: `{"code":"m","error":"m"}`, want: ProviderKeyFaultModel},
		{provider: ProviderKeyOpenRouter, status: 402, body: `{"error":{"code":402,"message":"Insufficient credits"}}`, want: ProviderKeyFaultLimit},
		{provider: ProviderKeyOpenRouter, status: 200, body: `{"error":{"code":429,"message":"m"}}`, want: ProviderKeyFaultBusy},
		{provider: ProviderKeyOpenRouter, status: 200, body: `{"error":{"code":502,"message":"m"}}`, want: ProviderKeyFaultServer},
		{provider: ProviderKeyOpenRouter, status: 408, body: `{"error":{"code":408,"message":"m"}}`, want: ProviderKeyFaultServer},
		{provider: ProviderKeyCustom, status: 400, body: `{"error":{"message":"this API key is fine, the body isn't"}}`, want: ProviderKeyFaultRequest},
		{provider: ProviderKeyCustom, status: 500, body: `<html>`, want: ProviderKeyFaultServer},
		{provider: ProviderKeyCustom, status: 302, body: ``, want: ProviderKeyFaultServer},
		{provider: ProviderKeyCustom, status: 200, body: `{"id":"x","choices":[]}`, want: ""},
	} {
		header := http.Header{"Retry-After": []string{"7"}}
		judged := judgeProviderKeyAnswer(test.provider, test.status, header, []byte(test.body), []byte(testProviderKeyCanary))
		if judged == nil {
			if test.want != "" {
				t.Errorf("%s %d %s: no error", test.provider, test.status, test.body)
			}
			continue
		}
		if judged.Fault != test.want {
			t.Errorf("%s %d %s: %s, not %s", test.provider, test.status, test.body, judged.Fault, test.want)
		}
		if errors.Is(judged, ErrProviderKeyRefused) != (test.want == ProviderKeyFaultRefused) {
			t.Errorf("%s: wraps the wrong error", judged)
		}
		if judged.Fault == ProviderKeyFaultBusy && judged.RetryAfter != 7*time.Second {
			t.Errorf("%s: waits %s", judged, judged.RetryAfter)
		}
	}
	for text, want := range map[string]time.Duration{"": 0, "-1": 0, "Wed, 23 Dec 2026 07:28:00 GMT": 0, "0": 0, "120": 2 * time.Minute} {
		if got := providerKeyRetryAfter(http.Header{"Retry-After": []string{text}}); got != want {
			t.Errorf("Retry-After %q is %s", text, got)
		}
	}
}

// A provider's words may repeat the key, whole or shortened. Whatever way it does, nothing of it is left, and the rest
// of the sentence is.
func TestProviderKeyErrorTextHoldsNoKey(t *testing.T) {
	key := testProviderKeyCanary
	for text, want := range map[string]string{
		"Incorrect API key provided: " + key + ". You can find your API key at https://keys.example/account/api-keys.": "Incorrect API key provided: [removed] You can find your API key at https://keys.example/account/api-keys.",
		"Incorrect API key provided: sk-ant-a***************************************WXYZ.":                             "Incorrect API key provided: [removed]",
		"wrong key sk-ant...WXYZ":                      "wrong key [removed]",
		"wrong key sk-ant…WXYZ":                        "wrong key [removed]",
		"the key ending in WXYZ":                       "the key ending in [removed]",
		"the key ending in (WXYZ)":                     "the key ending in [removed]",
		"the key beginning sk-a":                       "the key beginning [removed]",
		`{"key":"` + key + `"}`:                        "[removed]",
		"Authorization:Bearer " + key[4:30] + " is no": "Authorization:Bearer [removed] is no",
		"own-key-01gh is unknown":                      "[removed] is unknown",
		"max_tokens is\r\nrequired\x00":                "max_tokens is required",
		"":                                             "",
		strings.Repeat("word ", 200):                   strings.TrimSpace(strings.Repeat("word ", 60)),
	} {
		got := providerKeyErrorText(text, []byte(key))
		if got != want {
			t.Errorf("%q became %q", text, got)
		}
		if testProviderKeyShows(got, key) || strings.Contains(got, "WXYZ") {
			t.Errorf("%q still shows the key", got)
		}
	}
	// and so through the whole way of a check, in a body that also quotes what isn't the message
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnswer(http.StatusUnauthorized, fmt.Sprintf(`{"error":{"type":"authentication_error","message":"no such key: %s***%s","metadata":{"sent":"%s"}}}`, key[:9], key[len(key)-4:], key)))
	_, err := desktop.keys.CheckTyped(t.Context(), testProviderKeySave(key))
	answered := (*ProviderKeyError)(nil)
	if !errors.As(err, &answered) || answered.Text.Shown() != "no such key: [removed]" {
		t.Errorf("the check's error: %+v", answered)
	}
}

// Each provider's list read into one form: what a list doesn't say stays unknown, and no price is made up.
func TestProviderKeyListsRead(t *testing.T) {
	settings := DefaultProviderKeySettings()
	read := func(provider string, body string) []*ProviderKeyListed {
		t.Helper()
		page, err := parseProviderKeyList(provider, []byte(body), "2026-12-23", settings)
		if err != nil {
			t.Fatal(err)
		}
		return page.models
	}
	anthropic := read(ProviderKeyAnthropic, `{"data":[{"id":"claude-next-9","display_name":"Claude Next 9","max_input_tokens":1000000,"max_tokens":128000,
		"capabilities":{"effort":{"supported":true,"max":{"supported":true},"low":{"supported":true},"xhigh":{"supported":false}},"image_input":{"supported":true},"thinking":{"supported":true,"types":{"adaptive":{"supported":true},"enabled":{"supported":false}}}}}]}`)[0]
	if anthropic.Title != "Claude Next 9" || anthropic.Window != 1_000_000 || anthropic.MaxOutput != 128_000 || !anthropic.Images || !anthropic.Adaptive ||
		!slices.Equal(anthropic.Efforts, []InferEffort{InferEffortLow, InferEffortMax}) || anthropic.Price != nil {
		t.Errorf("Anthropic's: %+v", anthropic)
	}
	openAi := read(ProviderKeyOpenAi, `{"data":[{"id":"gpt-next"}]}`)[0]
	if openAi.Window != 0 || openAi.Price != nil || openAi.Fit != ProviderKeyFitUnknown {
		t.Errorf("OpenAI's: %+v", openAi)
	}
	gemini := read(ProviderKeyGemini, `{"models":[{"name":"models/embedding-9","supportedGenerationMethods":["embedContent"]},{"name":"models/gemini-next","supportedGenerationMethods":["generateContent"]}]}`)
	if gemini[0].Fit != ProviderKeyFitNo || gemini[1].Fit != ProviderKeyFitUnknown || gemini[1].Id != "gemini-next" || gemini[1].Price != nil {
		t.Errorf("Google's: %+v %+v", gemini[0], gemini[1])
	}

	xai := read(ProviderKeyXai, `{"data":[
		{"id":"grok-5","context_length":256000,"prompt_text_token_price":20000,"cached_prompt_text_token_price":5000,"completion_text_token_price":100000,
		 "prompt_text_token_price_long_context":40000,"cached_prompt_text_token_price_long_context":0,"completion_text_token_price_long_context":200000,"long_context_threshold":128000,
		 "capabilities":{"reasoning_effort":["high","none","low"],"default_reasoning_effort":"low"}},
		{"id":"grok-imagine-image","image_price":7},
		{"id":"grok-free","prompt_text_token_price":0,"cached_prompt_text_token_price":0,"completion_text_token_price":0}]}`)
	if price := xai[0].Price; price == nil || price.InputNanoUsdPerMillion != 2_000_000_000 || price.CacheReadNanoUsdPerMillion != 500_000_000 || price.OutputNanoUsdPerMillion != 10_000_000_000 ||
		price.Above == nil || price.Above.Tokens != 127_999 || price.Above.InputNanoUsdPerMillion != 4_000_000_000 || price.Above.CacheReadNanoUsdPerMillion != 500_000_000 ||
		price.Above.OutputNanoUsdPerMillion != 20_000_000_000 || price.check() != nil {
		t.Errorf("xAI's price: %+v", xai[0].Price)
	}
	if !slices.Equal(xai[0].Efforts, []InferEffort{InferEffortOff, InferEffortLow, InferEffortHigh}) {
		t.Errorf("xAI's efforts: %v", xai[0].Efforts)
	}
	if xai[1].Price != nil || xai[2].Price != nil {
		t.Errorf("a price from nothing: %+v %+v", xai[1].Price, xai[2].Price)
	}

	openRouter := read(ProviderKeyOpenRouter, `{"data":[
		{"id":"a/priced","name":"Priced","context_length":262144,"architecture":{"input_modalities":["text","image"],"output_modalities":["text"]},"top_provider":{"max_completion_tokens":32768},
		 "supported_parameters":["tools","reasoning"],"pricing":{"prompt":"0.0000006","completion":"0.0000025","input_cache_read":"0.00000015","request":"0"}},
		{"id":"a/varies","supported_parameters":["tools"],"pricing":{"prompt":"-1","completion":"-1"}},
		{"id":"a/free:free","supported_parameters":["tools"],"pricing":{"prompt":"0","completion":"0"}},
		{"id":"a/by-request","supported_parameters":["tools"],"pricing":{"prompt":"0.000001","completion":"0.000001","request":"0.01"}},
		{"id":"a/longer","supported_parameters":["tools"],"pricing":{"prompt":"0.000002","completion":"0.000012","overrides":[
			{"min_prompt_tokens":200000,"prompt":"0.000004","completion":"0.000018"},{"utc_start":"0800","utc_end":"1600","prompt":"0.000003"}]}},
		{"id":"a/plain","supported_parameters":[]}]}`)
	if priced := openRouter[0]; priced.Fit != ProviderKeyFitYes || !priced.Images || priced.Price == nil || priced.Price.InputNanoUsdPerMillion != 600_000_000 ||
		priced.Price.OutputNanoUsdPerMillion != 2_500_000_000 || priced.Price.CacheReadNanoUsdPerMillion != 150_000_000 || priced.Price.CacheWriteNanoUsdPerMillion != 600_000_000 || priced.Price.Above != nil {
		t.Errorf("OpenRouter's: %+v %+v", priced, priced.Price)
	}
	if openRouter[1].Price != nil || openRouter[3].Price != nil || openRouter[5].Price != nil || openRouter[5].Fit != ProviderKeyFitNo {
		t.Errorf("a price from nothing: %+v %+v %+v", openRouter[1].Price, openRouter[3].Price, openRouter[5].Price)
	}
	if free := openRouter[2].Price; free == nil || free.InputNanoUsdPerMillion != 0 {
		t.Errorf("a free model's price: %+v", free)
	}
	// a price of some hours counts at all of them where it is the higher, and the longer prompt's never below it
	if longer := openRouter[4].Price; longer == nil || longer.InputNanoUsdPerMillion != 3_000_000_000 || longer.Above == nil || longer.Above.Tokens != 199_999 ||
		longer.Above.InputNanoUsdPerMillion != 4_000_000_000 || longer.Above.OutputNanoUsdPerMillion != 18_000_000_000 {
		t.Errorf("OpenRouter's second prices: %+v", longer)
	}

	for _, body := range []string{``, `[]`, `{}`, `{"data":{}}`, `{"error":"x"}`, `<html>`} {
		if page, err := parseProviderKeyList(ProviderKeyCustom, []byte(body), "2026-12-23", settings); !errors.Is(err, ErrProviderKeyUnreachable) {
			t.Errorf("%q is read as a list: %+v %v", body, page, err)
		}
	}
	settings.CheckModelMaxCount = 2
	if models := read(ProviderKeyCustom, `{"data":[{"id":"a"},{"id":"b"},{"id":"c"}]}`); len(models) != 2 {
		t.Errorf("%d models past the bound", len(models))
	}
	for text, want := range map[string]int64{"0.0000000001": 100_000, "1e-6": -1, "0x1": -1, "1/3": -1, "": -1, "-0.1": -1, "2": -1, "0.0000000000000001": 1} {
		if got, ok := providerKeyDollarsPerToken(text); ok != (want != -1) || ok && got != want {
			t.Errorf("%q is %d, %v", text, got, ok)
		}
	}
}
