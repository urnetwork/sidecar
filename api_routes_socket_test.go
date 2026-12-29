//go:build !sidecar_http && !js

// The /socket/* routes present a sockets service token from the exchange (QD-1029), never the client token: the
// exchange's request, the token kept for the client under ServiceTokenCacheTimeout and its expires_in and renewed on
// that schedule, a new client's exchange, and a 401 that drops the token and sends the call once more on a new one.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// A sockets service answering every list with no names and recording each bearer it is given; status answers the
// nth call, from 1, when it is set.
type testSocketsListService struct {
	stateLock sync.Mutex
	bearers   []string
	status    func(n int) int
}

func (self *testSocketsListService) RoundTrip(request *http.Request) (*http.Response, error) {
	n := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.bearers = append(self.bearers, request.Header.Get("Authorization"))
		return len(self.bearers)
	}()
	if self.status != nil {
		if status := self.status(n); status != 200 {
			return syntheticResponse(request, status, `{}`, nil), nil
		}
	}
	return syntheticResponse(request, 200, `{"names":[]}`, nil), nil
}

func (self *testSocketsListService) presented() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.bearers...)
}

// The first call exchanges the client token for a sockets token, resource SocketsUrl and no scope, with the ClientKey's
// proof, and presents it, never the client token; later calls present the kept token until ServiceTokenCacheTimeout,
// when the next call exchanges again: the exchange's schedule.
func TestSocketRoutesPresentASocketsServiceToken(t *testing.T) {
	service := &testSocketsListService{}
	api, exchange := newTestSocketsApi(t, service)
	ctx := context.Background()
	for range 2 {
		if _, err := api.SocketList(ctx, ""); err != nil {
			t.Fatal(err)
		}
	}
	forms := exchange.exchangeForms()
	if len(forms) != 1 {
		t.Fatalf("%d exchanges for two calls", len(forms))
	}
	form := forms[0]
	if form.Get("resource") != "https://sockets.example" || form.Get("scope") != "" || form.Get("subject_token") != testByJwt ||
		form.Get("grant_type") != sidecarExchangeGrantType || form.Get("subject_token_type") != sidecarExchangeSubjectTokenType {
		t.Errorf("the exchange's form %v", form)
	}
	presented := service.presented()
	if len(presented) != 2 || presented[0] != "Bearer "+testSocketsToken(1) || presented[1] != "Bearer "+testSocketsToken(1) {
		t.Fatalf("presented %q", presented)
	}
	for _, bearer := range presented {
		if strings.Contains(bearer, testByJwt) {
			t.Fatal("a sockets call presented the client token")
		}
	}

	// the exchange's schedule: kept under ServiceTokenCacheTimeout, then exchanged again
	keepFor := api.settings.TokenRefreshSettings.ServiceTokenCacheTimeout
	api.now = func() time.Time { return testApiClock().Add(keepFor - time.Second) }
	if _, err := api.SocketList(ctx, ""); err != nil {
		t.Fatal(err)
	}
	api.now = func() time.Time { return testApiClock().Add(keepFor) }
	if _, err := api.SocketList(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if forms := exchange.exchangeForms(); len(forms) != 2 {
		t.Fatalf("%d exchanges across the cache timeout", len(forms))
	}
	presented = service.presented()
	if presented[2] != "Bearer "+testSocketsToken(1) || presented[3] != "Bearer "+testSocketsToken(2) {
		t.Fatalf("presented %q", presented)
	}
}

// A token whose expires_in is shorter than ServiceTokenCacheTimeout is kept no longer than that; a new client's calls
// never present a token another client's exchange got; and a 401 drops the token at once and sends the call once more on
// a new exchange's, whose answer stands: a second 401 is the call's, and the next call exchanges again.
func TestSocketRoutesRenewTheSocketsToken(t *testing.T) {
	service := &testSocketsListService{status: func(n int) int {
		if n == 3 || n == 5 || n == 6 {
			return 401
		}
		return 200
	}}
	api, exchange := newTestSocketsApi(t, service)
	exchange.expiresIn = 60
	ctx := context.Background()
	if _, err := api.SocketList(ctx, ""); err != nil {
		t.Fatal(err)
	}
	api.now = func() time.Time { return testApiClock().Add(time.Minute) }
	if _, err := api.SocketList(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if forms := exchange.exchangeForms(); len(forms) != 2 {
		t.Fatalf("%d exchanges past a 60 s expires_in", len(forms))
	}

	// the token was refused, as one from before a suspension that is over: the call itself goes through on a new one
	if _, err := api.SocketList(ctx, ""); err != nil {
		t.Fatalf("a call whose kept token was refused: %v", err)
	}
	if forms, presented := exchange.exchangeForms(), service.presented(); len(forms) != 3 || len(presented) != 4 ||
		presented[2] != "Bearer "+testSocketsToken(2) || presented[3] != "Bearer "+testSocketsToken(3) {
		t.Fatalf("%d exchanges after a 401, presented %q", len(forms), presented)
	}

	// the new one is refused too: the call ends there, and neither is kept
	_, err := api.SocketList(ctx, "")
	var apiErr *SidecarApiError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("a call refused twice: %v", err)
	}
	if forms, presented := exchange.exchangeForms(), service.presented(); len(forms) != 4 || len(presented) != 6 {
		t.Fatalf("%d exchanges and %d requests for a call refused twice", len(forms), len(presented))
	}
	if _, err := api.SocketList(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if forms := exchange.exchangeForms(); len(forms) != 5 {
		t.Fatalf("%d exchanges after a second 401", len(forms))
	}

	// another client's token in the api: its own exchange, never the kept token
	api.SetByJwt(testClientTokenOf(testRegistrarNetworkId, NewId()))
	if _, err := api.SocketList(ctx, ""); err != nil {
		t.Fatal(err)
	}
	forms := exchange.exchangeForms()
	presented := service.presented()
	if len(forms) != 6 || presented[len(presented)-1] != "Bearer "+testSocketsToken(6) {
		t.Fatalf("a new client's call: %d exchanges, presented %q", len(forms), presented[len(presented)-1])
	}
}

// An exchange that cannot run, with no ClientKey's signer, sends nothing to sockets: the call fails before it, and no
// client token goes in its place.
func TestSocketRoutesSendNothingWithoutASocketsToken(t *testing.T) {
	service := &testSocketsListService{}
	transport := &testSocketsExchangeTransport{next: service, expiresIn: 15 * 60}
	api := newTestSidecarApi(t, transport)
	if _, err := api.SocketList(context.Background(), ""); !errors.Is(err, ErrSidecarApiNoDpopSigner) {
		t.Fatalf("no signer: %v", err)
	}
	if presented := service.presented(); len(presented) != 0 {
		t.Fatalf("sockets was called with %q", presented)
	}
}

// A sockets service answering POST /socket/listeners with body, recording each request's path, body and bearer.
type testSocketsListenersService struct {
	body     string
	requests []string
	bearers  []string
}

func (self *testSocketsListenersService) RoundTrip(request *http.Request) (*http.Response, error) {
	bodyBytes, _ := io.ReadAll(request.Body)
	self.requests = append(self.requests, request.Method+" "+request.URL.Path+" "+string(bodyBytes))
	self.bearers = append(self.bearers, request.Header.Get("Authorization"))
	return syntheticResponse(request, 200, self.body, nil), nil
}

// POST /socket/listeners presents the sockets token with the name or token path and cursor as its body, hands back a
// page's refusal as it came, refuses an answer with no list, and refuses args naming both or neither name form before
// any call.
func TestSocketListenersRouteSendsItsBody(t *testing.T) {
	service := &testSocketsListenersService{body: `{"listeners":[],"cursor":"next"}`}
	api, _ := newTestSocketsApi(t, service)
	ctx := context.Background()
	result, err := api.SocketListeners(ctx, &SocketListenersArgs{Name: SocketStoreName, Cursor: "c1"})
	if err != nil || result.Cursor != "next" || result.Listeners == nil {
		t.Fatalf("%+v, %v", result, err)
	}
	if len(service.requests) != 1 || service.requests[0] != `POST /socket/listeners {"name":"evs/store","cursor":"c1"}` ||
		service.bearers[0] == "" || strings.Contains(service.bearers[0], "client") {
		t.Fatalf("requests %q, bearers %q", service.requests, service.bearers)
	}
	service.body = `{"listeners":[],"error":{"code":"unavailable","retry_after_ms":20}}`
	if result, err := api.SocketListeners(ctx, &SocketListenersArgs{NameToken: []byte{1}}); err != nil || result.Error == nil || result.Error.RetryAfterMs != 20 {
		t.Fatalf("a refused page: %+v, %v", result, err)
	}
	service.body = `{}`
	if _, err := api.SocketListeners(ctx, &SocketListenersArgs{Name: SocketStoreName}); !errors.Is(err, ErrSidecarApiReply) {
		t.Fatalf("no list: %v", err)
	}
	for _, args := range []*SocketListenersArgs{nil, {}, {Name: SocketStoreName, NameToken: []byte{1}}} {
		if _, err := api.SocketListeners(ctx, args); !errors.Is(err, ErrSidecarApiArgs) {
			t.Fatalf("%+v: %v", args, err)
		}
	}
	if len(service.requests) != 3 {
		t.Fatalf("%d calls", len(service.requests))
	}
}
