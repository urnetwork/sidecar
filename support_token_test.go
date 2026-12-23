//go:build !ios_extension && !sidecar_http && !js

// The support client's token (SUP-M13-08): asked for the feedback service's origin the policy names with every scope a
// member's device takes, a partial grant asked again as granted, a token the service refuses forgotten so the next pass
// exchanges again, and the token the service sees naming the policy's host and the granted scopes.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A fake of the Sidecar's token keeper over the exchange: grant answers what the exchange gives of the scopes asked, each
// exchange mints a new token, and a token that granted every scope asked is kept until forgotten, as
// Sidecar.GrantedServiceToken keeps one.
type testSupportExchange struct {
	stateLock sync.Mutex
	grant     func(scopes []string) []string
	minted    int
	kept      map[string]string
	// what each token was minted for
	resources map[string]string
	scopes    map[string][]string
	asked     [][]string
	forgotten []string
}

// Each exchange starts with an empty cache and its own scope policy.
func newTestSupportExchange(grant func(scopes []string) []string) *testSupportExchange {
	return &testSupportExchange{grant: grant, kept: map[string]string{}, resources: map[string]string{}, scopes: map[string][]string{}}
}

// The key a token is kept under: the resource and the sorted scopes.
func testSupportExchangeKey(resource string, scopes []string) string {
	sorted := slices.Clone(scopes)
	slices.Sort(sorted)
	return resource + "|" + strings.Join(sorted, " ")
}

// Cache a grant only when the resource and every requested scope match.
func (self *testSupportExchange) GrantedServiceToken(ctx context.Context, resource string, scopes []string) (string, []string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, slices.Clone(scopes))
	key := testSupportExchangeKey(resource, scopes)
	if token, ok := self.kept[key]; ok {
		return token, slices.Clone(self.scopes[token]), nil
	}
	granted := self.grant(scopes)
	self.minted += 1
	token := fmt.Sprintf("feedback-token-%d", self.minted)
	self.resources[token] = resource
	self.scopes[token] = slices.Clone(granted)
	if testSupportExchangeKey(resource, granted) == key {
		self.kept[key] = token
	}
	return token, slices.Clone(granted), nil
}

// Record which grant the client discarded after a refusal.
func (self *testSupportExchange) ForgetServiceToken(resource string, scopes []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgotten = append(self.forgotten, testSupportExchangeKey(resource, scopes))
	delete(self.kept, testSupportExchangeKey(resource, scopes))
}

// What a member's device is granted: every feedback scope asked.
func testSupportGrantAll(scopes []string) []string {
	return slices.Clone(scopes)
}

// What a tagged sidecar is granted: send and its own items (AclFeedbackScopes).
func testSupportGrantTagged(scopes []string) []string {
	granted := []string{}
	for _, scope := range scopes {
		if scope == AclFeedbackScopeSend || scope == AclFeedbackScopeReadOwn {
			granted = append(granted, scope)
		}
	}
	return granted
}

// A support world whose service is the fake behind a gate that answers 401 for the tokens refused names, and whose
// token source is the Sidecar's over exchange.
type testSupportTokenWorld struct {
	*testSupportWorld
	exchange *testSupportExchange
	gateLock sync.Mutex
	refused  map[string]bool
	// the bearer of each request the gate passed or refused, in order
	seen []string
}

// Put the exchange and a recording service behind a single test clock.
func newTestSupportTokenWorld(t *testing.T, exchange *testSupportExchange) *testSupportTokenWorld {
	clock := newSupportLogTestClock()
	settings := DefaultSupportSettings()
	settings.ServiceEnabled = true
	self := &testSupportTokenWorld{
		testSupportWorld: &testSupportWorld{
			t:       t,
			clock:   clock,
			service: newTestSupportService(t),
			sources: &testSupportSources{host: testSupportServiceHost, current: 2, acknowledged: 2},
			host:    &testSupportHost{},
		},
		exchange: exchange,
		refused:  map[string]bool{},
	}
	gate := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			bearer := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
			self.gateLock.Lock()
			self.seen = append(self.seen, bearer)
			refused := self.refused[bearer]
			self.gateLock.Unlock()
			if refused {
				http.Error(writer, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			handler(writer, request)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/entries", gate(self.service.entries_))
	mux.HandleFunc("/v1/entries/", gate(self.service.entry))
	mux.HandleFunc("/v1/events", gate(self.service.eventStream))
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network string, target string) (net.Conn, error) {
		if target != testSupportServiceHost+":443" {
			return nil, fmt.Errorf("the test dials only %s, not %s", testSupportServiceHost, target)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	transport.TLSClientConfig.ServerName = testSupportServiceHost

	sources := self.sources.all()
	sources.Tokens = newSidecarSupportTokenSource(exchange, self.sources)
	self.log = openTestSupportLog(t, t.TempDir(), settings, clock)
	store := newTestMemoryStore()
	client, err := NewSupportClient(&SupportClientArgs{
		Host:       self.host,
		Settings:   settings,
		Log:        self.log,
		Store:      func() (SidecarStore, error) { return store, nil },
		Clock:      clock,
		HttpClient: &http.Client{Transport: transport},
		Sources:    sources,
		manual:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	self.client = client
	return self
}

// The bearers the gate saw, in order.
func (self *testSupportTokenWorld) bearers() []string {
	self.gateLock.Lock()
	defer self.gateLock.Unlock()
	return slices.Clone(self.seen)
}

// After a refusal the next request must obtain a fresh grant.
func TestSupportTokenSourceForgetsARefusedToken(t *testing.T) {
	exchange := newTestSupportExchange(testSupportGrantAll)
	world := newTestSupportTokenWorld(t, exchange)
	world.refused["feedback-token-1"] = true
	if _, err := world.send(world.harnessArgs("the tunnel drops", testSupportCleanRun("call-t"))); err != nil {
		t.Fatal(err)
	}
	// the post under the first token is refused, so it goes, and the pass's read of the events exchanges again
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 0 {
		t.Fatalf("a post under a refused token was taken: %+v", posts)
	}
	exchange.stateLock.Lock()
	minted, forgotten := exchange.minted, slices.Clone(exchange.forgotten)
	exchange.stateLock.Unlock()
	if minted != 2 || len(forgotten) != 1 || forgotten[0] != testSupportExchangeKey("https://"+testSupportServiceHost, supportTokenScopes) {
		t.Fatalf("minted %d, forgotten %v", minted, forgotten)
	}
	// after the outbox's backoff the message goes under the new token, which is kept
	world.clock.advance(time.Minute)
	world.pass()
	posts := world.service.snapshot()
	if len(posts) != 1 {
		t.Fatalf("%d posts after the backoff", len(posts))
	}
	bearers := world.bearers()
	if bearers[0] != "feedback-token-1" || bearers[len(bearers)-1] != "feedback-token-2" {
		t.Fatalf("the service saw %v", bearers)
	}
	exchange.stateLock.Lock()
	defer exchange.stateLock.Unlock()
	if exchange.minted != 2 {
		t.Fatalf("%d tokens minted for one refusal", exchange.minted)
	}
}

// The service records the bearer used to send a report.
func TestSupportClientPostsWithTheToken(t *testing.T) {
	exchange := newTestSupportExchange(testSupportGrantAll)
	world := newTestSupportTokenWorld(t, exchange)
	if _, err := world.send(world.harnessArgs("the gateway times out", testSupportCleanRun("call-p"))); err != nil {
		t.Fatal(err)
	}
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 1 {
		t.Fatalf("%d posts", len(posts))
	}
	exchange.stateLock.Lock()
	for _, bearer := range world.bearers() {
		// each request carried a token for the feedback service's origin the policy names, with every scope a member's
		// device takes
		if exchange.resources[bearer] != "https://"+testSupportServiceHost || !slices.Equal(exchange.scopes[bearer], supportTokenScopes) {
			t.Errorf("the service saw %q for %q with %v", bearer, exchange.resources[bearer], exchange.scopes[bearer])
		}
	}
	exchange.stateLock.Unlock()

	// a tagged sidecar's grant is send and its own items: asked again as granted, so one token serves every call
	tagged := newTestSupportExchange(testSupportGrantTagged)
	source := newSidecarSupportTokenSource(tagged, &testSupportSources{host: testSupportServiceHost})
	for i, want := range []string{"feedback-token-1", "feedback-token-2", "feedback-token-2"} {
		token, err := source.SupportToken(context.Background())
		if err != nil || token != want {
			t.Fatalf("a tagged sidecar's token %d: %q, %v", i, token, err)
		}
	}
	if len(tagged.asked) != 3 || !slices.Equal(tagged.asked[0], supportTokenScopes) ||
		!slices.Equal(tagged.asked[2], []string{AclFeedbackScopeSend, AclFeedbackScopeReadOwn}) || tagged.minted != 2 {
		t.Fatalf("asked %v, minted %d", tagged.asked, tagged.minted)
	}

	// no host in the policy: no token is asked; a grant of no scope is no token, and is forgotten
	if _, err := newSidecarSupportTokenSource(tagged, &testSupportSources{}).SupportToken(context.Background()); SupportRefusalOf(err) != SupportRefusalNoHost {
		t.Errorf("no host: %v", err)
	}
	none := newTestSupportExchange(func(scopes []string) []string { return []string{} })
	if _, err := newSidecarSupportTokenSource(none, &testSupportSources{host: testSupportServiceHost}).SupportToken(context.Background()); !errors.Is(err, ErrSupportTokenNoScope) || len(none.forgotten) != 1 {
		t.Errorf("no scope granted: %v, forgotten %v", err, none.forgotten)
	}
}

// The service answers a tagged sidecar's token, which reads its own items alone, 403 for its member's: its client asks
// for its own, so support's reply reaches the runner that asked, and a member's device still asks for the member's.
func TestSupportEventsAskWhatTheTokenReads(t *testing.T) {
	for _, each := range []struct {
		scope string
		grant func(scopes []string) []string
	}{
		{scope: supportEventsMine, grant: testSupportGrantTagged},
		{scope: supportEventsMember, grant: testSupportGrantAll},
	} {
		world := newTestSupportTokenWorld(t, newTestSupportExchange(each.grant))
		world.service.eventsScope = each.scope
		if _, err := world.send(world.harnessArgs("the runner's build stops", testSupportCleanRun("call-runner"))); err != nil {
			t.Fatal(err)
		}
		world.pass()
		world.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 2, Type: "note", Note: "Try the next version.", By: "support"})
		world.pass()
		read, err := world.client.Read(context.Background(), &SupportReadArgs{Entry: "100171"})
		if err != nil || len(read.Messages) != 2 || read.Messages[1].Text != "Try the next version." {
			t.Errorf("scope %s: the sender reads %+v, %v", each.scope, read, err)
		}
	}
}
