//go:build !sidecar_http && !ios_extension

package sidecar_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// testMtaStsDomain's policy host on the fake web, reached through sessions of a page's egress alone.
type testMtaStsEgressWorld struct {
	web      *computetest.FakeWeb
	sessions []*testFetchSession
	refusal  error
	// openings that are refused before one opens, and for each opening whether it asked for another exit than the last
	refuseCount  int
	anotherExits []bool
	mtaSts       *sidecar.SmtpMtaSts
}

func newTestMtaStsEgressWorld(t *testing.T, addr string, page *computetest.FakeWebPage, rootCAs func(web *computetest.FakeWeb) *x509.CertPool) *testMtaStsEgressWorld {
	t.Helper()
	web, err := computetest.NewFakeWeb(computetest.DefaultFakeWebSettings(), "mta-sts egress")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(web.Close)
	web.AddSite(&computetest.FakeWebSite{
		Name:    "mta-sts." + testMtaStsDomain,
		Answers: [][]netip.Addr{{netip.MustParseAddr(addr)}},
		Pages:   map[string]*computetest.FakeWebPage{"/.well-known/mta-sts.txt": page},
	})
	clock := sidecartest.NewFakeClock(testMtaStsStart)
	zone := sidecartest.NewFakeMailZone(clock)
	zone.AddTxt("_mta-sts."+testMtaStsDomain, "v=STSv1; id=id1")
	self := &testMtaStsEgressWorld{web: web}
	transport := sidecar.NewSmtpMtaStsEgress(func(ctx context.Context) (sidecar.FetchSession, error) {
		self.anotherExits = append(self.anotherExits, sidecar.FetchAnotherExitForTest(ctx))
		if self.refusal != nil {
			return nil, self.refusal
		}
		if len(self.anotherExits) <= self.refuseCount {
			return nil, errors.New("an exit that lets nothing through")
		}
		session := &testFetchSession{web: web, settings: sidecar.DefaultFetchSettings()}
		self.sessions = append(self.sessions, session)
		return session, nil
	}, rootCAs(web))
	self.mtaSts = sidecar.NewSmtpMtaSts(zone, transport, sidecartest.NewFakeStore().Root(), sidecar.DefaultSmtpSenderSettings(), clock)
	return self
}

func (self *testMtaStsEgressWorld) policy(t *testing.T) *sidecar.SmtpMtaStsPolicy {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testFetchWait)
	defer cancel()
	policy, err := self.mtaSts.Policy(ctx, testMtaStsDomain)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func testMtaStsPolicyPage() *computetest.FakeWebPage {
	return &computetest.FakeWebPage{ContentType: "text/plain", Body: []byte(testMtaStsPolicy)}
}

func testMtaStsWebRoots(web *computetest.FakeWeb) *x509.CertPool { return web.RootCAs() }

// A page's sender gets another domain's policy through its egress: one session, pinned to the address it resolved,
// closed once the policy is read, and one request that says nothing of the person.
func TestSmtpMtaStsComesThroughThePagesEgress(t *testing.T) {
	world := newTestMtaStsEgressWorld(t, "203.0.113.44", testMtaStsPolicyPage(), testMtaStsWebRoots)
	policy := world.policy(t)
	if policy == nil || policy.Id != "id1" || !policy.Enforced() || !policy.MatchesMx(testMtaStsHost) {
		t.Fatalf("policy %+v", policy)
	}
	if len(world.sessions) != 1 || !world.sessions[0].ended() || len(world.sessions[0].dialed()) != 1 {
		t.Fatalf("%d sessions", len(world.sessions))
	}
	requests := world.web.Requests()
	if len(requests) != 1 || requests[0].Address != netip.MustParseAddrPort("203.0.113.44:443") {
		t.Fatalf("requests %+v", requests)
	}
	for name := range requests[0].Header {
		if !slices.Contains([]string{"User-Agent", "Connection"}, http.CanonicalHeaderKey(name)) {
			t.Errorf("the request names %s: %q", name, requests[0].Header[name])
		}
	}
	// a cached policy asks nobody again
	if again := world.policy(t); again == nil || len(world.sessions) != 1 {
		t.Fatalf("%+v, %d sessions", again, len(world.sessions))
	}
}

// What must not give a policy gives none, and leaves no session open: a provider that answers with a certificate of
// its own, a policy host that names a private address, a redirect, and an egress that opens no window.
func TestSmtpMtaStsThroughTheEgressTakesNothingElse(t *testing.T) {
	for _, c := range []struct {
		name    string
		addr    string
		page    *computetest.FakeWebPage
		rootCAs func(web *computetest.FakeWeb) *x509.CertPool
		refusal error
		// requests that reach the policy host
		requestCount int
	}{
		{name: "a certificate of nobody's", addr: "203.0.113.44", page: testMtaStsPolicyPage(), rootCAs: func(web *computetest.FakeWeb) *x509.CertPool { return x509.NewCertPool() }},
		{name: "a private address", addr: "192.168.50.7", page: testMtaStsPolicyPage(), rootCAs: testMtaStsWebRoots},
		{name: "a redirect", addr: "203.0.113.44", page: &computetest.FakeWebPage{Status: http.StatusFound, Header: map[string]string{"Location": "https://site.example/"}}, rootCAs: testMtaStsWebRoots, requestCount: 1},
		{name: "no window", addr: "203.0.113.44", page: testMtaStsPolicyPage(), rootCAs: testMtaStsWebRoots, refusal: errors.New("no provider")},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newTestMtaStsEgressWorld(t, c.addr, c.page, c.rootCAs)
			world.refusal = c.refusal
			if policy := world.policy(t); policy != nil {
				t.Fatalf("policy %+v", policy)
			}
			if requests := world.web.Requests(); len(requests) != c.requestCount {
				t.Fatalf("requests %+v", requests)
			}
			for _, session := range world.sessions {
				if !session.ended() {
					t.Fatal("a session is left open")
				}
			}
			if dials := world.web.NonPublicDials(); len(dials) != 0 {
				t.Fatalf("a dial to %v", dials[0])
			}
		})
	}
}

// One provider can't hold a policy back: a fetch whose way failed goes once more, by another exit, and never a third time
// before the retry timeout. What the policy host itself answers is an answer, and asks nobody again.
func TestSmtpMtaStsGoesOnceMoreByAnotherExit(t *testing.T) {
	world := newTestMtaStsEgressWorld(t, "203.0.113.44", testMtaStsPolicyPage(), testMtaStsWebRoots)
	world.refuseCount = 1
	if policy := world.policy(t); policy == nil || policy.Id != "id1" || !slices.Equal(world.anotherExits, []bool{false, true}) {
		t.Fatalf("policy %+v, exits %v", policy, world.anotherExits)
	}

	world = newTestMtaStsEgressWorld(t, "203.0.113.44", testMtaStsPolicyPage(), testMtaStsWebRoots)
	world.refuseCount = 2
	for range 2 {
		if policy := world.policy(t); policy != nil || !slices.Equal(world.anotherExits, []bool{false, true}) {
			t.Fatalf("policy %+v, exits %v", policy, world.anotherExits)
		}
	}

	world = newTestMtaStsEgressWorld(t, "203.0.113.44", &computetest.FakeWebPage{Status: http.StatusNotFound}, testMtaStsWebRoots)
	if policy := world.policy(t); policy != nil || !slices.Equal(world.anotherExits, []bool{false}) {
		t.Fatalf("policy %+v, exits %v", policy, world.anotherExits)
	}
}

// The transport is the policy's alone: it takes no other request, so nothing else of a page can leave by it.
func TestSmtpMtaStsEgressTakesThePolicysRequestAlone(t *testing.T) {
	transport := sidecar.NewSmtpMtaStsEgress(func(ctx context.Context) (sidecar.FetchSession, error) {
		t.Error("a session opened")
		return nil, errors.New("not reached")
	}, nil)
	for _, c := range []struct{ method, url string }{
		{http.MethodGet, "http://mta-sts.mail.example/.well-known/mta-sts.txt"},
		{http.MethodGet, "https://mail.example/.well-known/mta-sts.txt"},
		{http.MethodGet, "https://mta-sts.mail.example/other"},
		{http.MethodGet, "https://mta-sts.mail.example:8443/.well-known/mta-sts.txt"},
		{http.MethodPost, "https://mta-sts.mail.example/.well-known/mta-sts.txt"},
	} {
		request, err := http.NewRequest(c.method, c.url, strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		if c.method == http.MethodGet {
			request.Body = nil
		}
		if _, err := transport.RoundTrip(request); err == nil {
			t.Errorf("%s %s was taken", c.method, c.url)
		}
	}
}
