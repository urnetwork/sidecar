// tls/'s ValidateListen on Community at T2 (D-TLS-16's sockets part, D-SOCK-19; owner decision 816;
// storage-community-tls): on the Community view, which holds no grant, the grant row passes the network's own sidecar
// client; the time box reads the registration's stated expiry, 7 days or 24 h on probation; a name that holds a live
// lease is a renewal and always passes, and a new one is counted with the network's other live tls/ names, the system
// publish's never, and the names passed whose page is not written yet, against the facts' tls_endpoints; and the rows
// that are no policy stand. Pro reads its grant as before. At Find, a Community tls/ ticket ends at the expiry its
// listener's newest call stated, and a lease past it is refused (QD-1576); Pro's ticket keeps its grant's end.

package socketsservice_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

// The live names of one network, which a test sets, as the hooks read them: a name in the set holds one live lease.
// It fails while err is set, and counts what it was asked.
type testTlsLiveNames struct {
	stateLock sync.Mutex
	names     []string
	err       error
	listAsks  int
	countAsks int
	// what the last count left out
	excluded []string
}

func (self *testTlsLiveNames) setNames(names ...string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.names = names
}

func (self *testTlsLiveNames) setErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

func (self *testTlsLiveNames) asks() (listAsks int, countAsks int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listAsks, self.countAsks
}

func (self *testTlsLiveNames) lastExcluded() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.excluded)
}

func (self *testTlsLiveNames) ListListeners(ctx context.Context, networkId connect.Id, nameKey []byte) ([]*socketsservice.SocketStoreListener, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listAsks += 1
	if self.err != nil {
		return nil, self.err
	}
	if slices.Contains(self.names, string(nameKey)) {
		return []*socketsservice.SocketStoreListener{{}}, nil
	}
	return nil, nil
}

func (self *testTlsLiveNames) CountLiveNames(ctx context.Context, networkId connect.Id, prefix string, exclude []string) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.countAsks += 1
	self.excluded = slices.Clone(exclude)
	if self.err != nil {
		return 0, self.err
	}
	count := 0
	for _, name := range self.names {
		if strings.HasPrefix(name, prefix) && !slices.Contains(exclude, name) {
			count += 1
		}
	}
	return count, nil
}

// The tls/ scene at Community: the Community view, a verified free network at a tls_endpoints of 1, and a registration
// stating an hour.
func newTestTlsCommunityScene(t *testing.T, liveNames *testTlsLiveNames) *testTlsListenScene {
	t.Helper()
	scene := newTestTlsListenScene(t, nil)
	scene.facts.Tier = "free"
	scene.facts.TlsEndpoints = 1
	scene.check.View = socketsservice.NewSocketCommunityView(scene.networkId, nil)
	scene.check.Registration.GrantExpireMillis = scene.clock.Now().Add(time.Hour).UnixMilli()
	if liveNames != nil {
		scene.hooks.SetLiveNames(liveNames)
	}
	return scene
}

// Moves the scene past every hold a pass left, the registration stating an hour again.
func testTlsCommunityPastHolds(scene *testTlsListenScene) {
	scene.clock.Advance(socketsservice.DefaultTlsNamespaceSettings().LiveNamesAdmitHold)
	scene.check.Registration.GrantExpireMillis = scene.clock.Now().Add(time.Hour).UnixMilli()
}

func TestTlsCommunityPassesWithNoGrant(t *testing.T) {
	scene := newTestTlsCommunityScene(t, &testTlsLiveNames{})
	if err := scene.validate(); err != nil {
		t.Fatal(err)
	}
	if 0 < len(scene.view.askedNames) {
		t.Fatal("a Community entry asked a publish grant")
	}
}

func TestTlsCommunityOneEndpointPassesAndASecondIsRefused(t *testing.T) {
	liveNames := &testTlsLiveNames{names: []string{"tls/443/blog"}}
	scene := newTestTlsCommunityScene(t, liveNames)
	// the live name's own renewal passes at the limit, on its lease alone
	if err := scene.validate(); err != nil {
		t.Fatalf("a renewal: %v", err)
	}
	if listAsks, countAsks := liveNames.asks(); listAsks != 1 || countAsks != 0 {
		t.Fatalf("a renewal read the leases %d times and counted %d times", listAsks, countAsks)
	}
	scene.setName("tls/443/shop")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a second endpoint answered %v", err)
	}
	// another port is another endpoint
	scene.setName("tls/8443/blog")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("another port answered %v", err)
	}
	// the system publish takes no unit
	liveNames.setNames(sidecar.SocketSystemPublishName)
	scene.setName("tls/443/shop")
	if err := scene.validate(); err != nil {
		t.Fatalf("beside the system publish: %v", err)
	}
	// a renewal passes even past a lowered limit
	testTlsCommunityPastHolds(scene)
	liveNames.setNames("tls/443/blog", "tls/443/shop")
	if err := scene.validate(); err != nil {
		t.Fatalf("a renewal past the limit: %v", err)
	}
	// no limit takes any, and reads nothing
	scene.facts.TlsEndpoints = -1
	scene.setName("tls/443/wiki")
	listAsks, countAsks := liveNames.asks()
	if err := scene.validate(); err != nil {
		t.Fatalf("no limit: %v", err)
	}
	if laterListAsks, laterCountAsks := liveNames.asks(); laterListAsks != listAsks || laterCountAsks != countAsks {
		t.Fatal("a network with no limit read the store")
	}
	// a limit of 0, as facts that never read it hold, takes no new endpoint
	scene.facts.TlsEndpoints = 0
	liveNames.setNames()
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a limit of 0 answered %v", err)
	}
}

// The refusal past the limit names it: the live names beside what the facts say counts with them, until when, and whether a
// plan lifts it. Facts that say nothing of it leave the limit and the names.
func TestTlsCommunityRefusalNamesTheLimit(t *testing.T) {
	scene := newTestTlsCommunityScene(t, &testTlsLiveNames{names: []string{"tls/443/blog"}})
	scene.setName("tls/443/shop")
	refused := func() *sidecar.QuotaRefusal {
		t.Helper()
		err := scene.validate()
		limited := (*socketsservice.SocketListenLimitError)(nil)
		if !errors.Is(err, socketsservice.ErrSocketListenRefused) || !errors.As(err, &limited) {
			t.Fatalf("a second endpoint answered %v", err)
		}
		return limited.Refusal
	}
	if got := refused(); *got != (sidecar.QuotaRefusal{LimitKey: "tls_endpoints", Limit: 1, Used: 1}) {
		t.Fatalf("facts without the refusal: %+v", got)
	}
	named := sidecar.QuotaRefusal{LimitKey: "tls_endpoints", Limit: 2, Used: 1, UntilMs: 1772600000000}
	scene.facts.TlsEndpointsRefusal = &named
	for range 2 {
		if got := refused(); *got != (sidecar.QuotaRefusal{LimitKey: "tls_endpoints", Limit: 2, Used: 2, UntilMs: 1772600000000}) {
			t.Fatalf("one own host beside one name: %+v", got)
		}
	}
	if named.Used != 1 {
		t.Fatalf("a refusal changed the facts: %+v", named)
	}
	// any other refusal names none
	scene.check.Registration.GrantExpireMillis = 0
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) || errors.As(err, new(*socketsservice.SocketListenLimitError)) {
		t.Fatalf("a registration without an expiry answered %v", err)
	}
}

// Under a standing's cap a page takes one endpoint together with the network's own host that leads to it, live or not,
// and another page beside them is a second (owner decision 1544).
func TestTlsCommunityAPageAndItsOwnHostAreOneEndpoint(t *testing.T) {
	liveNames := &testTlsLiveNames{}
	scene := newTestTlsCommunityScene(t, liveNames)
	scene.facts.TlsEndpointHostNames = []string{"tls/443/blog"}
	scene.setName("tls/443/shop")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a page beside another name's host answered %v", err)
	}
	scene.setName("tls/443/blog")
	if err := scene.validate(); err != nil {
		t.Fatalf("the page that the host leads to: %v", err)
	}
	// live, held or both, it is never counted twice
	liveNames.setNames("tls/443/blog")
	scene.setName("tls/443/shop")
	for _, past := range []bool{false, true} {
		if past {
			testTlsCommunityPastHolds(scene)
		}
		scene.facts.TlsEndpoints = 1
		if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
			t.Fatalf("a second page beside a page with its host answered %v", err)
		}
	}
	scene.facts.TlsEndpoints = 2
	if err := scene.validate(); err != nil {
		t.Fatalf("a second page where two endpoints are allowed: %v", err)
	}
}

// A Community network's one endpoint serves the page and its custom host: the host takes none of its own, and neither
// does the listener on the host it maps to. Any other endpoint is refused, and one unit more admits one.
func TestTlsCommunityACustomHostPaysForItsListener(t *testing.T) {
	liveNames := &testTlsLiveNames{}
	scene := newTestTlsCommunityScene(t, liveNames)
	scene.facts.TlsEndpoints = 1
	scene.facts.TlsEndpointHostNames = []string{"tls/443/blog"}
	if err := scene.validate(); err != nil {
		t.Fatalf("the custom host's listener: %v", err)
	}
	liveNames.setNames("tls/443/blog")
	for _, name := range []string{"tls/443/shop", "tls/8443/blog"} {
		scene.setName(name)
		if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
			t.Fatalf("%s beside the custom host answered %v", name, err)
		}
	}
	scene.facts.TlsEndpoints = 2
	scene.setName("tls/443/shop")
	if err := scene.validate(); err != nil {
		t.Fatalf("another endpoint within the limit: %v", err)
	}
}

// One page's entries are judged before any is written: a new name that passed holds its endpoint against the next,
// for LiveNamesAdmitHold, whether or not the listing shows it yet, and is never counted twice once it does.
func TestTlsCommunityNewNamesHoldTheirEndpoint(t *testing.T) {
	liveNames := &testTlsLiveNames{}
	scene := newTestTlsCommunityScene(t, liveNames)
	if err := scene.validate(); err != nil {
		t.Fatalf("the first new name: %v", err)
	}
	// the page's next new name finds the endpoint held, though the listing is still empty
	scene.setName("tls/443/shop")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a second new name on the page answered %v", err)
	}
	if excluded := liveNames.lastExcluded(); !slices.Contains(excluded, "tls/443/blog") || !slices.Contains(excluded, "tls/443/shop") ||
		!slices.Contains(excluded, sidecar.SocketSystemPublishName) {
		t.Fatalf("the count left out %q, not the entry, the held name and the system publish", excluded)
	}
	// the held name passes again with no read: its page's retry
	scene.setName("tls/443/blog")
	listAsks, countAsks := liveNames.asks()
	if err := scene.validate(); err != nil {
		t.Fatalf("the held name again: %v", err)
	}
	if laterListAsks, laterCountAsks := liveNames.asks(); laterListAsks != listAsks || laterCountAsks != countAsks {
		t.Fatal("a held name read the store")
	}
	// at a limit of 2, the held name and the listing's copy of it are one endpoint
	scene.facts.TlsEndpoints = 2
	liveNames.setNames("tls/443/blog")
	scene.setName("tls/443/shop")
	if err := scene.validate(); err != nil {
		t.Fatalf("a second endpoint at a limit of 2: %v", err)
	}
	scene.setName("tls/443/wiki")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a third endpoint at a limit of 2 answered %v", err)
	}
	// a hold ends: shop's page was never written, so its endpoint is free again
	testTlsCommunityPastHolds(scene)
	if err := scene.validate(); err != nil {
		t.Fatalf("once shop's hold ended, beside the one live name: %v", err)
	}
}

// A hold lasts only until its page is written: the write's FirstListen ends it, from where the listing counts the name,
// and so does the name's LastUnlisten, which frees its endpoint at once.
func TestTlsCommunityAHoldEndsWhenItsPageIsWritten(t *testing.T) {
	liveNames := &testTlsLiveNames{}
	scene := newTestTlsCommunityScene(t, liveNames)
	if err := scene.validate(); err != nil {
		t.Fatalf("the first new name: %v", err)
	}
	// the page is written: the listing holds blog, and the hold is gone, so blog's next call reads its lease
	liveNames.setNames("tls/443/blog")
	scene.hooks.FirstListen(scene.networkId, "tls/443/blog")
	listAsks, _ := liveNames.asks()
	if err := scene.validate(); err != nil {
		t.Fatalf("the written name's renewal: %v", err)
	}
	if laterListAsks, _ := liveNames.asks(); laterListAsks != listAsks+1 {
		t.Fatal("a name whose page was written passed on its hold, not its lease")
	}
	// the listing alone refuses the next, and names no held name beside the entry and the system publish
	scene.setName("tls/443/shop")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a second endpoint beside the written one answered %v", err)
	}
	if excluded := liveNames.lastExcluded(); slices.Contains(excluded, "tls/443/blog") {
		t.Fatalf("the count left out %q: a name whose hold ended", excluded)
	}
	// blog's last lease goes: shop passes at once and holds, and its own last unlisten frees the endpoint again with
	// no wait
	liveNames.setNames()
	scene.hooks.LastUnlisten(scene.networkId, "tls/443/blog")
	if err := scene.validate(); err != nil {
		t.Fatalf("once the endpoint was free: %v", err)
	}
	scene.hooks.LastUnlisten(scene.networkId, "tls/443/shop")
	scene.setName("tls/443/wiki")
	if err := scene.validate(); err != nil {
		t.Fatalf("after the held name's last unlisten: %v", err)
	}
	// another network's seam, and a name never held, change nothing
	scene.hooks.FirstListen(testSocketId(), "tls/443/wiki")
	scene.hooks.LastUnlisten(scene.networkId, "tls/443/never")
	scene.setName("tls/443/shop")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("beside a name still held answered %v", err)
	}
}

func TestTlsCommunityCountFailsClosed(t *testing.T) {
	// no store set refuses
	scene := newTestTlsCommunityScene(t, nil)
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("no store answered %v", err)
	}
	// where the standing caps the count, against abuse, a store that does not answer leaves the page unavailable
	liveNames := &testTlsLiveNames{err: errors.New("down")}
	scene = newTestTlsCommunityScene(t, liveNames)
	scene.facts.Standing = sidecar.AbuseStandingProbation
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenUnavailable) {
		t.Fatalf("a store down answered %v", err)
	}
	// and nothing was held for the entry it could not judge
	liveNames.setErr(nil)
	scene.setName("tls/443/shop")
	if err := scene.validate(); err != nil {
		t.Fatalf("after the store came back: %v", err)
	}
}

// A count of the plan that does not read stops nobody within their plan (owner decision 1496): the new name passes and
// is held, so that once the store answers, the network's other names are judged beside it.
func TestTlsCommunityUnreadPlanCountStopsNobody(t *testing.T) {
	liveNames := &testTlsLiveNames{err: errors.New("down")}
	scene := newTestTlsCommunityScene(t, liveNames)
	scene.setName("tls/443/blog")
	if err := scene.validate(); err != nil {
		t.Fatalf("a store down on the plan's count answered %v", err)
	}
	liveNames.setErr(nil)
	scene.setName("tls/443/shop")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a second name beside the held one, at a limit of 1, answered %v", err)
	}
}

func TestTlsCommunityHoldsTheStatedExpiry(t *testing.T) {
	cases := []struct {
		name     string
		expires  time.Duration
		none     bool
		noEnd    bool
		tier     string
		fell     time.Duration
		standing sidecar.AbuseStanding
		allow    bool
	}{
		{name: "7 days", expires: 7 * 24 * time.Hour, allow: true},
		{name: "8 days", expires: 8 * 24 * time.Hour},
		{name: "7 days and a millisecond", expires: 7*24*time.Hour + time.Millisecond},
		{name: "none stated", none: true},
		{name: "already past", expires: -time.Millisecond},
		{name: "now", expires: 0},
		{name: "24 h on probation", expires: 24 * time.Hour, standing: sidecar.AbuseStandingProbation, allow: true},
		{name: "25 h on probation", expires: 25 * time.Hour, standing: sidecar.AbuseStandingProbation},
		{name: "24 h restricted", expires: 24 * time.Hour, standing: sidecar.AbuseStandingRestricted, allow: true},
		{name: "25 h restricted", expires: 25 * time.Hour, standing: sidecar.AbuseStandingRestricted},
		{name: "7 days trusted", expires: 7 * 24 * time.Hour, standing: sidecar.AbuseStandingTrusted, allow: true},
		{name: "8 days trusted", expires: 8 * 24 * time.Hour, standing: sidecar.AbuseStandingTrusted},
		{name: "no end", noEnd: true},
		// Pro without a compute plan keeps its own log and so has the Community view, but no plan's cap
		{name: "30 days on Pro", expires: 30 * 24 * time.Hour, tier: "pro", allow: true},
		{name: "no end on Pro", noEnd: true, tier: "pro", allow: true},
		{name: "no end on Team", noEnd: true, tier: "team", allow: true},
		{name: "none stated on Pro", none: true, tier: "pro"},
		{name: "already past on Pro", expires: -time.Millisecond, tier: "pro"},
		{name: "25 h on probation on Pro", expires: 25 * time.Hour, tier: "pro", standing: sidecar.AbuseStandingProbation},
		{name: "no end restricted on Pro", noEnd: true, tier: "pro", standing: sidecar.AbuseStandingRestricted},
		{name: "suspended on Pro", expires: time.Hour, tier: "pro", standing: sidecar.AbuseStandingSuspended},
		{name: "a tier this build does not read", expires: time.Hour, tier: "enterprise"},
		// and as long as a fall from Pro leaves its publishes standing
		{name: "30 days just after Pro", expires: 30 * 24 * time.Hour, fell: time.Hour, allow: true},
		{name: "30 days long after Pro", expires: 30 * 24 * time.Hour, fell: -time.Hour},
	}
	for _, c := range cases {
		scene := newTestTlsCommunityScene(t, &testTlsLiveNames{})
		if c.none {
			scene.check.Registration.GrantExpireMillis = 0
		} else {
			scene.check.Registration.GrantExpireMillis = scene.clock.Now().Add(c.expires).UnixMilli()
		}
		if c.noEnd {
			scene.check.Registration.GrantExpireMillis = sidecar.SocketPublishNoEndMillis
		}
		if c.standing != "" {
			scene.facts.Standing = c.standing
		}
		if c.tier != "" {
			scene.facts.Tier = c.tier
		}
		if c.fell != 0 {
			scene.facts.StandingGrantsEndTime = scene.clock.Now().Add(c.fell)
		}
		err := scene.validate()
		switch {
		case c.allow && err != nil:
			t.Errorf("%s: refused with %v", c.name, err)
		case !c.allow && !errors.Is(err, socketsservice.ErrSocketListenRefused):
			t.Errorf("%s: answered %v", c.name, err)
		}
	}
}

// A registration is judged on what it states at each call: one that passed is refused once its stated expiry comes.
func TestTlsCommunityRefusesARenewalPastItsStatedExpiry(t *testing.T) {
	liveNames := &testTlsLiveNames{names: []string{"tls/443/blog"}}
	scene := newTestTlsCommunityScene(t, liveNames)
	if err := scene.validate(); err != nil {
		t.Fatal(err)
	}
	scene.clock.Advance(time.Hour - time.Millisecond)
	if err := scene.validate(); err != nil {
		t.Fatalf("a millisecond before the stated expiry: %v", err)
	}
	scene.clock.Advance(time.Millisecond)
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("at the stated expiry the renewal answered %v", err)
	}
}

// A network that keeps its own log has no scope labels at api, and its facts say so. Its one-label names pass on the
// Community view and its mail is decided; a scope host is refused, even one its certificate names, since no state there
// holds a scope. On a projection, whose scopes such facts do not name, a host stays undecided until facts with the
// labels are read, and the zone itself, which no scope can be, passes.
func TestTlsListenFactsOfANetworkThatKeepsItsOwnLog(t *testing.T) {
	scene := newTestTlsCommunityScene(t, &testTlsLiveNames{})
	scene.facts.MailNetwork = true
	scene.facts.ScopeLabelsLocal = true
	scene.facts.Certs[0].ScopePairs = []string{"eng"}
	if err := scene.validate(); err != nil {
		t.Fatalf("a one-label host: %v", err)
	}
	if enabled, err := scene.hooks.MailEnabled(scene.ctx, scene.networkId); err != nil || !enabled {
		t.Fatalf("the network's mail: %v, %v", enabled, err)
	}
	scene.setName("tls/443/blog.eng")
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a scope host with no scope source: %v", err)
	}
	scene.hooks.SetScopeConsent(&testTlsScopeConsent{})
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a scope host no state holds: %v", err)
	}

	hosted := newTestTlsListenScene(t, nil)
	hosted.facts.ScopeLabelsLocal = true
	if err := hosted.validate(); !errors.Is(err, socketsservice.ErrSocketListenUnavailable) {
		t.Fatalf("a projection's host with no labels: %v", err)
	}
	hosted.setName("tls/443/@")
	if err := hosted.validate(); err != nil {
		t.Fatalf("a projection's zone itself: %v", err)
	}
	hosted.facts = func() *socketsservice.TlsListenFacts {
		facts := *hosted.facts
		facts.ScopeLabelsLocal, facts.ScopeLabels = false, []string{"eng"}
		return &facts
	}()
	hosted.setName("tls/443/blog")
	if err := hosted.validate(); err != nil {
		t.Fatalf("a projection's host once the labels are read: %v", err)
	}
	hosted.setName("tls/443/eng")
	if err := hosted.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a host that is a scope's label: %v", err)
	}
}

func TestTlsCommunityHoldsTheRowsThatAreNoPolicy(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(scene *testTlsListenScene)
	}{
		{name: "an unverified network", mutate: func(scene *testTlsListenScene) { scene.facts.Verified = false }},
		{name: "a suspended network", mutate: func(scene *testTlsListenScene) { scene.facts.Standing = sidecar.AbuseStandingSuspended }},
		{name: "a standing this build does not know", mutate: func(scene *testTlsListenScene) { scene.facts.Standing = "later" }},
		{name: "no certificate", mutate: func(scene *testTlsListenScene) { scene.facts.Certs = nil }},
		{name: "a hosted device", mutate: func(scene *testTlsListenScene) { scene.facts.HostedSidecarIds = []connect.Id{scene.sidecarId} }},
		{name: "a port tlsedge does not serve", mutate: func(scene *testTlsListenScene) { scene.setName("tls/80/blog") }},
		{name: "a host the platform keeps", mutate: func(scene *testTlsListenScene) { scene.setName("tls/443/mail") }},
		{name: "the system host on another port", mutate: func(scene *testTlsListenScene) { scene.setName("tls/8443/mta-sts") }},
		{name: "a scope host", mutate: func(scene *testTlsListenScene) { scene.setName("tls/443/blog.eng") }},
		{name: "no sidecar", mutate: func(scene *testTlsListenScene) { scene.check.SidecarId = nil }},
		{name: "another network's caller", mutate: func(scene *testTlsListenScene) {
			scene.check.View = socketsservice.NewSocketCommunityView(testSocketId(), nil)
		}},
		{name: "no listen", mutate: func(scene *testTlsListenScene) { scene.check.Listen = nil }},
	}
	for _, c := range cases {
		liveNames := &testTlsLiveNames{}
		scene := newTestTlsCommunityScene(t, liveNames)
		c.mutate(scene)
		if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
			t.Errorf("%s: answered %v", c.name, err)
		}
		if listAsks, countAsks := liveNames.asks(); listAsks != 0 || countAsks != 0 {
			t.Errorf("%s: read the store before refusing", c.name)
		}
	}
}

// §13.9's system publish on Community: a sidecar client of the network holding the pair, in a verified network with
// mail, taking no unit whatever the network's other names, and no time box whatever it states.
func TestTlsCommunitySystemPublishTakesNoUnit(t *testing.T) {
	liveNames := &testTlsLiveNames{names: []string{"tls/443/blog"}}
	scene := newTestTlsCommunityScene(t, liveNames)
	scene.facts.MailNetwork = true
	scene.setName(sidecar.SocketSystemPublishName)
	scene.check.Registration.GrantExpireMillis = 0
	if err := scene.validate(); err != nil {
		t.Fatalf("the system publish at the limit: %v", err)
	}
	if listAsks, countAsks := liveNames.asks(); listAsks != 0 || countAsks != 0 {
		t.Fatal("the system publish read the endpoint count")
	}
	// it has no expiry of its own, so what it states is read by no box
	scene.check.Registration.GrantExpireMillis = scene.clock.Now().Add(30 * 24 * time.Hour).UnixMilli()
	if err := scene.validate(); err != nil {
		t.Fatalf("the system publish stating 30 days: %v", err)
	}
	scene.facts.Verified = false
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("an unverified network's system publish answered %v", err)
	}
}

// Pro reads its grant and no stated expiry, and counts nothing here: its endpoints are counted at grant activation.
func TestTlsCommunityLeavesProUnchanged(t *testing.T) {
	liveNames := &testTlsLiveNames{names: []string{"tls/443/shop"}}
	scene := newTestTlsListenScene(t, nil)
	scene.hooks.SetLiveNames(liveNames)
	scene.facts.TlsEndpoints = 0
	scene.check.Registration.GrantExpireMillis = scene.clock.Now().Add(30 * 24 * time.Hour).UnixMilli()
	if err := scene.validate(); err != nil {
		t.Fatal(err)
	}
	if listAsks, countAsks := liveNames.asks(); listAsks != 0 || countAsks != 0 {
		t.Fatal("a Pro entry read live names")
	}
	scene.view.grant = nil
	if err := scene.validate(); !errors.Is(err, socketsservice.ErrSocketListenRefused) {
		t.Fatalf("a Pro entry with no grant answered %v", err)
	}
}

func TestTlsCommunitySettingsRefuseNoTimeoutOrHold(t *testing.T) {
	for name, mutate := range map[string]func(settings *socketsservice.TlsNamespaceSettings){
		"no read timeout": func(settings *socketsservice.TlsNamespaceSettings) { settings.LiveNamesReadTimeout = 0 },
		"no admit hold":   func(settings *socketsservice.TlsNamespaceSettings) { settings.LiveNamesAdmitHold = 0 },
		"no claims held":  func(settings *socketsservice.TlsNamespaceSettings) { settings.ShareClaimMemoCount = 1 },
	} {
		settings := socketsservice.DefaultTlsNamespaceSettings()
		mutate(settings)
		if err := settings.Validate(); !errors.Is(err, socketsservice.ErrSocketsSettingsRefused) {
			t.Errorf("%s: validated with %v", name, err)
		}
	}
}

// QD-1576 at the engine, on FakeSocketGate's Community view: a tls/ ticket carries no grant id and, as its grant's
// end, the expiry the listener's newest call stated, which the store kept with the lease; a Find once that expiry has
// come refuses the lease and removes it. On Pro a ticket keeps the publish grant's end, and a Find past what the entry
// stated passes, whatever it states.
func TestTlsCommunityTicketsCarryTheStatedExpiry(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	if err := process.service.RegisterNamespace(sidecar.SocketNamespaceTls, &testSocketRecordingHooks{}); err != nil {
		t.Fatal(err)
	}
	name := "tls/443/blog"
	edge := world.newEdge(1)
	find := func(networkId connect.Id) *sidecar.SocketFindResult {
		t.Helper()
		code, result := process.find(edge.token, &sidecar.SocketFindArgs{Name: name, NetworkId: &networkId, ClientIds: edge.clientIdArgs()})
		if code != http.StatusOK {
			t.Fatalf("the edge's Find answered %d", code)
		}
		return result
	}

	listener := world.newSidecar(testSocketId())
	process.gate.SetCommunity(listener.networkId, true)
	registration := listener.edgeRegistration(t, name, "tls", "http")
	// a call, and the next stating a sooner expiry
	for index, stated := range []time.Duration{time.Hour, 10 * time.Second} {
		registration.GrantExpireMillis = world.clock.Now().Add(stated).UnixMilli()
		process.registerOk(listener, uint64(index+1), registration)
		result := find(listener.networkId)
		if result.Error != nil || result.Primary == nil {
			t.Fatalf("call %d: a Community Find answered %+v", index+1, result.Error)
		}
		ticket := world.verifyTicket(result.Primary)
		if ticket.GetGrantExpireTimeMillis() != uint64(registration.GrantExpireMillis) || len(ticket.GetGrantId()) != 0 || ticket.GetPolicyVersion() != 0 {
			t.Fatalf("call %d: a Community ticket's grant %x ends at %d at policy_version %d, not at the stated %d",
				index+1, ticket.GetGrantId(), ticket.GetGrantExpireTimeMillis(), ticket.GetPolicyVersion(), registration.GrantExpireMillis)
		}
	}
	// within the lease, past the newest stated expiry
	world.clock.Advance(10 * time.Second)
	if result := find(listener.networkId); result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeNoListener || result.Primary != nil {
		t.Fatalf("past the stated expiry the Find answered %+v", result)
	}
	if listeners, err := world.fakeStore.ListListeners(world.ctx, listener.networkId, []byte(name)); err != nil || len(listeners) != 0 {
		t.Fatalf("past the stated expiry the group holds %d leases, %v", len(listeners), err)
	}

	proListener := world.newSidecar(testSocketId())
	proNetworkId := proListener.networkId
	grantExpireMillis := uint64(world.clock.Now().Add(2 * time.Hour).UnixMilli())
	process.gate.SetIdentityKey(proNetworkId, proListener.sidecarId, proListener.publicKey())
	process.gate.AllowListen(proNetworkId, proListener.sidecarId, []byte(name), testSocketGrant("listen"))
	process.gate.AllowPublicDial(proNetworkId, []byte(name), testSocketGrant("public"))
	process.gate.AllowPublish(proNetworkId, []byte(name), sidecartest.FakeSocketGrant{GrantId: []byte("publish"), ExpireMillis: grantExpireMillis})
	process.gate.Load(proNetworkId)
	proRegistration := proListener.edgeRegistration(t, name, "tls", "http")
	proRegistration.GrantExpireMillis = world.clock.Now().Add(10 * time.Second).UnixMilli()
	process.registerOk(proListener, 1, proRegistration)
	world.clock.Advance(10 * time.Second)
	result := find(proNetworkId)
	if result.Error != nil || result.Primary == nil {
		t.Fatalf("a Pro Find past what its entry stated answered %+v", result.Error)
	}
	if ticket := world.verifyTicket(result.Primary); ticket.GetGrantExpireTimeMillis() != grantExpireMillis || !bytes.Equal(ticket.GetGrantId(), []byte("publish")) {
		t.Fatalf("a Pro ticket's grant %x ends at %d, not at the grant's %d", ticket.GetGrantId(), ticket.GetGrantExpireTimeMillis(), grantExpireMillis)
	}
}

// sock-1 holds a stated expiry for a tls/ listener alone: an entry stating one on any other name, or a negative one on
// tls/, is invalid and nothing of it is kept, while a tls/ entry stating one is judged by its namespace.
func TestTlsCommunityOnlyATlsEntryStatesAnExpiry(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	if err := process.service.RegisterNamespace(sidecar.SocketNamespaceTls, &testSocketRecordingHooks{}); err != nil {
		t.Fatal(err)
	}
	listener := world.newSidecar(testSocketId())
	process.gate.SetCommunity(listener.networkId, true)
	stated := world.clock.Now().Add(time.Hour).UnixMilli()
	blinded := listener.blindedRegistration(t, testSocketTokenPath(t, 2))
	blinded.GrantExpireMillis = stated
	negative := listener.edgeRegistration(t, "tls/443/blog", "tls", "http")
	negative.GrantExpireMillis = -1
	stating := listener.edgeRegistration(t, "tls/443/blog", "tls", "http")
	stating.GrantExpireMillis = stated
	for index, c := range []struct {
		registration *sidecar.SocketRegistration
		status       sidecar.SocketRegistrationStatus
	}{
		{registration: blinded, status: sidecar.SocketRegistrationStatusInvalid},
		{registration: negative, status: sidecar.SocketRegistrationStatusInvalid},
		{registration: stating, status: sidecar.SocketRegistrationStatusOk},
	} {
		code, result := process.register(listener.token, &sidecar.SocketRegistrationsArgs{
			SetVersion:    uint64(index + 1),
			Registrations: []*sidecar.SocketRegistration{c.registration},
		})
		if code != http.StatusOK || result.Error != nil || len(result.Statuses) != 1 || result.Statuses[0] != c.status {
			t.Fatalf("entry %d answered %d, %+v, want %s", index, code, result, c.status)
		}
		listeners, err := world.fakeStore.ListListeners(world.ctx, listener.networkId, c.registration.NameKey())
		if err != nil {
			t.Fatal(err)
		}
		if kept := len(listeners) == 1 && listeners[0].Registration.GrantExpireMillis == stated; kept != (c.status == sidecar.SocketRegistrationStatusOk) {
			t.Fatalf("entry %d: the store holds %d leases", index, len(listeners))
		}
	}
}
