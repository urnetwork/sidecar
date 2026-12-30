//go:build !ios_extension && !sidecar_http

// robots.txt (fetch_robots.go; DESIGN-COMPUTE §22.4's robots.txt row, Q-FETCH-3): through the fetcher on
// computetest.FakeWeb's robots-*.example sites under the fake clock, and the parser's groups, wildcards and
// precedence on their own.

package sidecar_test

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A group naming ur-fetch disallows its path and nothing else, read once a day under the fake clock; rules for * do
// not bind it; 4xx means no rules; 5xx refuses the fetch robots_unavailable, keeps nothing and asks again next time;
// and a refused page is never requested.
func TestFetchRobots(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	robotsReads := func(host string) int {
		count := 0
		for _, path := range world.paths(host) {
			if path == "/robots.txt" {
				count += 1
			}
		}
		return count
	}

	// a group naming ur-fetch
	if _, err := world.get("https://robots-urfetch.example/"); err != nil {
		t.Fatal(err)
	}
	if _, err := world.get("https://robots-urfetch.example/private"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsDisallowed {
		t.Errorf("a path the group naming ur-fetch disallows: %v", err)
	}
	if _, err := world.get("https://robots-urfetch.example/private?page=2"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsDisallowed {
		t.Errorf("the path with a query: %v", err)
	}
	if paths := world.paths("robots-urfetch.example"); !slices.Equal(paths, []string{"/robots.txt", "/"}) {
		t.Errorf("served %v: robots.txt once, the disallowed path never", paths)
	}
	// a day later it is read again
	world.clock.Advance(world.settings.RobotsKeepTimeout)
	if _, err := world.get("https://robots-urfetch.example/"); err != nil || robotsReads("robots-urfetch.example") != 2 {
		t.Errorf("a day later: %d reads, %v", robotsReads("robots-urfetch.example"), err)
	}
	// the same name over plain http is another site, with its own robots.txt
	if _, err := world.get("http://robots-urfetch.example/private"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsDisallowed ||
		robotsReads("robots-urfetch.example") != 3 {
		t.Errorf("over http: %d reads, %v", robotsReads("robots-urfetch.example"), err)
	}

	// rules for * do not bind ur-fetch, and neither does a robots.txt that allows all
	for _, host := range []string{"robots-star.example", "robots-allow.example"} {
		for _, path := range []string{"/", "/private"} {
			if _, err := world.get("https://" + host + path); err != nil {
				t.Errorf("%s%s: %v", host, path, err)
			}
		}
	}

	// 4xx: no rules
	if _, err := world.get("https://robots-404.example/private"); err != nil {
		t.Errorf("a robots.txt that is not there: %v", err)
	}
	if _, err := world.get("https://robots-404.example/"); err != nil || robotsReads("robots-404.example") != 1 {
		t.Errorf("a 404 is kept: %d reads, %v", robotsReads("robots-404.example"), err)
	}

	// 5xx: refused, nothing kept, asked again
	for i := 1; i <= 2; i += 1 {
		if _, err := world.get("https://robots-500.example/"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsUnavailable {
			t.Errorf("a robots.txt answering 500: %v", err)
		}
		if robotsReads("robots-500.example") != i {
			t.Errorf("fetch %d read robots.txt %d times", i, robotsReads("robots-500.example"))
		}
	}
	if paths := world.paths("robots-500.example"); slices.Contains(paths, "/") {
		t.Errorf("a page behind an unread robots.txt was requested: %v", paths)
	}
	world.noNonPublicDial()
}

// A robots.txt that redirects into private space is unavailable, and its page refused; one that redirects within the
// site is followed; one the time cap ends is the fetch's timeout.
func TestFetchRobotsReadChecked(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	add := func(name string, addr string, robots *computetest.FakeWebPage) {
		world.web.AddSite(&computetest.FakeWebSite{
			Name:    name,
			Answers: [][]netip.Addr{{netip.MustParseAddr(addr)}},
			Pages: map[string]*computetest.FakeWebPage{
				"/robots.txt": robots,
				"/moved.txt":  {ContentType: "text/plain", Body: []byte("User-agent: ur-fetch\nDisallow: /\n")},
				"/":           {ContentType: "text/plain", Body: []byte("public")},
			},
		})
	}
	add("robots-private.example", "198.51.100.60", &computetest.FakeWebPage{Status: 302, Header: map[string]string{"Location": "http://10.0.0.5/robots.txt"}})
	add("robots-moved.example", "198.51.100.61", &computetest.FakeWebPage{Status: 301, Header: map[string]string{"Location": "/moved.txt"}})
	if _, err := world.get("https://robots-private.example/"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsUnavailable {
		t.Errorf("robots.txt redirected into private space: %v", err)
	}
	if _, err := world.get("https://robots-moved.example/"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsDisallowed {
		t.Errorf("robots.txt moved within the site: %v", err)
	}

	stall := world.web.Stall("robots-stall.example", "/robots.txt")
	done := make(chan error, 1)
	go func() {
		_, err := world.get("https://robots-stall.example/")
		done <- err
	}()
	select {
	case <-stall.Reached():
	case <-time.After(testFetchWait):
		t.Fatal("robots.txt was never asked for")
	}
	world.clock.Advance(world.settings.FetchTimeout)
	select {
	case err := <-done:
		if code := sidecar.FetchCodeOf(err); code != sidecar.FetchCodeTimeout {
			t.Errorf("robots.txt that stalls past the time cap: %v", err)
		}
	case <-time.After(testFetchWait):
		t.Fatal("the time cap did not end the fetch")
	}
	stall.Release()
	world.noNonPublicDial()
}

// A clock that holds back what is set for a time, and lets what is set for a length run: the word of a fetch's whole cap
// not heard yet, and that of its robots.txt read's own cap heard.
type testFetchCapUnheardClock struct {
	*sidecartest.FakeClock
	// the calls held back once their time came
	unheard chan func()
}

// See sidecar.ClockAt.
func (self *testFetchCapUnheardClock) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	return self.FakeClock.AfterFuncAt(at, func() { self.unheard <- function })
}

// The whole cap and the robots.txt read's own pass together, as in an app that was frozen past both, and the read's is
// heard first: the fetch is out of time, not refused for its site's robots.txt.
func TestFetchRobotsReadCapHeardFirst(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	clock := &testFetchCapUnheardClock{FakeClock: world.clock, unheard: make(chan func(), 1)}
	client, err := sidecar.NewFetchClient(&sidecar.FetchClientArgs{
		Settings: world.settings,
		Version:  "2026.11.30-1",
		RootCAs:  world.web.RootCAs(),
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.client = client
	held := world.heldRobotsSite("robots-late.example", 200, "User-agent: *\nAllow: /\n")
	defer held.Release()
	done := make(chan error, 1)
	go func() {
		_, err := world.get("https://robots-late.example/")
		done <- err
	}()
	select {
	case <-held.Reached():
	case <-time.After(testFetchWait):
		t.Fatal("robots.txt was never asked for")
	}
	world.clock.Advance(world.settings.FetchTimeout)
	select {
	case <-clock.unheard:
	default:
		t.Fatal("the fetch's whole cap did not pass")
	}
	select {
	case err := <-done:
		if code := sidecar.FetchCodeOf(err); code != sidecar.FetchCodeTimeout {
			t.Errorf("a fetch past its time cap: %v", err)
		}
	case <-time.After(testFetchWait):
		t.Fatal("the read's own cap did not end the fetch")
	}
	if paths := world.paths("robots-late.example"); !slices.Equal(paths, []string{"/robots.txt"}) {
		t.Errorf("served %v, wanted robots.txt alone", paths)
	}
}

// The parser: groups naming ur-fetch combined and every other ignored; the product token's prefix and case; rules
// before any group ignored; * and $; the longest match wins, Allow on a tie; an empty Disallow matches nothing;
// percent-encoding normalized; /robots.txt always allowed; past the rule cap every path disallowed, and a pattern past
// its cap cut for a Disallow and dropped for an Allow.
func TestFetchRobotsRules(t *testing.T) {
	settings := sidecar.DefaultFetchSettings()
	body := "Disallow: /before-any-group\n" +
		"User-agent: *\n" +
		"Disallow: /\n" +
		"\n" +
		"User-agent: otherbot\n" +
		"User-agent: UR-Fetch/2.0 # a version past the token\n" +
		"Disallow: /private\n" +
		"Allow: /private/open\n" +
		"Disallow: /*.pdf$\n" +
		"Disallow: /search*q=\n" +
		"Disallow:\n" +
		"Allow: /same\n" +
		"Disallow: /same\n" +
		"Disallow: /caf%c3%a9\n" +
		"Disallow: /%7Euser\n" +
		"\r\n" +
		"User-agent: ur-fetch\r\n" +
		"Disallow: /second-group\r\n"
	rules := sidecar.ParseFetchRobotsRules([]byte("\xef\xbb\xbf"+body), settings)
	cases := []struct {
		path    string
		allowed bool
	}{
		{path: "/", allowed: true},
		{path: "/before-any-group", allowed: true},
		{path: "/private", allowed: false},
		{path: "/private/x", allowed: false},
		{path: "/private/open/x", allowed: true},
		{path: "/paper.pdf", allowed: false},
		{path: "/paper.pdf?x=1", allowed: true},
		{path: "/a/b.pdf", allowed: false},
		{path: "/search?q=x", allowed: false},
		{path: "/search?page=1", allowed: true},
		{path: "/same", allowed: true},
		{path: "/caf%C3%A9", allowed: false},
		{path: "/café", allowed: false},
		{path: "/~user/page", allowed: false},
		{path: "/second-group", allowed: false},
		{path: "/robots.txt", allowed: true},
	}
	for _, c := range cases {
		if rules.Allowed(c.path) != c.allowed {
			t.Errorf("%s: allowed %t", c.path, !c.allowed)
		}
	}
	if !sidecar.ParseFetchRobotsRules([]byte("User-agent: *\nDisallow: /\n"), settings).Allowed("/x") {
		t.Error("a * group bound ur-fetch")
	}
	if !sidecar.ParseFetchRobotsRules([]byte("User-agent: ur-fetcher\nDisallow: /\n"), settings).Allowed("/x") {
		t.Error("a longer token bound ur-fetch")
	}

	// past the rule cap, every path is disallowed
	settings.RobotsRuleMaxCount = 3
	many := "User-agent: ur-fetch\n" + strings.Repeat("Disallow: /x\n", 4)
	if over := sidecar.ParseFetchRobotsRules([]byte(many), settings); over.Allowed("/anything") || !over.Allowed("/robots.txt") {
		t.Error("rules past the cap left a path allowed")
	}
	// a pattern past its cap: a Disallow cut, which disallows more; an Allow dropped
	settings = sidecar.DefaultFetchSettings()
	settings.RobotsPatternMaxByteCount = 8
	long := sidecar.ParseFetchRobotsRules([]byte("User-agent: ur-fetch\nDisallow: /abcdefghijkl\nAllow: /zzzzzzzzzzzz\nDisallow: /zz\n"), settings)
	if long.Allowed("/abcdefg-other") || long.Allowed("/zzzzzzzzzzzz") {
		t.Error("a long pattern failed open")
	}
	// only the first RobotsMaxByteCount bytes are read
	settings = sidecar.DefaultFetchSettings()
	settings.RobotsMaxByteCount = 40
	cut := sidecar.ParseFetchRobotsRules([]byte("User-agent: ur-fetch\nDisallow: /early\n"+strings.Repeat("#", 40)+"\nDisallow: /late\n"), settings)
	if cut.Allowed("/early") || !cut.Allowed("/late") {
		t.Error("the byte cap")
	}
}

// The keep holds at most its sites and bytes, the site read longest ago going first and read again at its next fetch;
// a second fetch of a site waits for the first's read rather than reading again.
func TestFetchRobotsKeepBounds(t *testing.T) {
	settings := sidecar.DefaultFetchSettings()
	settings.RobotsSiteMaxCount = 2
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	robots := sidecar.NewFetchRobots(settings, clock)
	read := func(ctx context.Context, robotsUrl *url.URL) (int, []byte, error) {
		return 200, []byte("User-agent: ur-fetch\nDisallow: /private\n"), nil
	}
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		target := &url.URL{Scheme: "https", Host: host, Path: "/"}
		if err := robots.Check(context.Background(), target, read, nil); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Second)
	}
	if sites, byteCount := robots.Kept(); sites != 2 || byteCount != 2*int64(len("/private")) {
		t.Errorf("kept %d sites, %d bytes", sites, byteCount)
	}
	// the first site went: its next fetch reads again
	before := robots.ReadCount()
	if err := robots.Check(context.Background(), &url.URL{Scheme: "https", Host: "one.example", Path: "/"}, read, nil); err != nil || robots.ReadCount() != before+1 {
		t.Errorf("the evicted site: %d reads, %v", robots.ReadCount()-before, err)
	}
	if err := robots.Check(context.Background(), &url.URL{Scheme: "https", Host: "three.example", Path: "/"}, read, nil); err != nil || robots.ReadCount() != before+1 {
		t.Errorf("a kept site read again: %v", err)
	}

	// a read in flight: a second check of the site waits for it
	release := make(chan struct{})
	started := make(chan struct{})
	slow := func(ctx context.Context, robotsUrl *url.URL) (int, []byte, error) {
		close(started)
		<-release
		return 200, []byte("User-agent: ur-fetch\nDisallow: /private\n"), nil
	}
	target := &url.URL{Scheme: "https", Host: "four.example", Path: "/private"}
	first := make(chan error, 1)
	go func() { first <- robots.Check(context.Background(), target, slow, nil) }()
	<-started
	second := make(chan error, 1)
	go func() {
		second <- robots.Check(context.Background(), target, func(ctx context.Context, robotsUrl *url.URL) (int, []byte, error) {
			t.Error("the second check read robots.txt again")
			return 500, nil, nil
		}, nil)
	}()
	close(release)
	for _, done := range []chan error{first, second} {
		select {
		case err := <-done:
			if sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsDisallowed {
				t.Errorf("a check of the disallowed path: %v", err)
			}
		case <-time.After(testFetchWait):
			t.Fatal("a check did not end")
		}
	}
}

// Adds a site whose robots.txt answers status and body once the test releases the answer.
func (self *testFetchWorld) heldRobotsSite(name string, status int, body string) *computetest.ScriptedStall {
	held := computetest.NewScriptedStall(0)
	self.web.AddSite(&computetest.FakeWebSite{
		Name:    name,
		Answers: [][]netip.Addr{{netip.MustParseAddr("198.51.100.90")}},
		Pages: map[string]*computetest.FakeWebPage{
			"/robots.txt": {Status: status, ContentType: "text/plain", Body: []byte(body), Stall: held, StallBeforeHeaders: true},
			"/":           {ContentType: "text/plain", Body: []byte("a page")},
		},
	})
	return held
}

// A site whose robots.txt fails while eight fetches wait for it: it is asked once, all eight are refused, and the next
// fetch asks again (DESIGN-THIRD-PASS §53.4).
func TestFetchRobotsFailureShared(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	held := world.heldRobotsSite("failing.example", 500, "unavailable")
	refused := make(chan error, 8)
	for range cap(refused) {
		go func() {
			_, err := world.get("https://failing.example/")
			refused <- err
		}()
	}
	sidecar.AwaitFetchRobotsReadersForTest(t, world.client, "https://failing.example/", cap(refused))
	held.Release()
	for range cap(refused) {
		if err := <-refused; sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsUnavailable {
			t.Errorf("a waiting fetch: %v", err)
		}
	}
	if paths := world.paths("failing.example"); !slices.Equal(paths, []string{"/robots.txt"}) {
		t.Errorf("served %v, wanted one robots.txt", paths)
	}
	if _, err := world.get("https://failing.example/"); sidecar.FetchCodeOf(err) != sidecar.FetchCodeRobotsUnavailable {
		t.Errorf("the next fetch: %v", err)
	}
	if paths := world.paths("failing.example"); !slices.Equal(paths, []string{"/robots.txt", "/robots.txt"}) {
		t.Errorf("the next fetch did not ask again: %v", paths)
	}
}

// The fetch reading a site's robots.txt gives up while another waits for it: the read goes on, through a session kept
// open for it, and the other fetch gets its page.
func TestFetchRobotsReaderLeaves(t *testing.T) {
	world := newTestFetchWorld(t, nil)
	held := world.heldRobotsSite("slow.example", 200, "User-agent: *\nAllow: /\n")
	sessions := []*testFetchSession{}
	outcomes := []chan error{}
	cancels := []context.CancelFunc{}
	for i := range 2 {
		session := &testFetchSession{web: world.web, settings: world.settings}
		ctx, cancel := context.WithTimeout(context.Background(), testFetchWait)
		defer cancel()
		outcome := make(chan error, 1)
		go func() {
			_, err := world.client.GetOpening(ctx, "https://slow.example/", func(ctx context.Context) (sidecar.FetchSession, error) {
				return session, nil
			})
			outcome <- err
		}()
		sessions, outcomes, cancels = append(sessions, session), append(outcomes, outcome), append(cancels, cancel)
		sidecar.AwaitFetchRobotsReadersForTest(t, world.client, "https://slow.example/", i+1)
	}
	<-held.Reached()
	cancels[0]()
	if err := <-outcomes[0]; !errors.Is(err, context.Canceled) {
		t.Errorf("the fetch that gave up: %v", err)
	}
	if sessions[0].ended() {
		t.Error("the session was closed under a read another fetch waits for")
	}
	held.Release()
	if err := <-outcomes[1]; err != nil {
		t.Errorf("the fetch that waited: %v", err)
	}
	if paths := world.paths("slow.example"); !slices.Equal(paths, []string{"/robots.txt", "/"}) {
		t.Errorf("served %v", paths)
	}
	if !sessions[0].ended() || !sessions[1].ended() {
		t.Error("a session was left open")
	}
}
