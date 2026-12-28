//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"image/png"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A sender's server on loopback, and the way out to it: each name has the address given for it, a documentation one
// standing for a public one where none is, and every dial ends at the server. The way out checks nothing itself but the
// network's own addresses, so what is refused is refused by the load.
type testMailSentWeb struct {
	server  *httptest.Server
	picture []byte
	// the names with another address, and the network's own
	addresses map[string]string
	network   []netip.Prefix
	// what the way out answers in place of a session
	openErr error

	stateLock sync.Mutex
	opened    int
	closed    chan struct{}
	lookups   []string
	dials     []string
	requests  []string
	headers   []http.Header
	// how many times /busy answers so, and the requests to /held at once now and at most
	busy    int
	held    int
	heldMax int
	release chan struct{}
}

func newTestMailSentWeb(t *testing.T, client *MailClient) *testMailSentWeb {
	t.Helper()
	web := &testMailSentWeb{
		picture: testMailSentPng(t, testMailSentHalves(20, 10)), addresses: map[string]string{}, closed: make(chan struct{}, 8), release: make(chan struct{}),
	}
	web.server = httptest.NewTLSServer(http.HandlerFunc(web.serve))
	t.Cleanup(web.server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(web.server.Certificate())
	fetcher, err := NewFetchClient(&FetchClientArgs{Version: "2026.12.15-1", RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	state := client.unsubscribeState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	state.egress = func() (*FetchClient, FetchSessionOpener, error) {
		return fetcher, func(ctx context.Context) (FetchSession, error) {
			web.stateLock.Lock()
			defer web.stateLock.Unlock()
			web.opened += 1
			if web.openErr != nil {
				return nil, web.openErr
			}
			return &testMailSentWebSession{web: web}, nil
		}, nil
	}
	return web
}

func (self *testMailSentWeb) serve(writer http.ResponseWriter, request *http.Request) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests = append(self.requests, request.Host+request.URL.RequestURI())
		self.headers = append(self.headers, request.Header.Clone())
	}()
	name, rest, _ := strings.Cut(strings.TrimPrefix(request.URL.Path, "/"), "/")
	switch name {
	case "hops":
		// so many redirects before the picture
		if count, _ := strconv.Atoi(rest); 0 < count {
			http.Redirect(writer, request, fmt.Sprintf("/hops/%d", count-1), http.StatusFound)
			return
		}
	case "to":
		http.Redirect(writer, request, request.URL.Query().Get("u"), http.StatusFound)
		return
	case "busy":
		self.stateLock.Lock()
		self.busy -= 1
		left := self.busy
		self.stateLock.Unlock()
		if 0 <= left {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	case "missing":
		writer.WriteHeader(http.StatusNotFound)
		return
	case "page":
		io.WriteString(writer, "<html>no picture</html>")
		return
	case "vast":
		writer.Header().Set("Content-Length", strconv.Itoa(DefaultMailSentPictureSettings().MaxByteCount+1))
		return
	case "held":
		self.stateLock.Lock()
		self.held += 1
		self.heldMax = max(self.heldMax, self.held)
		self.stateLock.Unlock()
		select {
		case <-self.release:
		case <-request.Context().Done():
		}
		self.stateLock.Lock()
		self.held -= 1
		self.stateLock.Unlock()
	}
	writer.Header().Set("Set-Cookie", "reader=7")
	writer.Write(self.picture)
}

func (self *testMailSentWeb) seen() (lookups []string, dials []string, requests []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lookups), slices.Clone(self.dials), slices.Clone(self.requests)
}

type testMailSentWebSession struct {
	web *testMailSentWeb
}

func (self *testMailSentWebSession) Exit() (Id, string) { return NewId(), "US" }

func (self *testMailSentWebSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	self.web.stateLock.Lock()
	defer self.web.stateLock.Unlock()
	self.web.lookups = append(self.web.lookups, host)
	addr, err := netip.ParseAddr(host)
	if err != nil {
		addr = netip.MustParseAddr("203.0.113.80")
		if other, ok := self.web.addresses[host]; ok {
			addr = netip.MustParseAddr(other)
		}
	}
	if slices.ContainsFunc(self.web.network, func(prefix netip.Prefix) bool { return prefix.Contains(addr) }) {
		return (&EgressAddressCheck{NetworkPrefixes: self.web.network}).CheckAll([]netip.Addr{addr})
	}
	return []netip.Addr{addr}, nil
}

func (self *testMailSentWebSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	self.web.stateLock.Lock()
	self.web.dials = append(self.web.dials, fmt.Sprintf("%s:%d %v", host, port, addrs))
	self.web.stateLock.Unlock()
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.web.server.Listener.Addr().String())
}

func (self *testMailSentWebSession) Close() error {
	self.web.closed <- struct{}{}
	return nil
}

// A mailbox holding one message, whose HTML is pictures at addresses.
func newTestMailSentWebWorld(t *testing.T, addresses ...string) (*mailReadTestWorld, MailMessageRef, *testMailSentWeb) {
	t.Helper()
	world := newMailReadTestWorldOf(t, testMailSentWebMessage(addresses...))
	return world, MailMessageRef{Month: world.month, Id: world.id}, newTestMailSentWeb(t, world.client)
}

func testMailSentWebMessage(addresses ...string) []byte {
	pictures := ""
	for _, address := range addresses {
		pictures += "<img src=\"" + address + "\">\n"
	}
	return []byte(strings.ReplaceAll(`From: Ada <ada@sender.example>
To: `+testMailIngestRecipient+`
Subject: Our spring news
Message-ID: <news@sender.example>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>The news.</p>
`+pictures, "\n", "\r\n"))
}

func testMailSentWebWait(t *testing.T, what string, is func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !is(); runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not come", what)
		}
	}
}

// Nothing is looked up or asked for before the person asks. Then each picture comes once, by https and through the way
// out alone, with nothing said but its address; and the load ends with the last of them.
func TestMailSentWebPicturesComeWhenAsked(t *testing.T) {
	world, ref, web := newTestMailSentWebWorld(t, "https://img.example.com/logo?reader=7", "http://img.example.com/plain", "https://img.example.com/hops/3")
	ctx := t.Context()
	message, err := world.client.ReadSent(ctx, ref)
	if err != nil || len(message.Pictures) != 3 || message.Pictures[0].Host != "img.example.com" || message.Pictures[0].Inside {
		t.Fatalf("the message %+v: %v", message, err)
	}
	if _, err := world.client.ReadSentPicture(ctx, ref, 1); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("a picture nobody asked for: %v", err)
	}
	if lookups, dials, _ := web.seen(); len(lookups)+len(dials)+web.opened != 0 {
		t.Fatalf("before the person asked, %v and %v", lookups, dials)
	}
	load, err := world.client.LoadSentPictures(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	for number := 1; number <= 3; number += 1 {
		image, err := world.client.ReadLoadedPicture(ctx, ref, load, number)
		if err != nil {
			t.Fatalf("picture %d: %v", number, err)
		}
		if picture, err := png.Decode(bytes.NewReader(image.Data)); err != nil || picture.Bounds().Dx() != 20 || image.Trust != MailTrustUntrusted {
			t.Errorf("picture %d is %+v: %v", number, image, err)
		}
	}
	select {
	case <-web.closed:
	case <-time.After(20 * time.Second):
		t.Error("the way out stays open after the last picture")
	}
	if _, err := world.client.ReadLoadedPicture(ctx, ref, load, 1); err == nil {
		t.Error("a load that is over answered")
	}
	_, dials, requests := web.seen()
	want := []string{"/logo?reader=7", "/plain", "/hops/3", "/hops/2", "/hops/1", "/hops/0"}
	for i := range want {
		want[i] = "img.example.com" + want[i]
	}
	if !slices.Equal(requests, want) || web.opened != 1 {
		t.Errorf("it asked %v by %d ways out", requests, web.opened)
	}
	// one after another by one connection, and http by https
	if !slices.Equal(dials, []string{"img.example.com:443 [203.0.113.80]"}) {
		t.Errorf("it dialed %v", dials)
	}
	for _, header := range web.headers {
		if names := slices.Sorted(maps.Keys(header)); !slices.Equal(names, []string{"Accept", "User-Agent"}) || header.Get("User-Agent") != mailSentWebUserAgent {
			t.Errorf("a request says %v", header)
		}
	}
}

// An address on this device, on a private network or on the network's own is never dialed: not where the message names
// it, not where a redirect goes to it, and not where a name turns out to be there.
func TestMailSentWebPicturesAskNoPrivateAddress(t *testing.T) {
	addresses := map[string]string{
		"names this device":              "https://127.0.0.1/a.png",
		"goes on to this device":         "https://img.example.com/to?u=https://127.0.0.1/a.png",
		"goes on to it by http":          "https://img.example.com/to?u=http://127.0.0.1:443/a.png",
		"a name for this device":         "https://here.example.com/a.png",
		"goes on to a name for it":       "https://img.example.com/to?u=https://here.example.com/a.png",
		"this device by its name":        "https://localhost/a.png",
		"another name of its own":        "https://img.localhost/a.png",
		"a private network":              "https://10.0.0.5/a.png",
		"a name on a private network":    "https://printer.example.com/a.png",
		"a link's own address":           "https://169.254.169.254/latest/meta-data",
		"a name on the link":             "https://link.example.com/a.png",
		"the network's own address":      "https://198.51.100.7/a.png",
		"a name of the network's own":    "https://files.example.com/a.png",
		"goes on to the network's own":   "https://img.example.com/to?u=https://files.example.com/a.png",
		"goes on to an IPv6 loopback":    "https://img.example.com/to?u=https://[::1]/a.png",
		"goes on to a mapped loopback":   "https://img.example.com/to?u=https://[::ffff:127.0.0.1]/a.png",
		"goes on to a file":              "https://img.example.com/to?u=file:///etc/hosts",
		"goes on with a password":        "https://img.example.com/to?u=https://me:secret@img.example.com/logo",
		"http on another port":           "http://img.example.com:8080/a.png",
		"goes on to http on another one": "https://img.example.com/to?u=http://img.example.com:8080/a.png",
	}
	names := slices.Sorted(maps.Keys(addresses))
	sources := []string{}
	for _, name := range names {
		sources = append(sources, addresses[name])
	}
	world, ref, web := newTestMailSentWebWorld(t, sources...)
	web.addresses = map[string]string{
		"here.example.com": "127.0.0.1", "printer.example.com": "192.168.1.9", "link.example.com": "169.254.10.1", "files.example.com": "198.51.100.8",
	}
	web.network = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	ctx := t.Context()
	load, err := world.client.LoadSentPictures(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		if _, err := world.client.ReadLoadedPicture(ctx, ref, load, i+1); !errors.Is(err, ErrMailSentPicture) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, dials, requests := web.seen()
	for _, dial := range dials {
		if dial != "img.example.com:443 [203.0.113.80]" {
			t.Errorf("it dialed %s", dial)
		}
	}
	for _, request := range requests {
		if !strings.HasPrefix(request, "img.example.com/to?") {
			t.Errorf("it asked for %s", request)
		}
	}
}

// What no later try can change is said once and for all, and what can is asked again in the same load.
func TestMailSentWebPicturesThatDoNotCome(t *testing.T) {
	world, ref, web := newTestMailSentWebWorld(t,
		"https://img.example.com/hops/4", "https://img.example.com/missing", "https://img.example.com/page", "https://img.example.com/vast",
		"https://img.example.com/busy", "https://img.example.com/held")
	settings := DefaultMailSentSettings()
	settings.Web.Timeout = testScaled(4 * time.Second)
	world.client.settings.Sent = settings
	web.busy = 1
	ctx := t.Context()
	load, err := world.client.LoadSentPictures(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	for number, name := range []string{1: "too many redirects", 2: "missing", 3: "no picture", 4: "too large"} {
		if name == "" {
			continue
		}
		if _, err := world.client.ReadLoadedPicture(ctx, ref, load, number); !errors.Is(err, ErrMailSentPicture) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := world.client.ReadLoadedPicture(ctx, ref, load, number); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%s, asked again: %v", name, err)
		}
	}
	if _, err := world.client.ReadLoadedPicture(ctx, ref, load, 5); !errors.Is(err, errMailSentPictureUnread) {
		t.Errorf("a busy server: %v", err)
	}
	if image, err := world.client.ReadLoadedPicture(ctx, ref, load, 5); err != nil || image.Width != 20 {
		t.Errorf("a server busy no more: %+v: %v", image, err)
	}
	if _, err := world.client.ReadLoadedPicture(ctx, ref, load, 6); !errors.Is(err, errMailSentPictureUnread) {
		t.Errorf("a server that never answers: %v", err)
	}
	for _, err := range []error{ErrMailSentPicture, errMailSentPictureUnread} {
		if strings.Contains(err.Error(), "example") {
			t.Errorf("an error names a host: %v", err)
		}
	}
}

// A load is over at its time, whatever still runs, and past its bytes; so few run at once; and the oldest of too many
// loads ends.
func TestMailSentWebPicturesAreBounded(t *testing.T) {
	sources := []string{}
	for i := range 6 {
		sources = append(sources, fmt.Sprintf("https://img.example.com/held/%d", i))
	}
	world, ref, web := newTestMailSentWebWorld(t, sources...)
	settings := DefaultMailSentSettings()
	settings.Web.Duration, settings.Web.AtOnceMaxCount, settings.Web.LoadMaxCount = testScaled(3*time.Second), 2, 2
	// longer than the load, so its end alone ends the pictures
	settings.Web.Timeout = testScaled(settings.Web.Timeout)
	world.client.settings.Sent = settings
	ctx := t.Context()
	start := func() Id {
		t.Helper()
		load, err := world.client.LoadSentPictures(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		return load
	}
	load := start()
	failed := make(chan error, len(sources))
	for number := range sources {
		go func() {
			_, err := world.client.ReadLoadedPicture(ctx, ref, load, number+1)
			failed <- err
		}()
	}
	for range sources {
		if err := <-failed; !errors.Is(err, errMailSentPictureUnread) {
			t.Errorf("past the load's time: %v", err)
		}
	}
	<-web.closed
	if web.stateLock.Lock(); web.heldMax != 2 {
		t.Errorf("%d were asked for at once", web.heldMax)
	}
	web.stateLock.Unlock()
	if _, err := world.client.ReadLoadedPicture(ctx, ref, load, 1); !errors.Is(err, errMailSentPictureUnread) {
		t.Errorf("a load past its time: %v", err)
	}

	close(web.release)
	settings.Web.Duration, settings.Web.MaxByteCount = time.Minute, int64(len(web.picture)+1)
	small := start()
	if _, err := world.client.ReadLoadedPicture(ctx, ref, small, 1); err != nil {
		t.Errorf("within the load's bytes: %v", err)
	}
	if _, err := world.client.ReadLoadedPicture(ctx, ref, small, 2); !errors.Is(err, ErrMailSentPicture) {
		t.Errorf("past the load's bytes: %v", err)
	}

	start()
	last := start()
	<-web.closed
	if _, err := world.client.ReadLoadedPicture(ctx, ref, small, 3); !errors.Is(err, errMailSentPictureUnread) {
		t.Errorf("the oldest of three loads: %v", err)
	}
	// the mailbox changed: no picture of the one before is asked for
	world.client.closeParts()
	<-web.closed
	<-web.closed
	if _, err := world.client.ReadLoadedPicture(ctx, ref, last, 1); err == nil {
		t.Error("a closed client's load answered")
	}
}

// Once the page is left nobody asks for the next picture, and the exit is let go long before the load's time. A picture
// that takes longer to come does not count as nobody asking.
func TestMailSentWebPicturesOfAPageThatIsLeft(t *testing.T) {
	world, ref, web := newTestMailSentWebWorld(t, "https://img.example.com/held/1", "https://img.example.com/logo")
	settings := DefaultMailSentSettings()
	settings.Web.Timeout, settings.Web.Duration = testScaled(settings.Web.Timeout), testScaled(settings.Web.Duration)
	world.client.settings.Sent = settings
	clock := newHarnessTestClock()
	world.client.clock = clock
	ctx := t.Context()
	load, err := world.client.LoadSentPictures(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	answered := make(chan error, 1)
	go func() {
		_, err := world.client.ReadLoadedPicture(ctx, ref, load, 1)
		answered <- err
	}()
	testMailSentWebWait(t, "the request", func() bool {
		web.stateLock.Lock()
		defer web.stateLock.Unlock()
		return web.held == 1
	})
	clock.Advance(5 * settings.Web.IdleTimeout)
	close(web.release)
	if err := <-answered; err != nil {
		t.Errorf("a picture that took its time: %v", err)
	}
	clock.Advance(settings.Web.IdleTimeout)
	select {
	case <-web.closed:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the exit is still held")
	}
	if _, err := world.client.ReadLoadedPicture(ctx, ref, load, 2); !errors.Is(err, errMailSentPictureUnread) {
		t.Errorf("a load that was left: %v", err)
	}
	if lookups, _, requests := web.seen(); len(requests) != 1 {
		t.Errorf("it asked %v, %v", lookups, requests)
	}
}

// On a person's own computer in the cloud whose way out is direct, a sender would see that computer's address: the way
// out for pictures is refused as where there is none, before a direct route is even built. An unsubscribe's stays.
func TestMailSentWebPicturesTakeNoDirectWayOut(t *testing.T) {
	sidecar := testComputeSidecar()
	components := newSidecarComputeComponents(sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchComponentName, newFetchComponent, closeFetchComponent),
		newSidecarComputeRegistration(fetchEnclaveComponentName, newFetchEnclaveComponent, nil),
	})
	sidecar.compute.Store(components)
	t.Cleanup(components.close)
	enclave := &testFetchEnclaveEgress{route: &WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeDirect}}
	remove, err := sidecar.InstallWebFetchEnclaveEgress(enclave)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	component, err := sidecarComputeComponent[fetchEnclaveComponent](sidecar, fetchEnclaveComponentName)
	if err != nil {
		t.Fatal(err)
	}
	directs := 0
	refused := errors.New("the direct route was asked for")
	component.newDirect = func() (ServiceEgressDialer, error) {
		directs += 1
		return nil, refused
	}
	route := testFetchEnclavePolicyRoute()
	if _, err := sidecar.fetchExitOpener(route)(t.Context()); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable || errors.Is(err, refused) || directs != 0 {
		t.Errorf("a direct way out: %v, asked for %d times", err, directs)
	}
	if _, err := sidecar.fetchSessionOpener(route)(t.Context()); !errors.Is(err, refused) || directs != 1 {
		t.Errorf("an unsubscribe's way out: %v, asked for %d times", err, directs)
	}
	// by an exit it goes on to the Sidecar's own egress, which knows no network here
	enclave.set(&WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeAuto}, nil)
	if _, err := sidecar.fetchExitOpener(route)(t.Context()); SidecarEgressCodeOf(err) != SidecarEgressCodeNetworkUnknown || directs != 1 {
		t.Errorf("an enclave's exits: %v, the direct route asked for %d times", err, directs)
	}
}

// Without a way out there are no pictures, and nothing is asked in another way.
func TestMailSentWebPicturesNeedAWayOut(t *testing.T) {
	world, ref, web := newTestMailSentWebWorld(t, "https://img.example.com/logo")
	ctx := t.Context()
	for _, vector := range []struct {
		openErr error
		want    error
	}{
		{openErr: sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "no egress"), want: ErrMailSentPicturesOff},
		{openErr: sidecarEgressRefusal(SidecarEgressCodeTimeout, nil, "no exit in time"), want: errMailSentPictureUnread},
	} {
		web.openErr = vector.openErr
		if _, err := world.client.LoadSentPictures(ctx, ref); !errors.Is(err, vector.want) {
			t.Errorf("%v: %v", vector.openErr, err)
		}
	}
	state := world.client.unsubscribeState()
	state.stateLock.Lock()
	state.egress = nil
	state.stateLock.Unlock()
	if _, err := world.client.LoadSentPictures(ctx, ref); !errors.Is(err, ErrMailSentPicturesOff) {
		t.Errorf("no Sidecar: %v", err)
	}
	if lookups, dials, requests := web.seen(); len(lookups)+len(dials)+len(requests) != 0 {
		t.Errorf("it asked %v, %v, %v", lookups, dials, requests)
	}
	if _, err := world.client.LoadSentPictures(ctx, MailMessageRef{Month: ref.Month, Id: NewId()}); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("a message that is not there: %v", err)
	}
	inside, insideRef := newTestMailSentWorld(t)
	inside.client.settings.Sent = DefaultMailSentSettings()
	if _, err := inside.client.LoadSentPictures(ctx, insideRef); !errors.Is(err, ErrMailSentPicturesOff) {
		t.Errorf("a client no Sidecar bound: %v", err)
	}
}

// A message erased while its pictures load: nothing more is asked of its sender.
func TestMailSentWebPicturesOfAnErasedMessage(t *testing.T) {
	world, ref, web := newTestMailSentWebWorld(t, "https://img.example.com/logo", "https://img.example.com/other")
	load, err := world.client.LoadSentPictures(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	world.store.erase(ref.Month, ref.Id)
	if _, err := world.client.ReadLoadedPicture(t.Context(), ref, load, 1); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("an erased message's picture: %v", err)
	}
	<-web.closed
	if _, err := world.client.LoadSentPictures(t.Context(), ref); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("an erased message's pictures: %v", err)
	}
	if _, dials, _ := web.seen(); len(dials) != 0 {
		t.Errorf("it dialed %v", dials)
	}
}

// An agent that reads a message tells its sender nothing: no name is looked up, and no way out is opened. Nor does the
// person's page until they ask.
func TestMailSentWebPicturesAreNoAgents(t *testing.T) {
	world, ref, web := newTestMailSentWebWorld(t, "https://img.example.com/logo")
	ctx := t.Context()
	read, err := world.read(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read.Text, "The news.") {
		t.Errorf("an agent read %q", read.Text)
	}
	if _, err := world.client.ReadMessage(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.ReadSent(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if lookups, dials, requests := web.seen(); len(lookups)+len(dials)+len(requests)+web.opened != 0 {
		t.Errorf("reading the message asked %v, %v, %v", lookups, dials, requests)
	}
}

// For a paired device the receiver asks, by its own way out, and the paired one keeps no picture.
func TestMailSentWebPicturesThroughThePairing(t *testing.T) {
	pair := newMailRemoteTestPairOf(t, testMailSentWebMessage("https://img.example.com/logo", "https://127.0.0.1/a.png", "https://img.example.com/held"))
	device := pair.paired.client
	here, there := newTestMailSentWeb(t, device), newTestMailSentWeb(t, pair.receiver.client)
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	ctx := t.Context()
	message, err := device.ReadSent(ctx, ref)
	if err != nil || len(message.Pictures) != 3 || message.Pictures[0].address != "" {
		t.Fatalf("the message %+v: %v", message, err)
	}
	load, err := device.LoadSentPictures(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	count, byteCount := device.remoteCache().Usage()
	image, err := device.ReadLoadedPicture(ctx, ref, load, 1)
	if err != nil || image.Width != 20 || image.Trust != MailTrustUntrusted {
		t.Fatalf("the picture %+v: %v", image, err)
	}
	if _, err := png.Decode(bytes.NewReader(image.Data)); err != nil {
		t.Error(err)
	}
	if _, err := device.ReadLoadedPicture(ctx, ref, load, 2); !errors.Is(err, ErrMailSentPicture) {
		t.Errorf("a picture on the receiver itself: %v", err)
	}
	if nowCount, nowByteCount := device.remoteCache().Usage(); nowCount != count || nowByteCount != byteCount {
		t.Errorf("%d replies were kept, then %d", count, nowCount)
	}
	if here.opened != 0 || there.opened != 1 {
		t.Errorf("%d ways out here and %d at the receiver", here.opened, there.opened)
	}
	// a page that closes ends what it waits for, at the receiver too
	readCtx, cancel := context.WithCancel(ctx)
	left := make(chan error, 1)
	go func() {
		_, err := device.ReadLoadedPicture(readCtx, ref, load, 3)
		left <- err
	}()
	held := func(count int) func() bool {
		return func() bool {
			there.stateLock.Lock()
			defer there.stateLock.Unlock()
			return there.held == count
		}
	}
	testMailSentWebWait(t, "the request", held(1))
	cancel()
	if err := <-left; err == nil {
		t.Error("a page that closed was answered")
	}
	testMailSentWebWait(t, "its end", held(0))

	there.openErr = sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "no egress")
	if _, err := device.LoadSentPictures(ctx, ref); !errors.Is(err, ErrMailSentPicturesOff) {
		t.Errorf("a receiver with no way out: %v", err)
	}
	pair.link.set(false, true)
	if _, err := device.ReadLoadedPicture(ctx, ref, load, 1); err == nil {
		t.Error("a picture from the web is kept here")
	}
}
