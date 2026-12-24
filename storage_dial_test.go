//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The dialer's transport and holder link (storage_dial.go): no Authorization, Cookie or Proxy-Authorization reaches
// the holder, every request goes to http://evs-store.invalid over a StoreOpen kind 1 stream, HTTP/1.1 alone, at most
// Storage.StreamCount streams at once; and the link goes offline on no listener, answering ErrStorageHolderOffline at
// once, redials at HolderRetryInterval doubling to HolderRetryMaxInterval on a fake clock, and Retry redials at once.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A holder served over net.Pipe: each dial writes the StoreOpen header, as DialStoreHolder does, and the far end reads
// it and serves handler on an HTTP/1.1 server.
type testStorageHolder struct {
	t        testing.TB
	handler  http.Handler
	listener *storageStreamListener
	server   *http.Server

	stateLock sync.Mutex
	dials     int
}

func newTestStorageHolder(t testing.TB, handler http.Handler) *testStorageHolder {
	holder := &testStorageHolder{t: t, handler: handler, listener: newStorageStreamListener()}
	holder.server = &http.Server{Handler: handler}
	go holder.server.Serve(holder.listener)
	t.Cleanup(func() {
		holder.listener.Close()
		holder.server.Close()
	})
	return holder
}

func (self *testStorageHolder) dial(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
	self.stateLock.Lock()
	self.dials += 1
	self.stateLock.Unlock()
	dialerEnd, holderEnd := net.Pipe()
	go func() {
		read, err := ReadStoreOpen(holderEnd)
		if err != nil || read != kind {
			self.t.Errorf("header %v, %v", read, err)
			holderEnd.Close()
			return
		}
		if err := self.listener.handoff(holderEnd); err != nil {
			holderEnd.Close()
		}
	}()
	if err := WriteStoreOpenHeader(dialerEnd, kind); err != nil {
		return nil, err
	}
	return dialerEnd, nil
}

func (self *testStorageHolder) dialCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dials
}

func TestStorageDialTransportStripsEveryToken(t *testing.T) {
	seen := make(chan *http.Request, 1)
	holder := newTestStorageHolder(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		seen <- request
		io.WriteString(w, "ok")
	}))
	transport, err := NewStorageTransport(&StorageTransportArgs{Dial: holder.dial})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	request, err := http.NewRequest(http.MethodGet, StorageServiceUrl+"/evs/v1/heads", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer an-evs-token")
	request.Header.Set("Cookie", "session=1")
	request.Header.Set("Proxy-Authorization", "Basic x")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	got := testSocketAwait(t, seen, "the holder's request")
	if string(body) != "ok" || got.ProtoMajor != 1 || got.Host != "evs-store.invalid" {
		t.Fatalf("%q, %s, %s", body, got.Proto, got.Host)
	}
	for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		if got.Header.Get(name) != "" {
			t.Errorf("%s reached the holder", name)
		}
	}
	// the caller's own request is left as it was
	if request.Header.Get("Authorization") == "" {
		t.Errorf("the caller's request was changed")
	}
	// any other origin is refused unsent
	for _, url := range []string{"http://api.example/evs/v1/heads", "https://evs-store.invalid/evs/v1/heads"} {
		other, _ := http.NewRequest(http.MethodGet, url, nil)
		if _, err := transport.RoundTrip(other); err == nil {
			t.Errorf("%s was sent", url)
		}
	}
	if holder.dialCount() != 1 {
		t.Errorf("%d dials", holder.dialCount())
	}
}

func TestStorageDialTransportHoldsStreamCount(t *testing.T) {
	settings := DefaultSidecarStorageSettings()
	settings.StreamCount = 2
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	holder := newTestStorageHolder(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		entered <- struct{}{}
		<-release
	}))
	transport, err := NewStorageTransport(&StorageTransportArgs{Dial: holder.dial, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	var done sync.WaitGroup
	for range 4 {
		done.Add(1)
		go func() {
			defer done.Done()
			response, err := client.Get(StorageServiceUrl + "/evs/v1/heads")
			if err != nil {
				t.Error(err)
				return
			}
			response.Body.Close()
		}()
	}
	testSocketAwait(t, entered, "a request")
	testSocketAwait(t, entered, "a second request")
	close(release)
	done.Wait()
	if 2 < holder.dialCount() {
		t.Fatalf("%d streams for a limit of 2", holder.dialCount())
	}
}

func TestStorageDialHolderLinkAwayPath(t *testing.T) {
	clock := newTestArmedClock()
	settings := DefaultSidecarStorageSettings()
	var stateLock sync.Mutex
	away := true
	dials := 0
	dialed := make(chan struct{}, 64)
	holder := newTestStorageHolder(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {}))
	dial := func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		stateLock.Lock()
		dials += 1
		isAway := away
		stateLock.Unlock()
		defer func() { dialed <- struct{}{} }()
		if isAway {
			return nil, &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
		}
		return holder.dial(ctx, kind)
	}
	link, err := NewStorageHolderLink(&StorageHolderLinkArgs{Dial: dial, Settings: settings, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if _, err := link.Dial(t.Context(), protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, ErrStorageHolderOffline) || !link.Offline() {
		t.Fatalf("no listener: %v, offline %v", err, link.Offline())
	}
	testSocketAwait(t, dialed, "the first dial")
	// offline answers at once, dialing nothing
	if _, err := link.Dial(t.Context(), protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, ErrStorageHolderOffline) {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: link.Transport()}).Get(StorageServiceUrl + "/evs/v1/heads")
	if err == nil {
		response.Body.Close()
		t.Fatal("an offline link sent a request")
	}
	stateLock.Lock()
	if dials != 1 {
		t.Fatalf("%d dials while offline", dials)
	}
	stateLock.Unlock()
	// the background redials: 30 s doubling to 10 min
	for _, wait := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute} {
		clock.awaitArmed(t, wait)
		clock.advance(wait)
		testSocketAwait(t, dialed, "a redial")
	}
	// Retry redials at once, and a holder that answers brings the link back
	stateLock.Lock()
	away = false
	stateLock.Unlock()
	changed := link.Changed()
	if err := link.Retry(t.Context()); err != nil {
		t.Fatal(err)
	}
	testSocketAwait(t, changed, "the link's change")
	if link.Offline() {
		t.Fatal("still offline")
	}
	response, err = (&http.Client{Transport: link.Transport()}).Get(StorageServiceUrl + "/evs/v1/heads")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	// another error leaves the link online
	other := errors.New("a dispatcher error")
	link2, err := NewStorageHolderLink(&StorageHolderLinkArgs{Dial: func(context.Context, protocol.StoreOpenKind) (net.Conn, error) { return nil, other }, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer link2.Close()
	if _, err := link2.Dial(t.Context(), protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, other) || link2.Offline() {
		t.Fatalf("%v, offline %v", err, link2.Offline())
	}
	if !strings.Contains(StorageServiceUrl, storageServiceHost) {
		t.Fatal(StorageServiceUrl)
	}
}

// After a long sleep of the holder the redials stand ten minutes apart. Somebody who then asks for what only the holder
// has brings them to 1 s, doubling to 30 s, for as long as they go on asking and a minute past it, asking often bringing
// none forward; then the long schedule goes on where it stood. Nobody waits for a call that is not marked.
func TestStorageDialHolderLinkRedialsSoonWhileSomebodyWaits(t *testing.T) {
	clock := newTestArmedClock()
	dialed := make(chan struct{}, 64)
	link, err := NewStorageHolderLink(&StorageHolderLinkArgs{Clock: clock, Dial: func(context.Context, protocol.StoreOpenKind) (net.Conn, error) {
		defer func() { dialed <- struct{}{} }()
		return nil, &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	redialsAfter := func(waits ...time.Duration) {
		t.Helper()
		for _, wait := range waits {
			clock.awaitArmed(t, wait)
			clock.advance(wait)
			testSocketAwait(t, dialed, "a redial")
		}
	}
	link.Await()
	if _, err := link.Dial(t.Context(), protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, ErrStorageHolderOffline) {
		t.Fatal(err)
	}
	testSocketAwait(t, dialed, "the first dial")
	redialsAfter(30*time.Second, time.Minute, 2*time.Minute, 4*time.Minute, 8*time.Minute)
	clock.awaitArmed(t, 10*time.Minute)
	clock.advance(time.Minute)

	// asked once: the short schedule for a minute, and the long one after it, no sooner than it stood
	link.Await()
	redialsAfter(time.Second, 2*time.Second, 4*time.Second, 8*time.Second, 16*time.Second, 30*time.Second)
	redialsAfter(10 * time.Minute)
	clock.awaitArmed(t, 10*time.Minute)

	// asked again and again: 30 s apart at most, and no closer for the asking
	link.Await()
	for _, wait := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second} {
		clock.awaitArmed(t, wait)
		link.Await()
		clock.advance(wait)
		testSocketAwait(t, dialed, "a redial")
	}
}

// A spent network's dial, quota since no relayed path may carry it (§20.6; QD-1573), makes the link offline as an away
// holder does, its error naming both, so the device works from its cache and its queue; the first background redial
// that finds the network reopened brings the link back.
func TestStorageDialHolderLinkSpentIsAway(t *testing.T) {
	clock := newTestArmedClock()
	settings := DefaultSidecarStorageSettings()
	var stateLock sync.Mutex
	spent := true
	dialed := make(chan struct{}, 8)
	holder := newTestStorageHolder(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {}))
	dial := func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		stateLock.Lock()
		isSpent := spent
		stateLock.Unlock()
		defer func() { dialed <- struct{}{} }()
		if isSpent {
			return nil, &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketQuota}}
		}
		return holder.dial(ctx, kind)
	}
	link, err := NewStorageHolderLink(&StorageHolderLinkArgs{Dial: dial, Settings: settings, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if _, err := link.Dial(t.Context(), protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, ErrStorageHolderOffline) || !errors.Is(err, ErrSocketQuota) || !link.Offline() {
		t.Fatalf("spent: %v, offline %v", err, link.Offline())
	}
	testSocketAwait(t, dialed, "the first dial")
	stateLock.Lock()
	spent = false
	stateLock.Unlock()
	changed := link.Changed()
	clock.awaitArmed(t, settings.HolderRetryInterval)
	clock.advance(settings.HolderRetryInterval)
	testSocketAwait(t, dialed, "the redial")
	testSocketAwait(t, changed, "the link's change")
	if link.Offline() {
		t.Fatal("still offline once the network reopened")
	}
}

func TestStorageDialHolderNeedsAStore(t *testing.T) {
	genesis := make([]byte, 32)
	for _, holder := range []*StorageHolder{
		nil,
		{Mark: SocketStoreAppModeIsland, StoreGenesis: genesis},
		{SidecarId: testSocketId("h"), Mark: "http", StoreGenesis: genesis},
		{SidecarId: testSocketId("h"), Mark: SocketStoreAppModeIsland, StoreGenesis: genesis[:16]},
	} {
		if err := holder.check(); !errors.Is(err, ErrStorageHolderInvalid) {
			t.Errorf("%+v: %v", holder, err)
		}
	}
}
