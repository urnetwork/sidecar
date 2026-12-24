package goapp

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A session that answers one address for every host and dials the test's server.
type testModuleSession struct {
	server     string
	dialCount  atomic.Int64
	closeCount atomic.Int64
	hosts      chan string
}

func (self *testModuleSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	self.hosts <- host
	return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
}

func (self *testModuleSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	self.dialCount.Add(1)
	if port != 443 || len(addrs) != 1 || addrs[0].String() != "192.0.2.7" {
		return nil, errors.New("a dial to other addresses than were checked")
	}
	return net.Dial("tcp", self.server)
}

func (self *testModuleSession) Close() error {
	self.closeCount.Add(1)
	return nil
}

func TestSessionModuleFetcherLeavesByItsSession(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/file":
			writer.Write([]byte("content"))
		case "/moved":
			http.Redirect(writer, request, "https://example.com/file", http.StatusFound)
		case "/unsafe":
			http.Redirect(writer, request, "http://example.com/file", http.StatusFound)
		case "/round":
			http.Redirect(writer, request, "https://example.com/round", http.StatusFound)
		case "/gone":
			writer.WriteHeader(http.StatusGone)
		case "/broken":
			writer.WriteHeader(http.StatusInternalServerError)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(server.Certificate())
	session := &testModuleSession{server: server.Listener.Addr().String(), hosts: make(chan string, 100)}
	openCount := 0
	fetcher := NewSessionModuleFetcher(&SessionModuleFetcherArgs{RootCAs: rootCAs, Open: func(ctx context.Context) (ModuleSession, error) {
		openCount += 1
		return session, nil
	}})
	for _, path := range []string{"/file", "/moved"} {
		if content, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com"+path, 7); err != nil || string(content) != "content" {
			t.Errorf("%s: %q, %v", path, content, err)
		}
	}
	if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/file", 6); err == nil || !strings.Contains(err.Error(), "over 6 bytes") {
		t.Errorf("over the limit: %v", err)
	}
	for _, path := range []string{"/none", "/gone"} {
		if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com"+path, 7); !errors.Is(err, ErrModuleNotFound) {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{"/unsafe", "/round", "/broken"} {
		if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com"+path, 7); err == nil || errors.Is(err, ErrModuleNotFound) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if _, err := fetcher.FetchModuleUrl(t.Context(), "http://example.com/file", 7); err == nil {
		t.Error("plain http was fetched")
	}
	if host := <-session.hosts; host != "example.com" {
		t.Errorf("host %s", host)
	}
	if err := fetcher.Close(); err != nil || openCount != 1 || session.closeCount.Load() != 1 {
		t.Errorf("opened %d, closed %d, %v", openCount, session.closeCount.Load(), err)
	}
	if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/file", 7); !errors.Is(err, net.ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}

// A session whose exit has gone is closed, and the next download opens another.
func TestSessionModuleFetcherOpensAnotherSession(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { writer.Write([]byte("content")) }))
	defer server.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(server.Certificate())
	gone := &testModuleSession{server: "gone", hosts: make(chan string, 100)}
	there := &testModuleSession{server: server.Listener.Addr().String(), hosts: make(chan string, 100)}
	sessions := []*testModuleSession{gone, there}
	fetcher := NewSessionModuleFetcher(&SessionModuleFetcherArgs{RootCAs: rootCAs, Open: func(ctx context.Context) (ModuleSession, error) {
		session := sessions[0]
		sessions = sessions[1:]
		return session, nil
	}})
	defer fetcher.Close()
	if _, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/file", 7); err == nil {
		t.Error("a session with no exit answered")
	}
	if content, err := fetcher.FetchModuleUrl(t.Context(), "https://example.com/file", 7); err != nil || string(content) != "content" {
		t.Errorf("%q, %v", content, err)
	}
	if gone.closeCount.Load() != 1 || there.closeCount.Load() != 0 {
		t.Errorf("closed %d and %d", gone.closeCount.Load(), there.closeCount.Load())
	}
}

// A build that is stopped while its session is being opened or dials ends both, though the transport lets a dial go on
// after its request.
func TestSessionModuleFetcherClosesInADial(t *testing.T) {
	for _, way := range []string{"the session opens", "it dials"} {
		waits, ended := make(chan struct{}), make(chan struct{})
		wait := func(ctx context.Context) error {
			close(waits)
			<-ctx.Done()
			close(ended)
			return ctx.Err()
		}
		session := &waitingModuleSession{wait: wait}
		fetcher := NewSessionModuleFetcher(&SessionModuleFetcherArgs{Open: func(ctx context.Context) (ModuleSession, error) {
			if way == "the session opens" {
				return nil, wait(ctx)
			}
			return session, nil
		}})
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			<-waits
			cancel()
		}()
		if _, err := fetcher.FetchModuleUrl(ctx, "https://example.com/file", 7); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", way, err)
		}
		closed := make(chan error, 1)
		go func() { closed <- fetcher.Close() }()
		select {
		case err := <-closed:
			if err != nil {
				t.Errorf("%s: %v", way, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: Close waits", way)
		}
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: it goes on after Close", way)
		}
		if isOpened := way == "it dials"; session.isClosed.Load() != isOpened {
			t.Errorf("%s: the session was closed: %t", way, !isOpened)
		}
	}
}

// A session whose dials wait.
type waitingModuleSession struct {
	wait     func(ctx context.Context) error
	isClosed atomic.Bool
}

func (self *waitingModuleSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
}

func (self *waitingModuleSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return nil, self.wait(ctx)
}

func (self *waitingModuleSession) Close() error {
	self.isClosed.Store(true)
	return nil
}
