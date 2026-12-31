//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/urnetwork/connect"
)

// The way out of a test's daemon: it keeps what it is asked, and answers what it is told to.
type testWebBackend struct {
	isAgent  bool
	taintErr error
	answer   func(request *WebRequest) (*WebAnswer, error)

	stateLock sync.Mutex
	requests  []*WebRequest
	bodies    []string
	robots    []bool
	keeps     []Id
	// The runs' taint, and how many bytes the caller had been answered by then.
	taintCount int
}

func (self *testWebBackend) underHarness(context.Context, int) bool { return self.isAgent }

func (self *testWebBackend) taint(context.Context, int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.taintCount += 1
	return self.taintErr
}

func (self *testWebBackend) exchange(_ context.Context, request *WebRequest, keep Id, robots bool) (*WebAnswer, error) {
	body := []byte{}
	if 0 < request.BodyByteCount {
		body, _ = io.ReadAll(request.Body)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests, self.bodies = append(self.requests, request), append(self.bodies, string(body))
		self.robots, self.keeps = append(self.robots, robots), append(self.keeps, keep)
	}()
	return self.answer(request)
}

// An answer that ends with err.
type testWebStream struct {
	io.Reader
	err    error
	closed chan struct{}
}

func (self *testWebStream) Read(buffer []byte) (int, error) {
	count, err := self.Reader.Read(buffer)
	if err == io.EOF && self.err != nil {
		err = self.err
	}
	return count, err
}

func (self *testWebStream) Close() error {
	close(self.closed)
	return nil
}

func testWebAnswer(content string, err error) *WebAnswer {
	return &WebAnswer{Stream: &testWebStream{Reader: strings.NewReader(content), err: err, closed: make(chan struct{})}}
}

// Sends one request to a daemon over backend, and answers what its caller reads.
func testWebOverDaemon(t *testing.T, backend *testWebBackend, request *WebRequest) (string, *WebAnswer, error) {
	t.Helper()
	started := startTestDaemon(t, nil)
	resolve := func(_ *DaemonHello, network string) (daemonWebBackend, error) {
		if network != "home" {
			return nil, errors.New("no network of that name is here")
		}
		return backend, nil
	}
	if err := started.daemon.RegisterMode(DaemonModeWeb, newWebDaemonMode(DefaultDaemonWebSettings(), resolve)); err != nil {
		t.Fatal(err)
	}
	answer, err := dialTestDaemon(t, started, DaemonModeWeb).WebExchange(t.Context(), "home", Id{7}, request)
	if err != nil {
		return "", nil, err
	}
	defer answer.Stream.Close()
	content, err := io.ReadAll(answer.Stream)
	return string(content), answer, err
}

func testDaemonWebRequest(method string, body string) *WebRequest {
	request := &WebRequest{Method: method, IsSecure: true, Host: "site.example", Port: 443, Target: "/a?b=<c>", Version: "1.1", Headers: []string{"Host: site.example", "X-A: \"b\""}}
	if body != "" {
		request.Body, request.BodyByteCount = strings.NewReader(body), int64(len(body))
	}
	return request
}

// A person's request reaches the way out as it was written, its body with it, and the answer comes back whole, with where
// and when.
func TestDaemonWebCarriesAPersonsRequest(t *testing.T) {
	long := strings.Repeat("0123456789abcdef", 20*1024)
	backend := &testWebBackend{answer: func(*WebRequest) (*WebAnswer, error) {
		answer := testWebAnswer("HTTP/1.1 200 OK\r\n\r\n"+long, nil)
		answer.Remote, answer.ConnectedAfter = netip.MustParseAddrPort("203.0.113.10:443"), 3*time.Millisecond
		return answer, nil
	}}
	content, answer, err := testWebOverDaemon(t, backend, testDaemonWebRequest("POST", long))
	connect.AssertEqual(t, err, nil)
	if content != "HTTP/1.1 200 OK\r\n\r\n"+long || answer.Remote.String() != "203.0.113.10:443" || answer.ConnectedAfter != 3*time.Millisecond {
		t.Errorf("%d bytes from %s", len(content), answer.Remote)
	}
	sent := backend.requests[0]
	if string(sent.Head()) != string(testDaemonWebRequest("POST", "").Head()) || backend.bodies[0] != long || backend.robots[0] || backend.keeps[0] != (Id{7}) || backend.taintCount != 0 {
		t.Errorf("sent %+v with %d bytes", sent, len(backend.bodies[0]))
	}
}

// An agent's shell reads, with robots.txt asked and its runs tainted before it has a byte, and sends nothing.
func TestDaemonWebOfAnAgentReadsAlone(t *testing.T) {
	backend := &testWebBackend{isAgent: true, answer: func(*WebRequest) (*WebAnswer, error) { return testWebAnswer("HTTP/1.1 200 OK\r\n\r\n", nil), nil }}
	if _, _, err := testWebOverDaemon(t, backend, testDaemonWebRequest("GET", "")); err != nil || backend.taintCount != 1 || !backend.robots[0] {
		t.Errorf("a read: %v, tainted %d times", err, backend.taintCount)
	}
	for _, request := range []*WebRequest{testDaemonWebRequest("POST", "a"), testDaemonWebRequest("DELETE", ""), testDaemonWebRequest("GET", "a")} {
		_, _, err := testWebOverDaemon(t, backend, request)
		if FetchCodeOf(err) != FetchCodeDenied || !strings.Contains(err.Error(), "ask your person to run the same command") {
			t.Errorf("%s: %v", request.Method, err)
		}
	}
	connect.AssertEqual(t, len(backend.requests), 1)

	backend.taintErr = errors.New("the disk is full")
	content, _, err := testWebOverDaemon(t, backend, testDaemonWebRequest("GET", ""))
	if FetchCodeOf(err) != FetchCodeDenied || content != "" || strings.Contains(err.Error(), "disk") {
		t.Errorf("a run that couldn't be tainted: %q %v", content, err)
	}
}

// An answer that was cut never reads as a whole one, and a refusal keeps its code, its words and its time.
func TestDaemonWebEnds(t *testing.T) {
	backend := &testWebBackend{}
	for _, each := range []struct {
		err   error
		check func(err error) bool
	}{
		{err: syscall.ECONNRESET, check: func(err error) bool { return errors.Is(err, syscall.ECONNRESET) }},
		{err: io.ErrUnexpectedEOF, check: func(err error) bool { return err != nil && err.Error() == "unexpected EOF" }},
	} {
		backend.answer = func(*WebRequest) (*WebAnswer, error) { return testWebAnswer("HTTP/1.1 200 OK\r\n", each.err), nil }
		if content, _, err := testWebOverDaemon(t, backend, testDaemonWebRequest("GET", "")); content != "HTTP/1.1 200 OK\r\n" || !each.check(err) {
			t.Errorf("%v came as %q %v", each.err, content, err)
		}
	}
	backend.answer = func(*WebRequest) (*WebAnswer, error) {
		return nil, &FetchError{Code: FetchCodeRateLimited, Message: "slowly", RetryAfter: time.Second}
	}
	_, _, err := testWebOverDaemon(t, backend, testDaemonWebRequest("GET", ""))
	if refusal := (*FetchError)(nil); !errors.As(err, &refusal) || *refusal != (FetchError{Code: FetchCodeRateLimited, Message: "slowly", RetryAfter: time.Second}) {
		t.Errorf("a refusal: %v", err)
	}
}

// Who leaves ends the request, however quiet the site is.
func TestDaemonWebEndsWithItsCaller(t *testing.T) {
	quiet, site := io.Pipe()
	defer site.Close()
	stream := &testWebStream{Reader: quiet, closed: make(chan struct{})}
	backend := &testWebBackend{answer: func(*WebRequest) (*WebAnswer, error) { return &WebAnswer{Stream: stream}, nil }}
	started := startTestDaemon(t, nil)
	ended := make(chan struct{})
	if err := started.daemon.RegisterMode(DaemonModeWeb, newWebDaemonMode(DefaultDaemonWebSettings(), func(*DaemonHello, string) (daemonWebBackend, error) {
		return &testWebLife{testWebBackend: backend, ended: ended, quiet: quiet}, nil
	})); err != nil {
		t.Fatal(err)
	}
	answer, err := dialTestDaemon(t, started, DaemonModeWeb).WebExchange(t.Context(), "", Id{}, testDaemonWebRequest("GET", ""))
	connect.AssertEqual(t, err, nil)
	answer.Stream.Close()
	<-ended
	<-stream.closed
}

// Ends its answer with the context that it was asked under, as the real one does.
type testWebLife struct {
	*testWebBackend
	ended chan struct{}
	quiet *io.PipeReader
}

func (self *testWebLife) exchange(ctx context.Context, request *WebRequest, keep Id, robots bool) (*WebAnswer, error) {
	context.AfterFunc(ctx, func() {
		close(self.ended)
		self.quiet.CloseWithError(ctx.Err())
	})
	return self.testWebBackend.exchange(ctx, request, keep, robots)
}

// A body that can't be read ends its request, and its own error is what the caller hears.
func TestDaemonWebBodyThatFails(t *testing.T) {
	broken := errors.New("the file went away")
	request := testDaemonWebRequest("PUT", "x")
	request.Body, request.BodyByteCount = io.MultiReader(bytes.NewReader([]byte("ab")), &testWebStream{Reader: strings.NewReader(""), err: broken}), 10
	backend := &testWebBackend{answer: func(*WebRequest) (*WebAnswer, error) { return testWebAnswer("", nil), nil }}
	if _, _, err := testWebOverDaemon(t, backend, request); !errors.Is(err, broken) {
		t.Errorf("a body that fails: %v", err)
	}
}

// This computer and its network are a person's own to reach, by their own connection. An agent's shell hears that they
// aren't, and nobody is answered so of another host.
func TestDaemonWebLocalIsAPersonsOwn(t *testing.T) {
	ask := func(backend *testWebBackend, host string) error {
		t.Helper()
		started := startTestDaemon(t, nil)
		if err := started.daemon.RegisterMode(DaemonModeWeb, newWebDaemonMode(DefaultDaemonWebSettings(), func(*DaemonHello, string) (daemonWebBackend, error) { return backend, nil })); err != nil {
			t.Fatal(err)
		}
		return dialTestDaemon(t, started, DaemonModeWeb).WebMayDial(t.Context(), "", host)
	}
	connect.AssertEqual(t, ask(&testWebBackend{}, "127.0.0.1"), nil)
	if err := ask(&testWebBackend{isAgent: true}, "127.0.0.1"); FetchCodeOf(err) != string(SidecarEgressCodeAddressRefused) {
		t.Errorf("an agent: %v", err)
	}
	if err := ask(&testWebBackend{}, "site.example"); FetchCodeOf(err) != string(SidecarEgressCodeAddressRefused) {
		t.Errorf("a public name: %v", err)
	}
}

type testWebWrites struct{ writes []string }

func (self *testWebWrites) Write(content []byte) (int, error) {
	self.writes = append(self.writes, string(content))
	return len(content), nil
}

// A site that answers before it has the body, and closes, resets the connection where the body comes after. So a small one
// goes in one write with the headers, and one that can't be read sends nothing at all.
func TestWebRequestGoesInOneWrite(t *testing.T) {
	small, sent := testDaemonWebRequest("POST", "a=1"), &testWebWrites{}
	connect.AssertEqual(t, small.write(sent), nil)
	connect.AssertEqual(t, sent.writes, []string{string(small.Head()) + "a=1"})

	large, sent := testDaemonWebRequest("POST", strings.Repeat("a", webTogetherByteCount+1)), &testWebWrites{}
	connect.AssertEqual(t, large.write(sent), nil)
	if len(sent.writes) < 2 || sent.writes[0] != string(large.Head()) || len(strings.Join(sent.writes[1:], "")) != webTogetherByteCount+1 {
		t.Errorf("%d writes", len(sent.writes))
	}

	broken, sent := testDaemonWebRequest("POST", "a=1"), &testWebWrites{}
	broken.Body = iotest.ErrReader(io.ErrUnexpectedEOF)
	if err := broken.write(sent); err != io.ErrUnexpectedEOF || len(sent.writes) != 0 {
		t.Errorf("%v after %q", err, sent.writes)
	}
}

// Whoever ends a TLS connection says goodbye, and a site that says it back before the connection is closed ends it as if
// the answer were whole. An answer that its life cut is cut then too.
func TestWebStreamThatWasCutHasNoEnd(t *testing.T) {
	for _, isCut := range []bool{false, true} {
		life, end := context.WithCancel(t.Context())
		defer end()
		conn, site := net.Pipe()
		site.Close()
		if isCut {
			end()
		}
		if _, err := (&webStream{conn: conn, life: life}).Read(make([]byte, 1)); isCut != (err == context.Canceled) || !isCut && err != io.EOF {
			t.Errorf("cut: %v, %v", isCut, err)
		}
	}
}
