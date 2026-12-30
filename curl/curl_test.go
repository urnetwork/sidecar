package curl

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Files of a folder of the test's own.
type testFiles struct{ dir string }

func (self *testFiles) path(name string) string { return filepath.Join(self.dir, name) }

func (self *testFiles) Open(_ context.Context, name string, flag int) (File, error) {
	return os.OpenFile(self.path(name), flag, 0o600)
}

func (self *testFiles) Stat(_ context.Context, name string) (fs.FileInfo, error) {
	return os.Stat(self.path(name))
}

func (self *testFiles) Mkdir(_ context.Context, name string) error {
	return os.Mkdir(self.path(name), 0o700)
}

func (self *testFiles) Remove(_ context.Context, name string) error {
	return os.Remove(self.path(name))
}

func (self *testFiles) SetTime(_ context.Context, name string, changed time.Time) error {
	return os.Chtimes(self.path(name), changed, changed)
}

// A clock that a test moves.
type testClock struct {
	stateLock sync.Mutex
	now       time.Time
	calls     []func()
	waits     []time.Duration
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
}

func (self *testClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *testClock) AfterFunc(_ time.Duration, call func()) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
	at := len(self.calls) - 1
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls[at] = nil
	}
}

func (self *testClock) Sleep(_ context.Context, wait time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(wait)
	self.waits = append(self.waits, wait)
}

// Lets every limit that is still set be reached.
func (self *testClock) reachLimits() {
	self.stateLock.Lock()
	calls := slices.Clone(self.calls)
	self.stateLock.Unlock()
	for _, call := range calls {
		if call != nil {
			call()
		}
	}
}

// Answers requests by a function, and keeps what was sent.
type testSender struct {
	answer func(ctx context.Context, request *Request) (string, error)

	stateLock sync.Mutex
	requests  []*Request
	bodies    []string
}

func (self *testSender) Send(ctx context.Context, request *Request) (*Reply, error) {
	body := []byte{}
	if request.Body != nil {
		read, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		body = read
	}
	self.stateLock.Lock()
	self.requests, self.bodies = append(self.requests, request), append(self.bodies, string(body))
	self.stateLock.Unlock()
	text, err := self.answer(ctx, request)
	if err != nil {
		return nil, err
	}
	return &Reply{Stream: io.NopCloser(strings.NewReader(text)), Remote: netip.MustParseAddrPort("192.0.2.1:80")}, nil
}

func answerWith(text string) *testSender {
	return &testSender{answer: func(context.Context, *Request) (string, error) { return text, nil }}
}

type testRun struct {
	files    *testFiles
	clock    *testClock
	sender   *testSender
	settings *Settings
	stdin    string
}

func newTestRun(t *testing.T, sender *testSender) *testRun {
	t.Helper()
	return &testRun{files: &testFiles{dir: t.TempDir()}, clock: newTestClock(), sender: sender, settings: DefaultSettings()}
}

func (self *testRun) run(ctx context.Context, words ...string) (status int, stdout string, stderr string) {
	out, said := &bytes.Buffer{}, &bytes.Buffer{}
	status = Run(ctx, &Args{Words: words, Files: self.files, Stdin: strings.NewReader(self.stdin), Stdout: out, Stderr: said, Sender: self.sender, Clock: self.clock, Settings: self.settings})
	return status, out.String(), said.String()
}

const helloText = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello\n"

// A line break in what goes into a head would make a second header, or a second request.
func TestALineBreakMakesNoHeader(t *testing.T) {
	sender := answerWith(helloText)
	run := newTestRun(t, sender)
	if err := os.WriteFile(run.files.path("headers"), []byte("X-One: 1\r\nX-Two: 2\rX-Three: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, words := range [][]string{
		{"-H", "X-One: 1\r\nX-Two: 2"}, {"-H", "X-One: 1\nX-Two: 2"}, {"-A", "me\r\nX-Two: 2"}, {"-e", "a\nb"}, {"-b", "a=1\r\nX-Two: 2"},
		{"--oauth2-bearer", "x\r\ny"}, {"-X", "GET / HTTP/1.1\r\nX: y\r\n\r\nGET"}, {"--request-target", "/ HTTP/1.1\r\nX: y"}, {"-H", "@headers"},
	} {
		status, _, stderr := run.run(t.Context(), append(words, "http://site.example/")...)
		if status != int(StatusUsage) || !strings.Contains(stderr, "a line break can't stand in a header") || strings.Count(stderr, "\n") > 1+strings.Count(words[1], "\n") {
			t.Errorf("%q ended with %d and said %q", words, status, stderr)
		}
	}
	for _, address := range []string{"http://site.example/a\r\nX: y", "http://site.example/\x00"} {
		if status, _, stderr := run.run(t.Context(), address); status != int(StatusBadAddress) {
			t.Errorf("%q ended with %d and said %q", address, status, stderr)
		}
	}
	if len(sender.requests) != 0 {
		t.Errorf("%d requests were sent", len(sender.requests))
	}
}

// Each redirect is one more request for the sender to decide on, and its refusal is said as it stands.
func TestTheSenderIsAskedForEachRedirect(t *testing.T) {
	const refusal = "10.0.0.1 is a private address, and a script reaches public ones only"
	sender := &testSender{answer: func(_ context.Context, request *Request) (string, error) {
		if request.IsRedirect {
			return "", &Failure{Status: StatusDenied, Text: refusal}
		}
		return "HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/inside\r\nContent-Length: 0\r\n\r\n", nil
	}}
	status, stdout, stderr := newTestRun(t, sender).run(t.Context(), "-sSL", "http://site.example/")
	if status != int(StatusDenied) || stdout != "" || stderr != "curl: (9) "+refusal+"\n" {
		t.Errorf("ended with %d, %q and %q", status, stdout, stderr)
	}
	if len(sender.requests) != 2 || sender.requests[1].Host != "10.0.0.1" || sender.requests[1].Url != "http://10.0.0.1/inside" {
		t.Errorf("the sender had %d requests", len(sender.requests))
	}
}

// An answer is written up to the limit, however it is packed, and what is cut says so.
func TestAnAnswerEndsAtTheLimit(t *testing.T) {
	packed := &bytes.Buffer{}
	writer := gzip.NewWriter(packed)
	if _, err := writer.Write(make([]byte, 4*1024*1024)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, sent := range []struct {
		text  string
		words []string
	}{
		{"HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("x", 200*1024), nil},
		{"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + packed.String(), []string{"--compressed"}},
	} {
		run := newTestRun(t, answerWith(sent.text))
		run.settings.BodyByteCount = 100 * 1024
		status, _, stderr := run.run(t.Context(), append(sent.words, "-sS", "-o", "got", "http://site.example/")...)
		got, err := os.ReadFile(run.files.path("got"))
		if err != nil {
			t.Fatal(err)
		}
		if status != int(StatusFileSize) || len(got) != 100*1024 || !strings.Contains(stderr, "100 KB") || !strings.Contains(stderr, "-r 102400-") {
			t.Errorf("%q ended with %d after %d bytes and said %q", sent.words, status, len(got), stderr)
		}
	}
}

// What a call holds in memory to send has a limit too.
func TestDataEndsAtTheLimit(t *testing.T) {
	sender := answerWith(helloText)
	run := newTestRun(t, sender)
	run.settings.DataByteCount = 10
	run.stdin = strings.Repeat("x", 100)
	for _, words := range [][]string{{"-d", "12345678901"}, {"-d", "123456", "-d", "123456"}, {"-d", "@-"}, {"-F", "f=@-"}} {
		if status, _, stderr := run.run(t.Context(), append(words, "http://site.example/")...); status == 0 || stderr == "" {
			t.Errorf("%q ended with %d and said %q", words, status, stderr)
		}
	}
	if len(sender.requests) != 0 {
		t.Errorf("%d requests were sent", len(sender.requests))
	}
}

// One more try begins the file again, and waits twice as long each time.
func TestOneMoreTryBeginsTheFileAgain(t *testing.T) {
	texts := []string{
		"HTTP/1.1 503 Busy\r\nContent-Length: 100\r\n\r\na long first answer that is cut",
		"HTTP/1.1 503 Busy\r\nContent-Length: 5\r\n\r\nbusy\n",
		helloText,
	}
	sender := &testSender{}
	sender.answer = func(context.Context, *Request) (string, error) { return texts[len(sender.requests)-1], nil }
	run := newTestRun(t, sender)
	status, _, stderr := run.run(t.Context(), "-s", "--retry", "5", "--retry-all-errors", "-o", "got", "http://site.example/")
	got, err := os.ReadFile(run.files.path("got"))
	if err != nil {
		t.Fatal(err)
	}
	if status != 0 || string(got) != "hello\n" {
		t.Errorf("ended with %d and %q, and said %q", status, got, stderr)
	}
	if !slices.Equal(run.clock.waits, []time.Duration{time.Second, 2 * time.Second}) {
		t.Errorf("waited %v", run.clock.waits)
	}
}

// The time for connecting ends with the connection, and the whole time doesn't.
func TestLimitsOfTime(t *testing.T) {
	run := newTestRun(t, nil)
	hang := func(ctx context.Context, _ *Request) (string, error) {
		run.clock.reachLimits()
		<-ctx.Done()
		return "", ctx.Err()
	}
	run.sender = &testSender{answer: hang}
	for _, option := range []string{"--connect-timeout", "-m"} {
		if status, _, stderr := run.run(t.Context(), "-sS", option, "3", "http://site.example/"); status != int(StatusTimeout) || !strings.HasPrefix(stderr, "curl: (28) Connection timed out after ") {
			t.Errorf("%s ended with %d and said %q", option, status, stderr)
		}
	}
}

// A script that ends takes its transfers with it, and nothing more is started.
func TestAnEndedScriptEndsItsTransfers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	sender := &testSender{answer: func(ctx context.Context, _ *Request) (string, error) {
		cancel()
		<-ctx.Done()
		return "", ctx.Err()
	}}
	status, _, stderr := newTestRun(t, sender).run(ctx, "--retry", "3", "http://site.example/[1-9]")
	if status == 0 || stderr != "" || len(sender.requests) != 1 {
		t.Errorf("ended with %d after %d requests and said %q", status, len(sender.requests), stderr)
	}
}

// -Z runs as many at once as there may be, and no more, and all of them.
func TestParallelTransfersHaveALimit(t *testing.T) {
	stateLock, running, most := sync.Mutex{}, 0, 0
	arrived := make(chan struct{}, 100)
	release := make(chan struct{})
	sender := &testSender{answer: func(context.Context, *Request) (string, error) {
		stateLock.Lock()
		running++
		most = max(most, running)
		stateLock.Unlock()
		arrived <- struct{}{}
		<-release
		stateLock.Lock()
		running--
		stateLock.Unlock()
		return helloText, nil
	}}
	run := newTestRun(t, sender)
	run.settings.ParallelCount = 3
	go func() {
		for range 3 {
			<-arrived
		}
		close(release)
	}()
	status, stdout, _ := run.run(t.Context(), "-sZ", "--parallel-max", "50", "http://site.example/[1-20]")
	if status != 0 || stdout != strings.Repeat("hello\n", 20) || most != 3 {
		t.Errorf("ended with %d after %d answers, %d at once", status, strings.Count(stdout, "hello\n"), most)
	}
}

// A form's parts are held apart by a line that is another one each time, so that no content can hold it.
// A site may answer while a request still waits for its standard input. The answer is what the call was for.
func TestAnAnswerDoesNotWaitForTheInput(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly")
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	quiet, input := io.Pipe()
	defer input.Close()
	out, said := &bytes.Buffer{}, &bytes.Buffer{}
	status := Run(t.Context(), &Args{Words: []string{"-sST", "-", "http://" + listener.Addr().String() + "/"}, Files: &testFiles{dir: t.TempDir()},
		Stdin: quiet, Stdout: out, Stderr: said, Sender: &DialSender{}})
	if status != 0 || out.String() != "early" {
		t.Errorf("status %d, %q, %q", status, out, said)
	}
}

func TestAFormIsPartedAnotherWayEachTime(t *testing.T) {
	sender := answerWith(helloText)
	run := newTestRun(t, sender)
	for range 2 {
		if status, _, stderr := run.run(t.Context(), "-s", "-F", "a=1", "http://site.example/"); status != 0 {
			t.Fatalf("ended with %d: %s", status, stderr)
		}
	}
	if sender.bodies[0] == sender.bodies[1] || len(sender.bodies[0]) != len(sender.bodies[1]) {
		t.Errorf("sent %q and %q", sender.bodies[0], sender.bodies[1])
	}
}

// What isn't here says in one line what to do instead, and nothing is sent.
func TestARefusalIsOneLine(t *testing.T) {
	sender := answerWith(helloText)
	run := newTestRun(t, sender)
	for name, made := range options() {
		if made.refusal == "" {
			continue
		}
		words := []string{"--" + name, "http://site.example/"}
		if made.value == valueText || made.value == valueFile {
			words = slices.Insert(words, 1, "x")
		}
		status, stdout, stderr := run.run(t.Context(), words...)
		if status != int(StatusUsage) || stdout != "" || strings.Count(stderr, "\n") != 1 || !strings.HasPrefix(stderr, "curl: option --"+name+": ") {
			t.Errorf("--%s ended with %d and said %q", name, status, stderr)
		}
	}
	if len(sender.requests) != 0 {
		t.Errorf("%d requests were sent", len(sender.requests))
	}
}

// Files whose closing fails haven't kept what was written.
type lossyFiles struct{ *testFiles }

type lossyFile struct{ File }

func (self *lossyFile) Close() error {
	self.File.Close()
	return errors.New("the network has no room")
}

func (self *lossyFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	file, err := self.testFiles.Open(ctx, name, flag)
	return &lossyFile{File: file}, err
}

// A file that isn't kept is no success.
func TestAFileThatIsNotKeptFails(t *testing.T) {
	run := newTestRun(t, answerWith(helloText))
	said := &bytes.Buffer{}
	status := Run(t.Context(), &Args{Words: []string{"-sS", "-o", "got", "http://site.example/"}, Files: &lossyFiles{testFiles: run.files}, Stdout: io.Discard, Stderr: said, Sender: run.sender, Clock: run.clock})
	if status != int(StatusWrite) || !strings.Contains(said.String(), "the network has no room") {
		t.Errorf("ended with %d and said %q", status, said)
	}
}

type countedWrites []string

func (self *countedWrites) Write(content []byte) (int, error) {
	*self = append(*self, string(content))
	return len(content), nil
}

// A small body goes in one write with its head, so that a site which answers and closes early has all of it.
func TestRequestGoesInOneWrite(t *testing.T) {
	request, writes := &Request{Method: "POST", Target: "/", Version: "1.1", Headers: []string{"Host: a.example"}, Body: strings.NewReader("a=1"), BodyByteCount: 3}, countedWrites{}
	if err := request.Write(&writes); err != nil || len(writes) != 1 || writes[0] != "POST / HTTP/1.1\r\nHost: a.example\r\n\r\na=1" {
		t.Errorf("%q, %v", writes, err)
	}
}
