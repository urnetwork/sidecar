//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tetratelabs/wazero/experimental/sys"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// The tests' file, built once by the installed Go: the engine doesn't care which Go it came from.
var testFile = sync.OnceValues(func() ([]byte, error) {
	source, err := os.ReadFile("testdata/program.go.txt")
	if err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp("", "goappengine")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	urPackage := reflect.TypeFor[sidecar.GoAppEnd]().PkgPath() + "/ur"
	written := filepath.Join(directory, "main.go")
	if err := os.WriteFile(written, bytes.ReplaceAll(source, []byte("UR_PACKAGE"), []byte(urPackage)), 0o600); err != nil {
		return nil, err
	}
	here, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	// the program is a package of this module for this build alone
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(here, "testprogram", "main.go"): written}})
	if err != nil {
		return nil, err
	}
	overlayPath := filepath.Join(directory, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		return nil, err
	}
	built := filepath.Join(directory, "program.wasm")
	command := exec.Command("go", "build", "-overlay", overlayPath, "-tags", "ur_standin", "-buildmode", "c-shared", "-ldflags", "-s -w", "-o", built, "./testprogram")
	command.Dir = here
	command.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("building the program: %w\n%s", err, output)
	}
	return os.ReadFile(built)
})

// One run of the file in the way that is named, and what it printed.
type testRun struct {
	*sidecar.GoAppEngineRun
	pipe *testPipe

	stateLock    sync.Mutex
	stdout       strings.Builder
	stderr       strings.Builder
	droppedCount int64
	modules      []string
	printed      chan struct{}
}

func newTestRun(t *testing.T, way string) *testRun {
	t.Helper()
	file, err := testFile()
	if err != nil {
		t.Fatal(err)
	}
	run := &testRun{printed: make(chan struct{}, 1)}
	run.GoAppEngineRun = &sidecar.GoAppEngineRun{File: file, Args: []string{"notes", way}, MaxMemoryByteCount: 128 * 1024 * 1024, MaxFileByteCount: 8 * 1024 * 1024,
		Areas:   []string{"ur.echo", wire.AreaDevice, wire.AreaNet, wire.AreaTls, wire.AreaEvs, wire.AreaMail},
		Started: func(modules []string) { run.modules = modules },
		Output: func(isErr bool, content []byte, droppedByteCount int64) {
			run.stateLock.Lock()
			defer run.stateLock.Unlock()
			if isErr {
				run.stderr.Write(content)
			} else {
				run.stdout.Write(content)
			}
			run.droppedCount += droppedByteCount
			select {
			case run.printed <- struct{}{}:
			default:
			}
		},
	}
	run.pipe = &testPipe{t: t, serve: func(app *wire.Pipe, area string, stream *wire.Stream) {}}
	run.Pipe = run.pipe
	return run
}

var testEngine = sync.OnceValues(func() (*Engine, error) {
	directory, err := os.MkdirTemp("", "goappengine-compiled")
	if err != nil {
		return nil, err
	}
	return New(directory, nil)
})

func TestMain(m *testing.M) {
	code := m.Run()
	if engine, err := testEngine(); err == nil {
		_ = engine.Close(context.Background())
		_ = os.RemoveAll(engine.directory)
	}
	if directory, err := testToolDirectory(); err == nil {
		_ = os.RemoveAll(directory)
	}
	os.Exit(code)
}

func (self *testRun) run(t *testing.T, ctx context.Context) *sidecar.GoAppEnd {
	t.Helper()
	engine, err := testEngine()
	if err != nil {
		t.Fatal(err)
	}
	end, err := engine.RunGoApp(ctx, self.GoAppEngineRun)
	if err != nil {
		t.Fatal(err)
	}
	return end
}

// Each way a file ends reaches the core as itself: by its own code, by a rule that it broke, or by nothing left to wait
// for.
func TestFilesEnd(t *testing.T) {
	for _, test := range []struct {
		way     string
		reason  string
		code    int
		message string
		stderr  string
	}{
		{"return", sidecar.GoAppEndExited, 0, "", ""},
		{"exit", sidecar.GoAppEndExited, 3, "", ""},
		// the installed Go's runtime stops at an instruction that isn't one here; ours exits with 2
		{"panic", sidecar.GoAppEndFailed, 0, "unreachable", "panic: on purpose"},
		{"memory", sidecar.GoAppEndFailed, 0, "unreachable", "fatal error: out of memory"},
		{"deadlock", sidecar.GoAppEndDeadlock, 0, "", ""},
		{"no stream", sidecar.GoAppEndFailed, 0, "stream 0 is not a new one", ""},
		{"old one", sidecar.GoAppEndFailed, 0, "stream 7 is not a new one", ""},
		{"outside", sidecar.GoAppEndFailed, 0, "what it writes lies outside of its memory", ""},
		{"unopened", sidecar.GoAppEndFailed, 0, "stream 9 was never opened", ""},
		{"unwaiting", sidecar.GoAppEndFailed, 0, "it went on opening streams and never waited", ""},
	} {
		run := newTestRun(t, test.way)
		end := run.run(t, t.Context())
		if end.Reason != test.reason || end.ExitCode != test.code || !strings.Contains(end.Message, test.message) || !strings.Contains(run.stderr.String(), test.stderr) {
			t.Errorf("%s: %+v, %s", test.way, end, run.stderr.String())
		}
	}
}

// Ending the context ends a file within a second, whether it waits, for a timer or for a stream alone, or never yields
// (WASM-11).
func TestAContextEndsAFile(t *testing.T) {
	for _, way := range []string{"endless", "wait", "stream"} {
		run := newTestRun(t, way)
		ctx, cancel := context.WithCancel(t.Context())
		canceled := make(chan time.Time, 1)
		go func() {
			<-run.printed
			canceled <- time.Now()
			cancel()
		}()
		end := run.run(t, ctx)
		if took := time.Since(<-canceled); end.Reason != sidecar.GoAppEndStopped || 5*time.Second < took {
			t.Errorf("%s: %+v after %s", way, end, took)
		}
		cancel()
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if end := newTestRun(t, "return").run(t, ctx); end.Reason != sidecar.GoAppEndStopped {
		t.Errorf("a run whose context is over: %+v", end)
	}
}

// A file has its arguments, a clock and files in memory up to its limit, and nothing of the computer's.
func TestAFileFindsOnlyItsOwnPlace(t *testing.T) {
	run := newTestRun(t, "place")
	end := run.run(t, t.Context())
	want := `[notes place] []
the computer's files: true
the computer's network: true
one and two <nil>
[. a a/b a/two.txt]
false <nil>
files end at 7 MB
slept: true
`
	if end.Reason != sidecar.GoAppEndExited || end.ExitCode != 0 || run.stdout.String() != want {
		t.Errorf("%+v\n%s%s", end, run.stdout.String(), run.stderr.String())
	}
}

// What a file prints past its limit is counted and not passed on.
func TestAFilePrintsWithinItsLimit(t *testing.T) {
	settings := DefaultSettings()
	settings.OutputByteCount, settings.OutputSecondByteCount = 1024*1024, 0
	engine, err := New(t.TempDir(), settings)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close(context.Background())
	run := newTestRun(t, "print")
	end, err := engine.RunGoApp(t.Context(), run.GoAppEngineRun)
	if err != nil || end.ExitCode != 0 || run.stdout.Len() != 1024*1024 || run.droppedCount != 7*1024*1024 {
		t.Errorf("%+v, %v: %d bytes printed, %d dropped", end, err, run.stdout.Len(), run.droppedCount)
	}
}

// A file that names what the host doesn't offer isn't started, and neither is one that is no file (§58.5).
func TestAnUnknownImportRefusesTheFile(t *testing.T) {
	run := newTestRun(t, "return")
	run.Areas = run.Areas[1:]
	run.Started = func(modules []string) { t.Error("it was started") }
	if end := run.run(t, t.Context()); end.Reason != sidecar.GoAppEndRefused || end.Code != sidecar.GoAppEndUnknownImport || end.Message != "ur.echo open" {
		t.Errorf("a module that isn't offered: %+v", end)
	}
	run.File = []byte("not a file")
	if end := run.run(t, t.Context()); end.Reason != sidecar.GoAppEndRefused || end.Code != refusedInvalid {
		t.Errorf("bytes that are no module: %+v", end)
	}
}

// The app's end of the pipe in these tests: serve has each stream that the file opens on a goroutine of its own.
type testPipe struct {
	t     *testing.T
	pipe  *wire.Pipe
	serve func(app *wire.Pipe, area string, stream *wire.Stream)
}

var _ sidecar.GoAppPipe = (*testPipe)(nil)

func (self *testPipe) Attach(send func(frames []byte)) {
	self.pipe = wire.NewPipe(&wire.PipeSettings{IsHost: true, Send: send})
}

func (self *testPipe) Open(area string, stream uint32) {
	opened, err := self.pipe.Opened(stream)
	if err != nil {
		self.t.Errorf("stream %d of %s: %v", stream, area, err)
	}
	if opened != nil {
		go self.serve(self.pipe, area, opened)
	}
}

func (self *testPipe) Write(frames []byte) {
	if err := self.pipe.Receive(frames); err != nil {
		self.t.Errorf("the file's frames: %v", err)
	}
}

// The ur package on this engine: calls at once and one by one, one given up, one that is refused before its end, and
// http.Serve for a visitor (WASM-10).
func TestTheBridgeCarriesAServer(t *testing.T) {
	run := newTestRun(t, "bridge")
	stateLock := sync.Mutex{}
	pathFiles := map[string][]byte{}
	visited, gaveUp, tookBack := make(chan string, 1), make(chan struct{}), make(chan struct{})
	run.pipe.serve = func(app *wire.Pipe, area string, stream *wire.Stream) {
		request, args := &wire.RequestHead{}, &wire.EvsRequest{}
		if err := wire.ReadHead(stream, request); err != nil {
			t.Errorf("a request of %s: %v", area, err)
			return
		}
		if err := json.Unmarshal(request.Args, args); err != nil {
			t.Error(err)
		}
		answer := func(head *wire.AnswerHead, result any, content []byte) {
			var err error
			if head.Result, err = json.Marshal(result); err != nil {
				t.Error(err)
			}
			if err := wire.WriteMessage(stream, head, content); err != nil {
				t.Errorf("answering %s %s: %v", area, request.Call, err)
			}
		}
		switch area + " " + request.Call {
		case "ur.device info":
			answer(&wire.AnswerHead{}, &wire.InfoResult{Name: "notes", CanListen: true}, nil)
		case "ur.evs read":
			if strings.HasSuffix(args.Path, "never.txt") {
				stream.WaitClosed()
				close(gaveUp)
				return
			}
			stateLock.Lock()
			held, ok := pathFiles[args.Path]
			stateLock.Unlock()
			if !ok {
				answer(&wire.AnswerHead{Code: wire.CodeNotFound, Message: "no such file"}, nil, nil)
			} else {
				answer(&wire.AnswerHead{}, &wire.EvsVersionResult{Version: "1"}, held)
			}
		case "ur.evs write":
			if args.Path == "large" {
				answer(&wire.AnswerHead{Code: wire.CodeTooMuch}, nil, nil)
				break
			}
			content, err := io.ReadAll(stream)
			if err != nil {
				t.Error(err)
			}
			stateLock.Lock()
			pathFiles[args.Path] = content
			stateLock.Unlock()
			answer(&wire.AnswerHead{}, &wire.EvsVersionResult{Version: "1"}, nil)
		case "ur.tls listen":
			answer(&wire.AnswerHead{}, &wire.ListenResult{Url: "https://notes.net.example", Audience: "members"}, nil)
			visitor, err := app.OpenUnder(stream)
			if err != nil {
				t.Error(err)
				return
			}
			wire.WriteMessage(visitor, &wire.VisitorHead{}, nil)
			go func() {
				if _, err := io.WriteString(visitor, "GET /all HTTP/1.1\r\nHost: notes.net.example\r\nConnection: close\r\n\r\n"); err != nil {
					t.Error(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(visitor), nil)
				if err != nil {
					visited <- err.Error()
					return
				}
				body, err := io.ReadAll(response.Body)
				visited <- fmt.Sprint(response.StatusCode, " ", string(body), " ", err)
			}()
			stream.WaitClosed()
			close(tookBack)
			return
		default:
			t.Errorf("it called %s %s", area, request.Call)
		}
		stream.Close()
	}
	end := run.run(t, t.Context())
	want := `notes true
no file: true true
given up: true
too large: true
at once: 200
stopped: true
`
	if end.Reason != sidecar.GoAppEndExited || end.ExitCode != 0 || run.stdout.String() != want {
		t.Fatalf("%+v\n%s%s", end, run.stdout.String(), run.stderr.String())
	}
	if answer := <-visited; answer != "200 GET /all: one <nil>" {
		t.Errorf("the visitor got %s", answer)
	}
	<-gaveUp
	<-tookBack
	if !slices.Equal(run.modules, []string{"ur.device", "ur.echo", "ur.evs", "ur.tls"}) {
		t.Errorf("it was started with %v", run.modules)
	}
}

// A file that serves visitors ("serve"), and its app's side.
type testServer struct {
	*testRun
	// the person stops it
	stop  context.CancelFunc
	ended chan *sidecar.GoAppEnd
	// closed once it listens at listener, on app
	listens  chan struct{}
	app      *wire.Pipe
	listener *wire.Stream
}

func startTestServer(t *testing.T) *testServer {
	t.Helper()
	engine, err := testEngine()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	server := &testServer{testRun: newTestRun(t, "serve"), stop: cancel, ended: make(chan *sidecar.GoAppEnd, 1), listens: make(chan struct{})}
	server.pipe.serve = func(app *wire.Pipe, area string, stream *wire.Stream) {
		if err := wire.ReadHead(stream, &wire.RequestHead{}); err != nil || area != wire.AreaTls {
			t.Errorf("a request of %s: %v", area, err)
			return
		}
		if err := wire.WriteMessage(stream, &wire.AnswerHead{Result: []byte(`{"url":"https://notes.net.example","audience":"members"}`)}, nil); err != nil {
			t.Error(err)
			return
		}
		server.app, server.listener = app, stream
		close(server.listens)
	}
	go func() {
		defer cancel()
		end, err := engine.RunGoApp(ctx, server.GoAppEngineRun)
		if err != nil {
			t.Error(err)
			end = &sidecar.GoAppEnd{}
		}
		server.ended <- end
	}()
	return server
}

// Comes to the server and asks for path. The answer's body is still open; an error where none came.
func (self *testServer) visit(path string) (*http.Response, error) {
	<-self.listens
	visitor, err := self.app.OpenUnder(self.listener)
	if err != nil {
		return nil, err
	}
	if err := wire.WriteMessage(visitor, &wire.VisitorHead{}, []byte("GET "+path+" HTTP/1.1\r\nHost: notes.net.example\r\nConnection: close\r\n\r\n")); err != nil {
		return nil, err
	}
	return http.ReadResponse(bufio.NewReader(visitor), nil)
}

// Holds the server to answer another visitor with its page.
func (self *testServer) wantPage(t *testing.T, when string) {
	t.Helper()
	response, err := self.visit("/")
	if err != nil {
		t.Errorf("%s: %v", when, err)
		return
	}
	content := make([]byte, 4)
	if _, err := io.ReadFull(response.Body, content); err != nil || string(content) != "page" {
		t.Errorf("%s, a visitor gets %q, %v", when, content, err)
	}
	response.Body.Close()
}

// How many goroutines work for files.
func testEngineGoroutineCount() int {
	stacks := make([]byte, 16*1024*1024)
	count := 0
	for _, stack := range strings.Split(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
		if strings.Contains(stack, "goappengine.(*Engine).") || strings.Contains(stack, "goappengine.(*bridge).") || strings.Contains(stack, "tetratelabs/wazero") {
			count += 1
		}
	}
	return count
}

// Fifty files run at once, each a server of its own, and end one after the other: main returns, the person stops one that
// waits, or one that computes without an end, and one breaks a rule of the bridge. Each ends as itself while the others
// answer, and no goroutine of any is left (WASM-16). That their names, their sidecars and what they follow are over is the
// core's (TestGoAppsFiftyAtOnceLeaveNothing), where a permission that is taken back stops a file as the person does.
func TestFiftyFilesEndAndLeaveNothing(t *testing.T) {
	const fileCount = 50
	// what compiles the file does so before
	newTestRun(t, "return").run(t, t.Context())
	goroutineCount := testEngineGoroutineCount()
	servers := []*testServer{}
	for range fileCount {
		servers = append(servers, startTestServer(t))
	}
	for i, server := range servers {
		select {
		case <-server.listens:
		case end := <-server.ended:
			t.Fatalf("file %d: %+v\n%s", i, end, server.stderr.String())
		}
		server.wantPage(t, fmt.Sprintf("file %d of %d", i, fileCount))
	}
	ways := []*struct {
		name string
		// what a visitor asks for, "" for nothing
		path   string
		stops  bool
		reason string
	}{
		{name: "main returns", path: "/return", reason: sidecar.GoAppEndExited},
		{name: "it is stopped", stops: true, reason: sidecar.GoAppEndStopped},
		{name: "it is stopped in a loop without an end", path: "/endless", stops: true, reason: sidecar.GoAppEndStopped},
		{name: "it breaks a rule", path: "/broken", reason: sidecar.GoAppEndFailed},
	}
	for i, server := range servers {
		way := ways[i%len(ways)]
		when := fmt.Sprintf("file %d, %s", i, way.name)
		if way.path != "" {
			go server.visit(way.path)
		}
		if way.stops {
			if way.path != "" {
				// it says so as its loop begins
				<-server.printed
			}
			server.stop()
		}
		if end := <-server.ended; end.Reason != way.reason || end.ExitCode != 0 {
			t.Errorf("%s: %+v\n%s", when, end, server.stderr.String())
		}
		// as the core does once a run ended
		server.app.Close(io.ErrClosedPipe)
		left := servers[i+1:]
		if i%len(ways) != len(ways)-1 {
			// all of them after each round, else the next one alone
			left = left[:min(1, len(left))]
		}
		for _, other := range left {
			other.wantPage(t, "after "+when)
		}
	}
	guard := time.After(time.Minute)
	for goroutineCount < testEngineGoroutineCount() {
		select {
		case <-guard:
			t.Fatalf("%d goroutines worked for files before and %d after", goroutineCount, testEngineGoroutineCount())
		default:
			runtime.Gosched()
		}
	}
}

// How many files one compiled program leaves in its folder: none where nothing may be compiled, as on a Mac (owner
// decision 1252), and where each file is interpreted.
func testCompiledCount() int {
	if canCompile() {
		return 1
	}
	return 0
}

// What was compiled is kept for the next start of the app, in a folder of its owner's alone, and goes after a while.
func TestCompiledFilesAreKeptForAWhile(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "compiled")
	keptCount := func() int {
		count := 0
		if err := filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				count += 1
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	open := func(settings *Settings) *Engine {
		engine, err := New(directory, settings)
		if err != nil {
			t.Fatal(err)
		}
		return engine
	}
	engine := open(nil)
	run := newTestRun(t, "return")
	if _, err := engine.RunGoApp(t.Context(), run.GoAppEngineRun); err != nil {
		t.Fatal(err)
	}
	if err := engine.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(directory); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the folder is %v, %v", info.Mode(), err)
	}
	if err := open(nil).Close(t.Context()); err != nil || canCompile() != (0 < keptCount()) {
		t.Errorf("%d compiled files are left for the next start, %v", keptCount(), err)
	}
	settings := DefaultSettings()
	settings.CompiledKeepTimeout = -time.Hour
	if err := open(settings).Close(t.Context()); err != nil || keptCount() != 0 {
		t.Errorf("%d old compiled files are left, %v", keptCount(), err)
	}
}

// A file that was removed while it is open counts until it is closed, one cut short and grown again reads as zeros, and
// a folder can't go into itself.
func TestMemoryFilesCountWhatTheyHold(t *testing.T) {
	files := newMemoryFiles(1024 * 1024)
	empty := files.byteCount
	open, errno := files.OpenFile("tmp/a", sys.O_RDWR|sys.O_CREAT, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	if n, errno := open.Write(bytes.Repeat([]byte("x"), 1000)); n != 1000 || errno != 0 {
		t.Fatal(n, errno)
	}
	if errno := open.Truncate(10); errno != 0 {
		t.Fatal(errno)
	}
	if errno := open.Truncate(20); errno != 0 {
		t.Fatal(errno)
	}
	content := make([]byte, 30)
	if n, errno := open.Pread(content, 0); n != 20 || errno != 0 || string(content[:20]) != strings.Repeat("x", 10)+strings.Repeat("\x00", 10) {
		t.Errorf("%q, %v", content[:n], errno)
	}
	if errno := files.Unlink("tmp/a"); errno != 0 || files.byteCount != empty+20 {
		t.Errorf("a removed file that is open counts %d, %v", files.byteCount-empty, errno)
	}
	if errno := open.Truncate(2 * 1024 * 1024); errno != sys.EIO {
		t.Errorf("growing past the limit: %v", errno)
	}
	if errno := open.Close(); errno != 0 || files.byteCount != empty {
		t.Errorf("after its last use %d bytes are left, %v", files.byteCount-empty, errno)
	}
	for _, name := range []string{"tmp/b", "tmp/b/c"} {
		if errno := files.Mkdir(name, 0); errno != 0 {
			t.Fatal(errno)
		}
	}
	if errno := files.Rename("tmp/b", "tmp/b/c/d"); errno != sys.EINVAL {
		t.Errorf("a folder went into itself: %v", errno)
	}
	if errno := files.Rmdir("tmp/b"); errno != sys.ENOTEMPTY {
		t.Errorf("removing a folder with one in it: %v", errno)
	}
	count := 0
	for {
		if _, errno := files.OpenFile(fmt.Sprintf("tmp/%d", count), sys.O_RDWR|sys.O_CREAT, 0); errno != 0 {
			break
		}
		count += 1
	}
	if 1024*1024/memoryNodeByteCount < count {
		t.Errorf("it holds %d empty files", count)
	}
}

// A desktop's engine keeps each network's compiled files in that network's folder, runs nothing before there is a network
// or after the sidecar ended, and closes an engine only once nothing runs or compiles in it.
func TestTheDesktopEngineFollowsTheNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var networkId *sidecar.Id
	stateDirectory := t.TempDir()
	keptCount := func(id sidecar.Id) int {
		count := 0
		if err := filepath.WalkDir(filepath.Join(stateDirectory, "goapps", id.String(), "engine"), func(path string, entry os.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() {
				count += 1
			}
			return err
		}); err != nil {
			t.Error(err)
		}
		return count
	}
	engine := NewDesktopEngine(ctx, &DesktopArgs{NetworkId: func() *sidecar.Id { return networkId }, StateDirectory: stateDirectory})
	run := newTestRun(t, "return")
	if _, err := engine.RunGoApp(t.Context(), run.GoAppEngineRun); !errors.Is(err, sidecar.ErrGoAppUnavailable) {
		t.Errorf("a run before there is a network: %v", err)
	}
	for _, id := range []sidecar.Id{{1}, {2}} {
		networkId = &id
		if end, err := engine.RunGoApp(t.Context(), run.GoAppEngineRun); err != nil || end.Reason == sidecar.GoAppEndRefused {
			t.Fatalf("in network %s: %+v, %v", id, end, err)
		}
		if keptCount(id) != testCompiledCount() {
			t.Errorf("network %s keeps %d compiled files", id, keptCount(id))
		}
	}

	// a third network's file, whose run is stopped at once: its compile goes on while the engine ends
	networkId = &sidecar.Id{3}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if end, err := engine.RunGoApp(stopped, run.GoAppEngineRun); err != nil || end.Reason != sidecar.GoAppEndStopped {
		t.Errorf("a run that is stopped as it begins: %+v, %v", end, err)
	}
	last := engine.engine
	cancel()
	for deadline := time.Now().Add(30 * time.Second); ; runtime.Gosched() {
		engine.stateLock.Lock()
		isEnded := engine.isEnded && engine.engine == nil && len(engine.ended) == 0
		engine.stateLock.Unlock()
		if isEnded {
			break
		}
		if deadline.Before(time.Now()) {
			t.Fatal("the engine is still open after the sidecar ended")
		}
	}
	if err := last.Close(t.Context()); err != nil {
		t.Error(err)
	}
	// wazero writes into the closed cache where the compile is still out, which ends the process
	if keptCount(*networkId) != testCompiledCount() {
		t.Fatal("the engine closed while a file was being compiled")
	}
	if _, err := engine.RunGoApp(t.Context(), run.GoAppEngineRun); !errors.Is(err, sidecar.ErrGoAppUnavailable) {
		t.Errorf("a run after the sidecar ended: %v", err)
	}
}

// Where nothing may be compiled, as in ur on a Mac, a file is interpreted: it ends as it does compiled, a loop without an
// end too, and the core hears once that it computes for long. Compiled, it never hears that. A computer that lets nothing
// be compiled interprets whatever the settings say.
func TestAFileIsInterpreted(t *testing.T) {
	for _, interpret := range []bool{true, false} {
		settings := DefaultSettings()
		settings.Interpret, settings.SlowTurnTimeout = interpret, 100*time.Millisecond
		directory := t.TempDir()
		engine, err := New(directory, settings)
		if err != nil {
			t.Fatal(err)
		}
		slowCount := atomic.Int64{}
		exits := newTestRun(t, "exit")
		exits.Slow = func() {}
		if end, err := engine.RunGoApp(t.Context(), exits.GoAppEngineRun); err != nil || end.Reason != sidecar.GoAppEndExited || end.ExitCode != 3 {
			t.Errorf("interpreted %v: %+v, %v", interpret, end, err)
		}
		loops := newTestRun(t, "endless")
		loops.Slow = func() { slowCount.Add(1) }
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			<-loops.printed
			time.Sleep(5 * settings.SlowTurnTimeout)
			cancel()
		}()
		end, err := engine.RunGoApp(ctx, loops.GoAppEngineRun)
		if err != nil || end.Reason != sidecar.GoAppEndStopped {
			t.Errorf("a loop without an end, interpreted %v: %+v, %v", interpret, end, err)
		}
		if got, interprets := slowCount.Load(), interpret || !canCompile(); interprets && got != 1 || !interprets && got != 0 {
			t.Errorf("interpreted %v: %d times slow", interpret, got)
		}
		cancel()
		if err := engine.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}
}

// The package has no file for a phone, a page or a network extension, so a build of theirs that names it fails.
func TestNoPhoneBuildsThis(t *testing.T) {
	for _, target := range []struct{ system, processor, tags string }{
		{"android", "arm64", ""}, {"ios", "arm64", ""}, {"js", "wasm", ""}, {"js", "wasm", "sidecar_page"}, {"darwin", "arm64", "ios_extension"},
	} {
		build := exec.Command("go", "build", "-o", os.DevNull, "-tags", target.tags, ".")
		build.Env = append(os.Environ(), "GOOS="+target.system, "GOARCH="+target.processor, "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err == nil || !strings.Contains(string(output), "build constraints exclude all Go files") {
			t.Errorf("%+v: %v\n%s", target, err, output)
		}
	}
}
