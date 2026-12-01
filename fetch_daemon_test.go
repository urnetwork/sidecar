//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// ur daemon's fetch method (fetch_daemon.go; FETCH-M13-03): the runs whose harness process is the caller's ancestor are
// tainted, fsynced, after the fetch and before any of the page returns, and a failed taint withholds it; a caller whose
// pid cannot be read fetches nothing; the output is the terminal's rendering, every line printable, or the page's
// JSON. The fetch is a stand-in: the fetcher's own tests run it.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

// The method's world: a fetch that answers a page, and the caller's ancestry over a run store.
type testDaemonFetchWorld struct {
	t     *testing.T
	runs  *RunStore
	table testProcessTable
	page  *FetchedPage

	stateLock sync.Mutex
	// what happened, in order: "fetch <url>" and "taint <pid>"
	events   []string
	fetchErr error
	taintErr error
}

func newTestDaemonFetchWorld(t *testing.T) *testDaemonFetchWorld {
	t.Helper()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "bash")
	table.add(40, 30, 400, "ur")
	table.add(50, 10, 500, "ur")
	return &testDaemonFetchWorld{
		t:     t,
		runs:  runs,
		table: table,
		page: &FetchedPage{
			Url: "https://site.example/a", FinalUrl: "https://site.example/a", Status: 200, ContentType: "text/html",
			Title: "A page\x1b]52;c;c3ludGhldGlj\x07", Text: "The first line.\nA second line \x1b[31mred\x1b[0m.\n",
			Render: FetchRenderStatic,
		},
	}
}

// The method over the world's backends.
func (self *testDaemonFetchWorld) method() *DaemonMethod {
	methods := DaemonFetchMethods(&DaemonFetchBackends{
		Fetch: func(ctx context.Context, sidecar *Sidecar, rawUrl string) (*FetchedPage, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.events = append(self.events, "fetch "+rawUrl)
			if self.fetchErr != nil {
				return nil, self.fetchErr
			}
			return self.page, nil
		},
		TaintAncestors: func(ctx context.Context, sidecar *Sidecar, pid int) error {
			self.stateLock.Lock()
			self.events = append(self.events, "taint")
			taintErr := self.taintErr
			self.stateLock.Unlock()
			if taintErr != nil {
				return taintErr
			}
			return taintAncestorRunsOn(ctx, self.runs, self.table, DefaultSidecarSettings().Ingest, pid)
		},
	})
	if len(methods) != 1 || methods[0].Name != DaemonMethodFetch || !methods[0].Network || methods[0].Confirm {
		self.t.Fatalf("the methods %+v", methods)
	}
	return methods[0]
}

// One call of the method with params from pid.
func (self *testDaemonFetchWorld) call(params *DaemonFetchParams, pid int) (*DaemonFetchReply, error) {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	reply, err := self.method().Handler(context.Background(), &DaemonCall{Params: encoded, Sidecar: &Sidecar{},
		Hello: &DaemonHello{PeerPid: int64(pid)}})
	if err != nil {
		return nil, err
	}
	return reply.(*DaemonFetchReply), nil
}

// The events so far.
func (self *testDaemonFetchWorld) happened() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.events...)
}

// Under a harness: the fetch, then its ancestor run tainted on disk, then the page; another harness's run untouched.
// The output is the terminal's text, every line printable.
func TestDaemonFetchTaintsBeforeAnswer(t *testing.T) {
	world := newTestDaemonFetchWorld(t)
	underClaude := &RunFile{RunId: NewId(), Harness: "claude-code", ProcessId: 20, ProcessStartMillis: 200}
	other := &RunFile{RunId: NewId(), Harness: "codex", ProcessId: 21, ProcessStartMillis: 210}
	for _, run := range []*RunFile{underClaude, other} {
		if err := world.runs.Create(context.Background(), run); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := world.call(&DaemonFetchParams{Url: "https://site.example/a"}, 40)
	if err != nil {
		t.Fatal(err)
	}
	if events := world.happened(); strings.Join(events, ",") != "fetch https://site.example/a,taint" {
		t.Errorf("the order %v", events)
	}
	if !world.runs.Tainted(underClaude.RunId) || world.runs.TaintRecorded(other.RunId) {
		t.Errorf("tainted: the caller's harness %t, another %t", world.runs.Tainted(underClaude.RunId), world.runs.TaintRecorded(other.RunId))
	}
	if reply.Output != FetchRenderTerminal(world.page) || reply.Status != 200 {
		t.Errorf("the output %q", reply.Output)
	}
	if strings.ContainsAny(reply.Output, "\x1b\x07") || !strings.Contains(reply.Output, "title: A page") ||
		!strings.Contains(reply.Output, "\nThe first line.\n") {
		t.Errorf("the output is not the printable rendering: %q", reply.Output)
	}

	// a terminal outside every harness taints nothing
	world = newTestDaemonFetchWorld(t)
	run := &RunFile{RunId: NewId(), Harness: "claude-code", ProcessId: 20, ProcessStartMillis: 200}
	if err := world.runs.Create(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	if _, err := world.call(&DaemonFetchParams{Url: "https://site.example/a"}, 50); err != nil || world.runs.TaintRecorded(run.RunId) {
		t.Errorf("a typed command: tainted %t, %v", world.runs.TaintRecorded(run.RunId), err)
	}
}

// A taint that fails withholds the page; a caller whose pid cannot be read fetches nothing; a refused fetch returns
// its refusal and taints nothing, the page never having come.
func TestDaemonFetchWithholds(t *testing.T) {
	world := newTestDaemonFetchWorld(t)
	world.taintErr = errors.New("synthetic taint failure")
	if reply, err := world.call(&DaemonFetchParams{Url: "https://site.example/a"}, 40); !errors.Is(err, ErrDaemonFetchWithheld) || reply != nil {
		t.Fatalf("a failed taint: %+v %v", reply, err)
	}

	world = newTestDaemonFetchWorld(t)
	if _, err := world.call(&DaemonFetchParams{Url: "https://site.example/a"}, 0); !errors.Is(err, ErrDaemonFetchCaller) {
		t.Errorf("no pid: %v", err)
	}
	if events := world.happened(); len(events) != 0 {
		t.Errorf("a caller with no pid caused %v", events)
	}

	world = newTestDaemonFetchWorld(t)
	world.fetchErr = fetchRefusal(FetchCodeRobotsDisallowed, nil, "synthetic")
	if _, err := world.call(&DaemonFetchParams{Url: "https://site.example/a"}, 40); FetchCodeOf(err) != FetchCodeRobotsDisallowed {
		t.Errorf("a refused fetch: %v", err)
	}
	if events := world.happened(); strings.Join(events, ",") != "fetch https://site.example/a" {
		t.Errorf("a refused fetch caused %v", events)
	}

	for _, params := range []string{`{"url":""}`, `{"url":"https://site.example/","format":"yaml"}`, `{"url":"https://site.example/","extra":1}`} {
		_, err := world.method().Handler(context.Background(), &DaemonCall{Params: []byte(params), Sidecar: &Sidecar{}, Hello: &DaemonHello{PeerPid: 40}})
		if !errors.Is(err, ErrDaemonFetchParams) {
			t.Errorf("%s: %v", params, err)
		}
	}
}

// --json: the whole page, terminal-safe, which reads back as the page.
func TestDaemonFetchJson(t *testing.T) {
	world := newTestDaemonFetchWorld(t)
	reply, err := world.call(&DaemonFetchParams{Url: "https://site.example/a", Format: DaemonFetchFormatJson}, 50)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(reply.Output, "\x1b\x07") {
		t.Errorf("the JSON is not terminal-safe: %q", reply.Output)
	}
	page := &FetchedPage{}
	if err := json.Unmarshal([]byte(reply.Output), page); err != nil {
		t.Fatal(err)
	}
	if page.Title != world.page.Title || page.Text != world.page.Text || page.FinalUrl != world.page.FinalUrl || page.Status != 200 {
		t.Errorf("the page read back %+v", page)
	}
}
