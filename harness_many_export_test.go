//go:build !ios_extension && !sidecar_http && !js

// Many agents at work at once in one Harness, for minutes, for the external suite, which brings the record they write
// (DESIGN-COMPUTE §53; R-MANY-1, R-MANY-4; MANY-13):
//
//	disk     the real file system under the test's temp directory, so a sync takes what it takes there. Run files,
//	         session nodes, the budget ledger and the record share the network's log on it
//	model    scripted: an answer is text, a piece every harnessManyPieceInterval, then one tool call. A prompt is
//	         harnessManyPromptCallCount calls and an answer without one, then the agent is prompted again
//	tools    the real write, read and edit in the agent's own workspace, and once a prompt the real web_fetch, at the
//	         device's own rate and windows, from a site in this process
//	wait     from an answer's end to the agent's next call: the tool, the record and whatever is shared with the other
//	         agents. It is more than R-MANY-1's shared waits, so where it holds, they do
//	text     each piece carries the time it was sent, which a view of its agent compares with its own
//
// Not here: a provider's limits, the egress's network, evs, and agents that launch others.

package sidecar

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// An answer's pieces of text, 3 s to 7 s of them: readings, as a model answers between two tools.
	harnessManyPieceInterval = 100 * time.Millisecond
	harnessManyPieceMinCount = 30
	harnessManyPieceMaxCount = 70
	// The tool calls of a prompt, the last of them a web_fetch. 200 agents then ask for about 2 pages a second of the
	// device's 5.
	harnessManyPromptCallCount = 20
	// R-MANY-1's bound at the 95th percentile.
	harnessManyWaitBound = 100 * time.Millisecond
	// How late a piece of text may reach a view.
	harnessManyTextBound = time.Second
)

// What one tool call cost its agent, from its answer's end to the next call. before is until the tool began and after
// from its end.
type harnessManyWait struct {
	tool                      string
	whole, before, ran, after time.Duration
}

// One agent as the scripted model and a view of it see it.
type harnessManyAgent struct {
	agent HarnessAgent
	index int

	stateLock sync.Mutex
	// each prompt it was given
	inputs []string
	// the calls its prompt still makes, and those of its files made so far
	left      int
	fileCalls int
	// the tool called last and when its answer, its start and its end came; answered is zero once the next call was made
	tool                     string
	answered, started, ended time.Time
	waits                    []*harnessManyWait
	// the pieces of text sent, those a view got, how late each was, and a piece of which only a part came
	sentCount int
	lags      []time.Duration
	part      string
}

// See the file header.
type HarnessManyForTest struct {
	t       *testing.T
	harness *Harness
	catalog *InferCatalog
	began   time.Time
	// fetches a limit of the device refused
	refusedCount atomic.Int64
	errorCount   atomic.Int64

	stateLock sync.Mutex
	agents    map[Id]*harnessManyAgent
	// from then on no prompt goes on
	until time.Time
}

// A Harness on a new disk, over the record that open makes on its store.
func NewHarnessManyForTest(t *testing.T, open func(store SidecarStore) *SidecarRecord) *HarnessManyForTest {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	workspaces := t.TempDir()
	instance := openNetworkLogTestInstance(t, backend, newFakeKeyStore())
	runs, err := NewRunStore(instance.Store(&testNetworkId), defaultSidecarMcpSettings(), RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := open(storeOf(t, instance, testNetworkId, "record"))
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Redactor: redactor, Settings: DefaultSessionSettings(),
		Store: storeOf(t, instance, testNetworkId, sessionComponentName), Ingest: DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := newInferCatalog([]*InferCatalogEntry{testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)},
		nil, "", DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	self := &HarnessManyForTest{t: t, catalog: catalog, began: time.Now(), agents: map[Id]*harnessManyAgent{}}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	recorder := newHarnessRecorder(&harnessRecorderArgs{
		Writer:   func() (RecordWriter, error) { return record.Writer(), nil },
		Redactor: func() (*Redactor, error) { return redactor, nil },
		Runs:     runs,
		Version:  "test-1",
		Catalog:  self.Catalog,
	}, journal)
	tools := map[string]*HarnessToolSpec{WebFetchToolName: harnessTestSpec(self.webFetchTool(), true, HarnessProfileLocal)}
	for _, name := range []string{"read", "write", "edit"} {
		tools[name] = harnessToolSpecs[name]
	}
	self.harness, err = NewHarness(&HarnessArgs{
		Router:  self,
		Journal: journal,
		Observer: func(agentId Id, event *HarnessEvent) {
			journal.observe(agentId, event)
			self.observe(agentId, event)
		},
		Skill:           &harnessTestSkill{text: "You are an agent of the person's network."},
		Runs:            runs,
		RunBudgets:      newHarnessTestRunBudgets(t, instance, RealClock{}),
		Tools:           tools,
		TurnHooks:       map[string]HarnessTurnHook{},
		WorkspaceParent: workspaces,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(self.harness.Close)
	self.harness.reviewSettings = harnessTestSingleWorkerSettings
	recorder.bind(self.harness)
	return self
}

// web_fetch at a device's own limits, its sites all one server in this process.
func (self *HarnessManyForTest) webFetchTool() *WebFetchTool {
	self.t.Helper()
	site := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(writer, "the text at %s", request.URL.Path)
	}))
	self.t.Cleanup(site.Close)
	settings := DefaultFetchSettings()
	client, err := NewFetchClient(&FetchClientArgs{Settings: settings})
	if err != nil {
		self.t.Fatal(err)
	}
	windows := NewDeviceLimit(&DeviceLimitArgs{On: "windows", MaxCount: settings.EgressWindowMaxCount})
	session := &testWebFetchSession{listener: site.Listener.Addr().String(), settings: settings, check: &EgressAddressCheck{},
		names: map[string][]netip.Addr{"site.example": {netip.MustParseAddr("203.0.113.80")}}}
	tool, err := NewWebFetchTool(&WebFetchToolArgs{
		Settings: settings,
		Policy:   &testWebFetchPolicy{route: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto}},
		Fetcher: &harnessManyFetcher{refusedCount: &self.refusedCount, testWebFetchClientFetcher: &testWebFetchClientFetcher{
			client: client, open: func(ctx context.Context) (FetchSession, error) {
				call, _ := deviceCallOf(ctx, &DeviceCallArgs{})
				place, err := windows.takeWindow(ctx, call)
				if err != nil {
					return nil, sidecarEgressRefusal(SidecarEgressCodeBusy, err, "every window is in use")
				}
				return &testWebFetchPlacedSession{testWebFetchSession: session, place: place}, nil
			}}},
		View: func(call *HarnessCall) FetchRunView {
			agent := self.agentOf(call.AgentId())
			if agent == nil {
				return nil
			}
			return &harnessManyRunView{fetchHarnessRunView: &fetchHarnessRunView{run: call.Run()}, agent: agent}
		},
		Secrets: func() (SafetySecretMatcher, error) { return &testFetchSecrets{}, nil },
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return tool
}

// A fetcher that counts what the device's limits refuse, whatever the tool makes of it.
type harnessManyFetcher struct {
	*testWebFetchClientFetcher
	refusedCount *atomic.Int64
}

func (self *harnessManyFetcher) count(err error) {
	if _, limited := deviceLimitErrorOf(err); limited {
		self.refusedCount.Add(1)
	}
}

// See webFetchTurns.
func (self *harnessManyFetcher) Turn(ctx context.Context, rawUrl string) error {
	err := self.testWebFetchClientFetcher.Turn(ctx, rawUrl)
	self.count(err)
	return err
}

// See WebFetchFetcher.
func (self *harnessManyFetcher) Fetch(ctx context.Context, rawUrl string, route *ComputeRoutePolicy) (*FetchedPage, error) {
	page, err := self.testWebFetchClientFetcher.Fetch(ctx, rawUrl, route)
	self.count(err)
	return page, err
}

// An agent's run with what the person wrote to it, which names each page it fetches: a run that read a page is tainted
// and fetches no other without asking (§22.5).
type harnessManyRunView struct {
	*fetchHarnessRunView
	agent *harnessManyAgent
}

func (self *harnessManyRunView) PersonInputs() ([]string, bool) {
	self.agent.stateLock.Lock()
	defer self.agent.stateLock.Unlock()
	return slices.Clone(self.agent.inputs), true
}

func (self *harnessManyRunView) TrustedTexts() ([]string, bool) {
	return nil, true
}

// The agent of id, nil for one the test did not start.
func (self *HarnessManyForTest) agentOf(id Id) *harnessManyAgent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.agents[id]
}

// Whether the time to work is over.
func (self *HarnessManyForTest) over() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !time.Now().Before(self.until)
}

// Fails the test with what went wrong, the first ten times.
func (self *HarnessManyForTest) failf(format string, args ...any) {
	if self.errorCount.Add(1) <= 10 {
		self.t.Errorf(format, args...)
	}
}

// The catalog of the one scripted model.
func (self *HarnessManyForTest) Catalog(ctx context.Context) (*InferCatalog, error) {
	return self.catalog, nil
}

// Every request passes.
func (self *HarnessManyForTest) Check(ctx context.Context, request *InferRequest) error {
	return nil
}

// Answers as the file header says. A call that offers no tools, as one that sums a context up, is answered in a few
// words and ends no wait.
func (self *HarnessManyForTest) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	agent := (*harnessManyAgent)(nil)
	if request.AgentId != nil {
		agent = self.agentOf(*request.AgentId)
	}
	events := make(chan *InferEvent)
	if agent == nil || len(request.Tools) == 0 {
		go func() {
			defer close(events)
			for _, event := range harnessTextCall("Nothing to add.").events {
				if !harnessManySend(ctx, events, event) {
					return
				}
			}
		}()
		return events, nil
	}
	call := agent.next(self.over())
	go func() {
		defer close(events)
		self.stream(ctx, agent, call, events)
	}()
	return events, nil
}

// Sends event, or answers false once ctx ended.
func harnessManySend(ctx context.Context, events chan<- *InferEvent, event *InferEvent) bool {
	select {
	case events <- event:
		return true
	case <-ctx.Done():
		return false
	}
}

// One answer of agent's: its text over its time, then call, nil for none.
func (self *HarnessManyForTest) stream(ctx context.Context, agent *harnessManyAgent, call *InferToolCall, events chan<- *InferEvent) {
	if !harnessManySend(ctx, events, &InferEvent{Kind: InferEventStart}) {
		return
	}
	agent.stateLock.Lock()
	// each agent's answers end at times of their own
	pieceCount := harnessManyPieceMinCount + (agent.index*7+agent.sentCount*17)%(harnessManyPieceMaxCount-harnessManyPieceMinCount+1)
	agent.stateLock.Unlock()
	ticker := time.NewTicker(harnessManyPieceInterval)
	defer ticker.Stop()
	for range pieceCount {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
		// base 36, so no redactor takes it for a number of the person's
		sent := strconv.FormatInt(time.Since(self.began).Milliseconds(), 36)
		if !harnessManySend(ctx, events, &InferEvent{Kind: InferEventText, Text: sent + " some words of it\n"}) {
			return
		}
		agent.stateLock.Lock()
		agent.sentCount += 1
		agent.stateLock.Unlock()
	}
	last := []*InferEvent{}
	if call != nil {
		last = append(last, &InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: call.Id, Name: call.Name}},
			&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: call.Id, Arguments: call.Arguments}},
			&InferEvent{Kind: InferEventToolCallEnd, ToolCall: call})
	}
	last = append(last, &InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 10, OutputTokens: 2, ChargeNanoUsd: 1000}})
	for _, event := range last {
		if !harnessManySend(ctx, events, event) {
			return
		}
	}
	if call != nil {
		agent.stateLock.Lock()
		agent.answered = time.Now()
		agent.stateLock.Unlock()
	}
	harnessManySend(ctx, events, &InferEvent{Kind: InferEventEnd})
}

// Ends the wait for this call, and answers the tool its answer calls, nil for the prompt's last or once the time is over.
func (self *harnessManyAgent) next(over bool) *InferToolCall {
	now := time.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.answered.IsZero() {
		// a tool may begin before its answer ends (harness_tool_early.go)
		self.waits = append(self.waits, &harnessManyWait{tool: self.tool, whole: now.Sub(self.answered),
			before: max(0, self.started.Sub(self.answered)), ran: self.ended.Sub(self.started), after: now.Sub(self.ended)})
		self.answered = time.Time{}
	}
	if over {
		self.left = 0
	}
	if self.left == 0 {
		return nil
	}
	self.left -= 1
	arguments := any(nil)
	if self.left == 0 {
		self.tool, arguments = WebFetchToolName, map[string]any{"url": self.pageUrl(len(self.inputs))}
	} else {
		path := fmt.Sprintf("notes/%d.md", self.fileCalls/4)
		switch self.fileCalls % 4 {
		case 0:
			self.tool, arguments = "write", map[string]any{"path": path,
				"content": strings.Repeat("a line of a synthetic note that says nothing\n", 20) + "state: open\n"}
		case 2:
			self.tool, arguments = "edit", map[string]any{"path": path,
				"edits": []map[string]any{{"oldText": "state: open", "newText": "state: done"}}}
		default:
			self.tool, arguments = "read", map[string]any{"path": path}
		}
		self.fileCalls += 1
	}
	encoded, err := json.Marshal(arguments)
	if err != nil {
		panic(err)
	}
	return &InferToolCall{Id: fmt.Sprintf("call_%d_%d", len(self.inputs), self.left), Name: self.tool, Arguments: string(encoded)}
}

// The page of the agent's prompt-th prompt, from 1.
func (self *harnessManyAgent) pageUrl(prompt int) string {
	return fmt.Sprintf("http://site.example/%d/%d", self.index, prompt)
}

// Follows each tool as it begins and ends, in its loop's own order. One that fails fails the test.
func (self *HarnessManyForTest) observe(agentId Id, event *HarnessEvent) {
	switch event.Type {
	case HarnessEventToolExecutionStart, HarnessEventToolExecutionEnd:
		agent := self.agentOf(agentId)
		if agent == nil {
			return
		}
		func() {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			if event.Type == HarnessEventToolExecutionStart {
				agent.started = time.Now()
			} else {
				agent.ended = time.Now()
			}
		}()
		var isError bool
		if event.Decode("isError", &isError) && isError {
			self.failf("agent %d's %s failed: %s", agent.index, event.Field("toolName"), event.Field("result"))
		}
	case HarnessEventAutoRetryStart:
		self.failf("a call was made again: %s", event.Field("errorMessage"))
	}
}

// A view of the agent: how late each piece of its text came.
func (self *harnessManyAgent) view(began time.Time) func(event *HarnessEvent) {
	return func(event *HarnessEvent) {
		if event.Type != HarnessEventMessageUpdate {
			return
		}
		nested := event.AssistantMessageEvent()
		if nested == nil || nested.Type != HarnessAssistantEventTextDelta {
			return
		}
		now := time.Since(began)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// an event may hold several pieces, or a part of one
		pieces := strings.Split(self.part+nested.Delta, "\n")
		self.part = pieces[len(pieces)-1]
		for _, piece := range pieces[:len(pieces)-1] {
			sent, _, _ := strings.Cut(piece, " ")
			if at, err := strconv.ParseInt(sent, 36, 64); err == nil {
				self.lags = append(self.lags, now-time.Duration(at)*time.Millisecond)
			}
		}
	}
}

// The duration at the percent-th percentile of sorted.
func harnessManyPercentile(sorted []time.Duration, percent int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[min(len(sorted)-1, len(sorted)*percent/100)]
}

// Has agentCount agents work for duration, and fails the test where a call was refused or failed, an agent fell behind,
// a wait passed its bound at the 95th percentile, or a piece of text came late or never.
func (self *HarnessManyForTest) Work(agentCount int, duration time.Duration) {
	self.t.Helper()
	agents := []*harnessManyAgent{}
	for i := range agentCount {
		opened, err := self.harness.NewAgent(self.t.Context(), &HarnessAgentSpec{Name: fmt.Sprintf("worker-%d", i), Model: harnessTestModel,
			Hedge: HarnessHedgeOff})
		if err != nil {
			self.t.Fatal(err)
		}
		agent := &harnessManyAgent{agent: opened, index: i}
		agents = append(agents, agent)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.agents[opened.Id()] = agent
		}()
		self.t.Cleanup(opened.Subscribe(agent.view(self.began)))
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.until = time.Now().Add(duration)
	}()
	var working sync.WaitGroup
	for _, agent := range agents {
		working.Go(func() { self.work(agent) })
	}
	working.Wait()
	self.awaitTexts(agents)
	self.judge(agents, duration)
}

// Prompts agent until the time is over.
func (self *HarnessManyForTest) work(agent *harnessManyAgent) {
	for !self.over() {
		text := func() string {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			agent.left = harnessManyPromptCallCount
			text := "Keep your notes, then read " + agent.pageUrl(len(agent.inputs)+1)
			agent.inputs = append(agent.inputs, text)
			return text
		}()
		if err := agent.agent.Prompt(self.t.Context(), text, nil); err != nil {
			self.failf("agent %d took no prompt: %v", agent.index, err)
			return
		}
		if err := agent.agent.WaitForIdle(self.t.Context()); err != nil {
			self.failf("agent %d: %v", agent.index, err)
			return
		}
		agent.stateLock.Lock()
		left := agent.left
		agent.stateLock.Unlock()
		if left != 0 {
			self.failf("agent %d stopped with %d calls to go", agent.index, left)
			return
		}
	}
}

// Waits until the views have every piece of text, 30 s at most: judge counts what is missing.
func (self *HarnessManyForTest) awaitTexts(agents []*harnessManyAgent) {
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if !slices.ContainsFunc(agents, func(agent *harnessManyAgent) bool {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			return len(agent.lags) < agent.sentCount
		}) {
			return
		}
	}
}

// See Work.
func (self *HarnessManyForTest) judge(agents []*harnessManyAgent, duration time.Duration) {
	self.t.Helper()
	// half of what an agent does that waits for nothing
	answer := harnessManyPieceInterval * (harnessManyPieceMinCount + harnessManyPieceMaxCount) / 2
	least := int(duration / (2 * answer))
	waits, lags := []*harnessManyWait{}, []time.Duration{}
	for _, agent := range agents {
		func() {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			waits, lags = append(waits, agent.waits...), append(lags, agent.lags...)
			if len(agent.waits) < least {
				self.failf("agent %d made %d calls, fewer than %d", agent.index, len(agent.waits), least)
			}
			if len(agent.lags) != agent.sentCount {
				self.failf("agent %d's view got %d of %d pieces of text", agent.index, len(agent.lags), agent.sentCount)
			}
		}()
	}
	percentiles := func(tool string, of func(wait *harnessManyWait) time.Duration) (count int, half time.Duration, most time.Duration, worst time.Duration) {
		durations := []time.Duration{}
		for _, wait := range waits {
			if tool == "" || wait.tool == tool {
				durations = append(durations, of(wait))
			}
		}
		slices.Sort(durations)
		return len(durations), harnessManyPercentile(durations, 50), harnessManyPercentile(durations, 95), harnessManyPercentile(durations, 100)
	}
	whole := func(wait *harnessManyWait) time.Duration { return wait.whole }
	for _, tool := range []string{"write", "read", "edit", WebFetchToolName, ""} {
		count, half, most, worst := percentiles(tool, whole)
		_, _, before, _ := percentiles(tool, func(wait *harnessManyWait) time.Duration { return wait.before })
		_, _, ran, _ := percentiles(tool, func(wait *harnessManyWait) time.Duration { return wait.ran })
		_, _, after, _ := percentiles(tool, func(wait *harnessManyWait) time.Duration { return wait.after })
		self.t.Logf("%-9s %6d calls: %v at p50, %v at p95, %v at most; at p95 %v before the tool, %v in it, %v after it",
			cmp.Or(tool, "all"), count, half, most, worst, before, ran, after)
	}
	slices.Sort(lags)
	lag := harnessManyPercentile(lags, 100)
	self.t.Logf("%d agents for %v; %d pieces of text, %v late at p95 and %v at most", len(agents), duration, len(lags),
		harnessManyPercentile(lags, 95), lag)
	if _, _, most, _ := percentiles("", whole); harnessManyWaitBound <= most {
		self.t.Errorf("a tool call waits %v at p95, not under %v", most, harnessManyWaitBound)
	}
	if harnessManyTextBound < lag {
		self.t.Errorf("a piece of text came %v late, past %v", lag, harnessManyTextBound)
	}
	if count := self.refusedCount.Load(); count != 0 {
		self.t.Errorf("a limit of the device refused %d fetches", count)
	}
	if count := self.errorCount.Load(); 10 < count {
		self.t.Errorf("%d failures in all, the first 10 above", count)
	}
}
