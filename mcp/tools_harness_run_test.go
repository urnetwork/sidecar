//go:build !js && !ios && !android && !sdk_mobile_bind

// The run tools over MCP (DESIGN-MCP.md §51.11; D-AG-16, D-AG-17, D-AG-24), on a fake Harness, fake targets and fake
// shares, and a fake of the person's connected harnesses with no session open (tools_attached_test.go has theirs):
// AGENT-28's steps (a connected harness hands a task to sidecar's Harness on this device, waits, steers and
// stops), AGENT-30's step 1 (never a model the asking session offers), AGENT-17's and AGENT-29's legs on interfaces
// (on: "enclave" and another device, O, kind 24, through the target; a plain refusal where none is), and
// AGENT-18's and AGENT-19's (harness_models lists a Team member's grant naming the login's kind; another Team's, an
// ended or an ungranted share is neither listed nor run on).

package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A fake Harness on this device, per tool network.
var testSubagentHarnesses sync.Map

func (self *fakeMcpToolNetwork) subagentHarness() (mcpSubagentHarness, error) {
	if harness, ok := testSubagentHarnesses.Load(self); ok {
		return harness.(*testSubagentHarness), nil
	}
	return nil, errMcpHarnessUnavailable
}

type testSubagentHarness struct {
	stateLock sync.Mutex
	refused   map[string]error
	started   []*sidecar.HarnessSubagentStart
	runs      []*testLocalSubagent
}

func (self *testSubagentHarness) SubagentDepthMax() int {
	return sidecar.DefaultHarnessSubagentDepthMax
}

func (self *testSubagentHarness) SubagentModelCheck(ctx context.Context, asker *sidecar.RunAsker, model string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refused[model]
}

func (self *testSubagentHarness) startSubagent(ctx context.Context, start *sidecar.HarnessSubagentStart) (mcpLocalSubagent, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.started = append(self.started, start)
	run := &testLocalSubagent{runId: sidecar.NewId(), progress: []*sidecar.HarnessSubagentProgress{
		{State: sidecar.HarnessSubagentWaiting, Tools: []string{"bash"}, Prompt: &sidecar.HarnessSubagentPrompt{
			ApprovalId: sidecar.NewId().String(), Kind: "mail_send", Text: "send the summary to ops", At: sidecar.HarnessSubagentPromptAtDevices}},
		{State: sidecar.HarnessSubagentDone, Result: "the summary", StopReason: sidecar.HarnessStopEnded},
	}}
	self.runs = append(self.runs, run)
	return run, nil
}

type testLocalSubagent struct {
	stateLock sync.Mutex
	runId     sidecar.Id
	progress  []*sidecar.HarnessSubagentProgress
	steers    []string
	// the run each steer came from
	steerRunIds []sidecar.Id
	stopped     bool
	ended       bool
}

func (self *testLocalSubagent) RunId() sidecar.Id {
	return self.runId
}

func (self *testLocalSubagent) Wait(ctx context.Context, timeout time.Duration) (*sidecar.HarnessSubagentProgress, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopped {
		return &sidecar.HarnessSubagentProgress{State: sidecar.HarnessSubagentStopped, StopReason: sidecar.HarnessStopAborted}, nil
	}
	progress := self.progress[0]
	if 1 < len(self.progress) {
		self.progress = self.progress[1:]
	}
	copied := *progress
	if progress.Prompt != nil {
		prompt := *progress.Prompt
		copied.Prompt = &prompt
	}
	return &copied, nil
}

func (self *testLocalSubagent) Steer(ctx context.Context, steer *sidecar.HarnessSubagentSteer) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopped {
		return sidecar.ErrHarnessSubagentInvalid
	}
	mode := "steer:"
	if steer.FollowUp {
		mode = "follow_up:"
	}
	self.steers = append(self.steers, mode+steer.Text)
	self.steerRunIds = append(self.steerRunIds, *steer.RunId)
	return nil
}

func (self *testLocalSubagent) Ended() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopped || self.ended
}

func (self *testLocalSubagent) Stop() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopped = true
}

// A target off this device: an enclave's Harness or another device's.
type testSubagentTarget struct {
	stateLock sync.Mutex
	pending   *sidecar.Id
	started   []*McpSubagentStart
	steers    []string
	stops     []string
}

func (self *testSubagentTarget) Start(ctx context.Context, start *McpSubagentStart) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.started = append(self.started, start)
	if self.pending != nil {
		return "", &sidecar.ApprovalPendingError{ApprovalId: *self.pending}
	}
	return "r1", nil
}

func (self *testSubagentTarget) Wait(ctx context.Context, runId string, timeout time.Duration) (*sidecar.HarnessSubagentProgress, error) {
	return &sidecar.HarnessSubagentProgress{State: sidecar.HarnessSubagentDone, Result: "from " + runId}, nil
}

func (self *testSubagentTarget) Steer(ctx context.Context, runId string, text string, followUp bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.steers = append(self.steers, runId+":"+text)
	return nil
}

func (self *testSubagentTarget) Stop(ctx context.Context, runId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stops = append(self.stops, runId)
	return nil
}

// The env with the run tools on a holder server whose sources and targets a test sets, and a fake Harness.
type testHarnessRunEnv struct {
	*testToolEnv
	holder    *McpServer
	subagents *testSubagentHarness
	connected *testAttachedTasks
	conn      *testMcpConn
}

func newTestHarnessRunEnv(t *testing.T) *testHarnessRunEnv {
	t.Helper()
	holder := &McpServer{}
	env := newTestToolEnvWith(t, func(catalog *McpCatalog) { addHarnessRunTools(catalog, holder) })
	harness := &testSubagentHarness{refused: map[string]error{}}
	testSubagentHarnesses.Store(env.tools, harness)
	t.Cleanup(func() { testSubagentHarnesses.Delete(env.tools) })
	connected := &testAttachedTasks{runs: map[string]*testAttachedRun{}}
	testAttachedTaskNetworks.Store(env.tools, connected)
	t.Cleanup(func() { testAttachedTaskNetworks.Delete(env.tools) })
	return &testHarnessRunEnv{testToolEnv: env, holder: holder, subagents: harness, connected: connected, conn: env.conn("2025-06-18")}
}

// A tool's data, failing on an error.
func (self *testHarnessRunEnv) data(name string, arguments any, out any) *mcpResultEnvelope {
	self.t.Helper()
	envelope := testEnvelopeOf(self.t, self.callTool(self.conn, "2025-06-18", name, arguments))
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		self.t.Fatalf("%s's data %s: %v", name, envelope.Data, err)
	}
	return envelope
}

// A tool's error, failing on a result.
func (self *testHarnessRunEnv) refusal(name string, arguments any) *testMcpResponse {
	self.t.Helper()
	response := self.callTool(self.conn, "2025-06-18", name, arguments)
	if response.Error == nil {
		self.t.Fatalf("%s answered %s", name, response.Result)
	}
	return response
}

// AGENT-28 on a fake Harness: harness_run with harness "ur" starts at once on this device, W, tainted, the record
// naming the session's agent and Claude Code; harness_run_wait shows a prompt waiting at the person's devices, then the
// result, untrusted and tainting the asker's run; the run is steered; a second run is stopped.
func TestHarnessRunHandsATaskToSidecarsHarness(t *testing.T) {
	env := newTestHarnessRunEnv(t)
	out := &mcpHarnessRunOut{}
	env.data("harness_run", map[string]any{"harness": "ur", "model": "local:scripted", "task": "summarize the notes"}, out)
	if out.Run == "" || out.On != "device" || out.Outcome != mcpHarnessRunStarted || !out.Tainted {
		t.Fatalf("harness_run: %+v", out)
	}
	if len(env.subagents.started) != 1 {
		t.Fatalf("%d starts", len(env.subagents.started))
	}
	start := env.subagents.started[0]
	if start.Model != "local:scripted" || start.Task != "summarize the notes" || start.Asker.Agent != "builder" ||
		start.Asker.Harness != "claude" || start.Asker.Depth != 1 || start.Asker.AgentId == nil ||
		start.Asker.RunId == nil || *start.Asker.RunId != env.runId {
		t.Fatalf("the start: %+v, asker %+v", start, start.Asker)
	}
	sunk := env.sink.sunk()
	if len(sunk) != 1 || sunk[0].toolName != "harness_run" {
		t.Fatalf("harness_run is recorded as a W call: %+v", sunk)
	}
	if env.network.runs.Tainted(env.runId) {
		t.Fatal("starting the run tainted the asker")
	}

	waited := &mcpHarnessRunWaitOut{}
	envelope := env.data("harness_run_wait", map[string]any{"run": out.Run, "timeout_ms": 10}, waited)
	if envelope.Trust != McpTrustUntrusted || !env.network.runs.Tainted(env.runId) {
		t.Fatalf("a wait's result is untrusted and taints the asker: %s", envelope.Trust)
	}
	if waited.State != sidecar.HarnessSubagentWaiting || waited.Prompt == nil || waited.Prompt.At != sidecar.HarnessSubagentPromptAtDevices ||
		!strings.Contains(waited.Prompt.Text, McpUntrustedBegin) || len(waited.Tools) != 1 {
		t.Fatalf("the waiting prompt: %+v", waited.HarnessSubagentProgress)
	}
	acted := &mcpHarnessRunActOut{}
	env.data("harness_run_steer", map[string]any{"run": out.Run, "text": "only the security fixes"}, acted)
	env.data("harness_run_steer", map[string]any{"run": out.Run, "text": "then the rest", "mode": "follow_up"}, acted)
	if run := env.subagents.runs[0]; len(run.steers) != 2 || run.steers[0] != "steer:only the security fixes" || run.steers[1] != "follow_up:then the rest" ||
		run.steerRunIds[0] != env.runId || run.steerRunIds[1] != env.runId {
		t.Fatalf("the steers: %v from %v", run.steers, run.steerRunIds)
	}
	env.data("harness_run_wait", map[string]any{"run": out.Run}, waited)
	if waited.State != sidecar.HarnessSubagentDone || !strings.Contains(waited.Result, "the summary") ||
		!strings.Contains(waited.Result, McpUntrustedBegin) {
		t.Fatalf("the result: %+v", waited.HarnessSubagentProgress)
	}

	second := &mcpHarnessRunOut{}
	env.data("harness_run", map[string]any{"harness": "ur", "model": "local:scripted", "task": "a long task"}, second)
	env.data("harness_run_stop", map[string]any{"run": second.Run}, acted)
	if acted.Outcome != "stopped" || !env.subagents.runs[1].stopped {
		t.Fatalf("the stop: %+v", acted)
	}
	env.data("harness_run_wait", map[string]any{"run": second.Run}, waited)
	if waited.State != sidecar.HarnessSubagentStopped {
		t.Fatalf("the stopped run: %+v", waited.HarnessSubagentProgress)
	}
	if response := env.refusal("harness_run_steer", map[string]any{"run": second.Run, "text": "go on"}); !strings.Contains(response.Error.Message, "stopped") {
		t.Fatalf("a steer after the stop: %s", response.Error.Message)
	}
	// a run that failed says why, as untrusted as its other words, in the field a connected harness's run uses
	third := &mcpHarnessRunOut{}
	env.data("harness_run", map[string]any{"harness": "ur", "model": "local:scripted", "task": "a task that fails"}, third)
	env.subagents.runs[2].progress = []*sidecar.HarnessSubagentProgress{{State: sidecar.HarnessSubagentDone, StopReason: sidecar.HarnessStopError,
		Failure: "the model's context is full"}}
	failed := map[string]any{}
	env.data("harness_run_wait", map[string]any{"run": third.Run}, &failed)
	if reason, _ := failed["reason"].(string); failed["stop_reason"] != sidecar.HarnessStopError || !strings.Contains(reason, "the model's context is full") ||
		!strings.Contains(reason, McpUntrustedBegin) || failed["failure"] != nil {
		t.Fatalf("the failed run: %+v", failed)
	}
	// a run id the session's agent didn't start is no run of its
	if response := env.refusal("harness_run_wait", map[string]any{"run": sidecar.NewId().String()}); response.Error.Code != McpCodeRefused {
		t.Fatalf("an unknown run: %+v", response.Error)
	}
}

// AGENT-30's step 1 and AGENT-29's step 3 on the admission: a model the asking session offers itself is refused naming
// why; a model the network can't use is refused before anything starts; another harness's run goes to a session of it,
// entry 29's, and is refused while none is open; the enclave, which no network serves, says so in words, never
// not_available_yet; every daemon's server reaches the person's devices; the effort and busy options are a connected
// harness's session's.
func TestHarnessRunRefusesBeforeAnythingStarts(t *testing.T) {
	env := newTestHarnessRunEnv(t)
	env.subagents.refused["plan:chatgpt"] = &sidecar.HarnessLaunchError{Code: sidecar.HarnessLaunchModelRefused, Message: "limited_use"}

	if response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": "harness/claude/opus", "task": "t"}); !strings.Contains(response.Error.Message, "asking session offers this model") {
		t.Errorf("the asker's own model: %s", response.Error.Message)
	}
	if response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": "plan:chatgpt", "task": "t"}); !strings.Contains(response.Error.Message, "can't use this model") {
		t.Errorf("an unusable model: %s", response.Error.Message)
	}
	if response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": "local:scripted", "task": "t", "effort": "high"}); response.Error.Code != McpCodeInvalidArguments {
		t.Errorf("an effort for sidecar's Harness: %+v", response.Error)
	}
	answerOf := func(arguments map[string]any) *McpCatalogAnswerData {
		t.Helper()
		response := env.refusal("harness_run", arguments)
		data := &McpCatalogAnswerData{}
		if response.Error.Code != McpCodeUnavailable || json.Unmarshal(response.Error.Data, data) != nil {
			t.Fatalf("%v: %+v", arguments, response.Error)
		}
		return data
	}
	if response := env.refusal("harness_run", map[string]any{"harness": "codex", "model": "harness/codex/gpt", "task": "t"}); response.Error.Code != McpCodeRefused ||
		!strings.HasPrefix(response.Error.Message, "no_such_offer") {
		t.Errorf("a connected harness's session's run with none open: %+v", response.Error)
	}
	if response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": "server:granted", "task": "t", "on": "enclave"}); response.Error.Code != McpCodeRefused ||
		!strings.Contains(response.Error.Message, "has no MCP enclave") || strings.Contains(response.Error.Message, "yet") {
		t.Errorf("on the enclave where none is: %+v", response.Error)
	}
	if targets := env.server.subagentTargetsOf(); targets.Device == nil || targets.Enclave != nil {
		t.Errorf("a daemon's server's targets: %+v", targets)
	}
	if len(env.subagents.started) != 0 {
		t.Fatalf("a refused run started: %d", len(env.subagents.started))
	}
}

// AGENT-29's step 3: a model the network can't use is refused naming the rule that refuses it, in this release's own
// words, and nothing starts.
func TestHarnessRunNamesWhyAModelIsRefused(t *testing.T) {
	env := newTestHarnessRunEnv(t)
	for _, refused := range []struct {
		cause *sidecar.InferError
		leads string
		names string
	}{
		{cause: &sidecar.InferError{Code: sidecar.InferErrorModelRefused, Reason: string(sidecar.ComputeModelRuleFloor)}, leads: "model_refused: ", names: "assurance floor"},
		{cause: &sidecar.InferError{Code: sidecar.InferErrorModelRefused, Reason: string(sidecar.ComputeModelRuleProvider)}, leads: "model_refused: ", names: "provider"},
		{cause: &sidecar.InferError{Code: sidecar.InferErrorModelRefused, Reason: string(sidecar.ComputeModelRuleTeeOnly)}, leads: "model_refused: ", names: "TEE only"},
		{cause: &sidecar.InferError{Code: sidecar.InferErrorModelRefused, Reason: string(sidecar.ComputeModelRuleAllow)}, leads: "model_refused: ", names: "allowed models"},
		{cause: &sidecar.InferError{Code: sidecar.InferErrorTeeUnverified}, leads: "model_refused: ", names: "verified"},
		{cause: &sidecar.InferError{Code: sidecar.InferErrorServiceModel}, leads: "service_model: ", names: "limited use"},
	} {
		refused.cause.Message = "secret-policy-words"
		env.subagents.refused["remote-model"] = &sidecar.HarnessLaunchError{Code: sidecar.HarnessLaunchModelRefused, Message: refused.cause.Message, Err: refused.cause}
		response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": "remote-model", "task": "t"})
		if response.Error.Code != McpCodeRefused || !strings.HasPrefix(response.Error.Message, refused.leads) ||
			!strings.Contains(response.Error.Message, refused.names) || strings.Contains(response.Error.Message, "secret-") {
			t.Errorf("%s by %q: %d %s", refused.cause.Code, refused.cause.Reason, response.Error.Code, response.Error.Message)
		}
	}
	if len(env.subagents.started) != 0 {
		t.Fatalf("a refused run started: %d", len(env.subagents.started))
	}
}

// What a subagent read restricts whoever reads its words (DESIGN-COMPUTE §25.10): a private run's result marks its
// asker's run first, and a limited_use one's reaches no session whose model calls the router does not check.
func TestHarnessRunWaitCarriesTheRunsMarks(t *testing.T) {
	env := newTestHarnessRunEnv(t)
	start := func(marks sidecar.HarnessMark) string {
		out := &mcpHarnessRunOut{}
		env.data("harness_run", map[string]any{"harness": "ur", "model": "local:scripted", "task": "read the mail"}, out)
		run := env.subagents.runs[len(env.subagents.runs)-1]
		run.progress = []*sidecar.HarnessSubagentProgress{{State: sidecar.HarnessSubagentDone, Result: "canary-words", Marks: marks}}
		return out.Run
	}
	marksOf := func() sidecar.HarnessMark {
		names, err := env.network.runs.Marks(env.runId)
		if err != nil {
			t.Fatal(err)
		}
		return sidecar.HarnessMarkOf(names)
	}
	waited := &mcpHarnessRunWaitOut{}
	env.data("harness_run_wait", map[string]any{"run": start(0)}, waited)
	if !strings.Contains(waited.Result, "canary-words") || marksOf() != 0 {
		t.Fatalf("an unmarked run's result %q left the asker marked %v", waited.Result, marksOf().Names())
	}
	env.data("harness_run_wait", map[string]any{"run": start(sidecar.HarnessMarkPrivate)}, waited)
	if !strings.Contains(waited.Result, "canary-words") || marksOf() != sidecar.HarnessMarkPrivate {
		t.Fatalf("a private run's result %q left the asker marked %v", waited.Result, marksOf().Names())
	}
	response := env.refusal("harness_run_wait", map[string]any{"run": start(sidecar.HarnessMarkPrivate | sidecar.HarnessMarkLimitedUse)})
	if response.Error.Code != McpCodeRefused || !strings.HasPrefix(response.Error.Message, "service_model: ") ||
		strings.Contains(response.Error.Message, "canary-words") || strings.Contains(string(response.Error.Data), "canary-words") {
		t.Fatalf("a limited_use run's result, to a session off the gateway: %+v", response.Error)
	}
}

// A daemon full of runs drops the ended ones, those read first and then the oldest, and refuses a run before it starts
// only while every place is a run's at work.
func TestHarnessRunsKeepTheirPlacesForWork(t *testing.T) {
	runs := &mcpHarnessRuns{maxCount: 3, runs: map[string]*mcpHarnessRun{}}
	started := 0
	add := func(runId string, subagent *testLocalSubagent) error {
		_, err := runs.add(func() (string, *mcpHarnessRun, error) {
			started += 1
			return runId, &mcpHarnessRun{local: subagent}, nil
		})
		return err
	}
	working, endedFirst, endedRead := &testLocalSubagent{}, &testLocalSubagent{ended: true}, &testLocalSubagent{ended: true}
	for _, run := range []struct {
		runId    string
		subagent *testLocalSubagent
	}{{"working", working}, {"ended-first", endedFirst}, {"ended-read", endedRead}} {
		if err := add(run.runId, run.subagent); err != nil {
			t.Fatal(err)
		}
	}
	runs.finish(runs.runs["ended-read"])
	for _, step := range []struct {
		runId string
		gone  string
	}{{"second", "ended-read"}, {"third", "ended-first"}} {
		if err := add(step.runId, &testLocalSubagent{}); err != nil || runs.runs[step.gone] != nil || runs.runs["working"] == nil || len(runs.runs) != 3 {
			t.Fatalf("%s took the place of none of the ended runs, want %s's: %v, %v", step.runId, step.gone, runs.runs, err)
		}
	}
	if err := add("fourth", &testLocalSubagent{}); err != errMcpHarnessRunFull || started != 5 {
		t.Fatalf("a run past a daemon full of work: %v, %d started", err, started)
	}
	// a start that failed gives its place back
	runs.finish(runs.runs["working"])
	refused := sidecar.ErrHarnessSubagentInvalid
	if _, err := runs.add(func() (string, *mcpHarnessRun, error) { return "", nil, refused }); err != refused {
		t.Fatal(err)
	}
	if err := add("fifth", &testLocalSubagent{}); err != nil {
		t.Fatalf("the place of a start that failed: %v", err)
	}
}

// A model whose provider's disclosure nobody acknowledged: the refusal names the disclosure and the command that shows
// it, with its summary line where the network's check reads one, and nothing starts (DESIGN-COMPUTE §15.2, SAFE-2).
func TestHarnessRunNamesTheDisclosureToAcknowledge(t *testing.T) {
	env := newTestHarnessRunEnv(t)
	env.subagents.refused["engy-fixture"] = &sidecar.HarnessLaunchError{Code: sidecar.HarnessLaunchDisclosureRequired,
		DisclosureId: "inference:engy", DisclosureVersion: 2, Message: "synthetic"}
	response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": "engy-fixture", "task": "t"})
	if response.Error.Code != McpCodeRefused || !strings.HasPrefix(response.Error.Message, "disclosure_required: inference:engy is not acknowledged") ||
		!strings.Contains(response.Error.Message, "ur disclosures ack inference:engy") {
		t.Errorf("the refusal with no text to show: %+v", response.Error)
	}
	if len(env.subagents.started) != 0 {
		t.Fatalf("a refused run started: %d", len(env.subagents.started))
	}
	for _, member := range []bool{true, false} {
		call := &McpCall{Network: &testMcpCalendarNetwork{check: newTestMcpCalendarDisclosureCheck(t, member)}}
		message := mcpHarnessDisclosureError(context.Background(), call, "connect:google").Error()
		if !strings.HasPrefix(message, "disclosure_required: connect:google is not acknowledged (") ||
			!strings.Contains(message, "ur disclosures ack connect:google") || strings.Contains(message, "--network") == member {
			t.Errorf("the refusal with the policy's text, on a member's device %t: %s", member, message)
		}
	}
}

// AGENT-17's and AGENT-29's legs on interfaces: on "enclave" (which implies harness "ur") and on another device go to
// the installed target, O, kind 24, tainted, the record naming the asker, filing through the gate; its wait, steer and
// stop go to the same run; a kind 24 still waiting answers approval_pending with its id.
func TestHarnessRunHandsOffToTheEnclavesHarness(t *testing.T) {
	env := newTestHarnessRunEnv(t)
	enclave, device := &testSubagentTarget{}, &testSubagentTarget{}
	env.holder.SetSubagentTargets(&McpSubagentTargets{
		Enclave: func(call *McpCall) (McpSubagentTarget, error) { return enclave, nil },
		Device: func(call *McpCall, name string) (McpSubagentTarget, error) {
			if name != "desktop" {
				t.Errorf("the device %q", name)
			}
			return device, nil
		},
	})
	out := &mcpHarnessRunOut{}
	env.data("harness_run", map[string]any{"model": "server:granted", "task": "triage the inbox", "on": "enclave"}, out)
	if out.Outcome != mcpHarnessRunStarted || out.On != "enclave" || out.Run != "enclave:r1" {
		t.Fatalf("the hand-off: %+v", out)
	}
	start := enclave.started[0]
	if start.Tier != McpTierOutward || start.OutwardKind != 24 || !start.Tainted || start.Request.Harness != "ur" ||
		start.Record == nil || start.Record.Agent != "builder" || start.Record.Harness != "claude" || start.Authorize == nil {
		t.Fatalf("the enclave's start: %+v", start)
	}
	waited := &mcpHarnessRunWaitOut{}
	env.data("harness_run_wait", map[string]any{"run": out.Run}, waited)
	if !strings.Contains(waited.Result, "from r1") || !strings.Contains(waited.Result, McpUntrustedBegin) {
		t.Fatalf("the enclave's result: %q", waited.Result)
	}
	acted := &mcpHarnessRunActOut{}
	env.data("harness_run_steer", map[string]any{"run": out.Run, "text": "skip newsletters"}, acted)
	env.data("harness_run_stop", map[string]any{"run": out.Run}, acted)
	if len(enclave.steers) != 1 || enclave.steers[0] != "r1:skip newsletters" || len(enclave.stops) != 1 {
		t.Fatalf("the enclave's steer and stop: %v %v", enclave.steers, enclave.stops)
	}

	pending := sidecar.NewId()
	device.pending = &pending
	out = &mcpHarnessRunOut{}
	env.data("harness_run", map[string]any{"harness": "ur", "model": "local:scripted", "task": "t", "on": "desktop"}, out)
	if out.Outcome != mcpHarnessRunApprovalPending || out.ApprovalId != pending.String() || out.Run != "" {
		t.Fatalf("a kind 24 waiting: %+v", out)
	}
	if response := env.refusal("harness_run", map[string]any{"harness": "codex", "model": "m", "task": "t", "on": "enclave"}); response.Error.Code != McpCodeInvalidArguments {
		t.Errorf("another harness on the enclave: %+v", response.Error)
	}
}

// AGENT-18 and AGENT-19 on fake shares: harness_models lists Dana's grant to her Team's members' agents, naming the
// login's kind and fencing her name, and none of another Team's, an expired or a revoked share; a run on a share that
// doesn't reach the agent is refused naming the grant, and one that does waits on entry 29's delivery; harness_models
// answers only on the person's own device.
func TestHarnessModelsListsTeamGrantsOnly(t *testing.T) {
	env := newTestHarnessRunEnv(t)
	now := env.clock.Now()
	team, otherTeam, dana, sam := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	share := func(model string, teamId sidecar.Id, expires time.Time, revoked bool) *sidecar.HarnessShare {
		return &sidecar.HarnessShare{GrantId: sidecar.NewId(), TeamId: teamId, OwnerMemberId: dana, OwnerName: "Dana",
			Kind: sidecar.HarnessShareKindHarness, LoginKind: sidecar.HarnessShareLoginConsumer, Harness: "claude", Model: model,
			Device: "laptop", Label: "claude in ~/src", Expires: expires, Revoked: revoked, TermsShown: true}
	}
	shares := []*sidecar.HarnessShare{
		share("harness/claude/opus", team, now.Add(7*24*time.Hour), false),
		share("harness/claude/sonnet", otherTeam, now.Add(time.Hour), false),
		share("harness/claude/haiku", team, now.Add(-time.Minute), false),
		share("harness/claude/fable", team, now.Add(time.Hour), true),
	}
	deviceErr := error(nil)
	env.holder.SetHarnessModelSources(&McpHarnessModelSources{
		Device: func(call *McpCall) error { return deviceErr },
		Shares: func(ctx context.Context, call *McpCall) (*McpHarnessShareView, error) {
			return &McpHarnessShareView{TeamId: &team, MemberId: sam, Shares: shares}, nil
		},
	})
	// Sam's agent is the session here: its harness is codex, so a Claude model is no offer of its own
	env.conn = startTestMcpConn(t, env.server, env.harness(sidecartest.FakeHarnessCodex).RelayHello("builder"))
	env.conn.initialize("2025-06-18")

	listed := &mcpHarnessModelsOut{}
	env.data("harness_models", map[string]any{}, listed)
	if len(listed.Models) != 1 || listed.Models[0].Model != "harness/claude/opus" || listed.Models[0].Grant == nil ||
		listed.Models[0].Grant.LoginKind != sidecar.HarnessShareLoginConsumer || !strings.Contains(listed.Models[0].Grant.Member, "Dana") ||
		!strings.Contains(listed.Models[0].Grant.Member, McpUntrustedBegin) {
		t.Fatalf("the listed models: %+v", listed.Models)
	}
	for _, model := range []string{"harness/claude/sonnet", "harness/claude/haiku", "harness/claude/fable", "harness/claude/none"} {
		if response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": model, "task": "t"}); !strings.Contains(response.Error.Message, "grant") {
			t.Errorf("%s: %s", model, response.Error.Message)
		}
	}
	if response := env.refusal("harness_run", map[string]any{"harness": "ur", "model": "harness/claude/opus", "task": "t"}); response.Error.Code != McpCodeUnavailable {
		t.Errorf("the granted model before entry 29's delivery: %+v", response.Error)
	}
	deviceErr = sidecar.ErrComputeSpendNotConsentedDevice
	if response := env.refusal("harness_models", map[string]any{}); !strings.Contains(response.Error.Message, "own device") {
		t.Errorf("off the person's device: %s", response.Error.Message)
	}
}

// The models of connected harnesses and grants are listed whatever keeps the attached sessions from being read; with no
// model to list, the refusal says why there is none.
func TestHarnessModelsStandWithoutAttachedSessions(t *testing.T) {
	for _, c := range []struct {
		err        error
		limitedUse bool
		modelCount int
		want       bool
	}{
		{err: errMcpAgentsRepoAbsent, modelCount: 1, want: true},
		{err: errMcpAgentsReposOff, modelCount: 2, want: true},
		{err: errMcpAgentsRepoAbsent, want: false},
		{err: errMcpAgentsReposOff, want: false},
		{err: errMcpAgentsTaint, want: false},
		{err: errMcpAgentsUnavailable, want: true},
		{err: errMcpAgentsReposOff, limitedUse: true, want: true},
	} {
		if stand := mcpHarnessModelsStand(c.err, c.limitedUse, c.modelCount); stand != c.want {
			t.Errorf("%v, limited_use %t, %d models: %t", c.err, c.limitedUse, c.modelCount, stand)
		}
	}
}
