//go:build !ios_extension && !sidecar_http && !js

package cli

// Runs the session scenarios (bench/session) as a person's session runs: a new network for each run (session_world_test.go),
// the release's Harness, prompt, tools and ur_bash, and the model that ships, on ur-engine in its own confinement. The model
// is asked in the person's words, and the end state is judged. The tests of a release and the work on the starting text
// (skill_standing_local.md) both run this.
//
//	UR_SESSION_MODEL      the folder that bench/session/prepare.sh made, with ur-engine and the models. Without it the
//	                      model isn't asked anything, and the test says so
//	UR_SESSION_SCENARIOS  folders of scenarios, with commas between them
//	UR_SESSION_OUT        the folder of the results: results.jsonl and a transcript for each run
//	UR_SESSION_COUNT      how many times each scenario runs, 1 without it
//	UR_SESSION_TEXT       a file with the starting text, in place of the release's. An empty file is no text
//	UR_SESSION_NAME       the model's name in the release's list, gemma-4-e4b without it
//	UR_SESSION_ONLY       ids of scenarios, with commas between them, in place of all
//	UR_SESSION_TOOLS      the agent's tools, with commas between them, in place of the release's
//	UR_SESSION_HIDE_REPOS 1 for an agent that isn't shown the person's repositories
//	UR_SESSION_STANDIN    in place of UR_SESSION_MODEL, the folder that bench/session/standin.sh filled, for a model that
//	                      ur-engine can't run yet: it answers from llama.cpp's server (session_standin_test.go)
//	UR_SESSION_MANIFEST   a file in place of the release's list of models (infer_manifest.json), to try a model or a chat
//	                      template that no release has, in a program built with sidecar_testhooks
//
// A run that is in the results already isn't made again, so the same command goes on after a stop. A broken one is, and so
// is every run of another build of this program or of ur-engine, whose tools and prompt may be others.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/session"
	// the Harness's shell
	_ "github.com/urnetwork/sidecar/scriptevs"
)

const (
	testSessionModelVariable     = "UR_SESSION_MODEL"
	testSessionScenariosVariable = "UR_SESSION_SCENARIOS"
	testSessionOutVariable       = "UR_SESSION_OUT"
	testSessionCountVariable     = "UR_SESSION_COUNT"
	testSessionTextVariable      = "UR_SESSION_TEXT"
	testSessionNameVariable      = "UR_SESSION_NAME"
	testSessionOnlyVariable      = "UR_SESSION_ONLY"
	testSessionToolsVariable     = "UR_SESSION_TOOLS"
	testSessionHideVariable      = "UR_SESSION_HIDE_REPOS"
	testSessionStandInVariable   = "UR_SESSION_STANDIN"
	testSessionManifestVariable  = "UR_SESSION_MANIFEST"
)

// A token's bytes, as the Harness estimates them.
const testSessionTokenByteCount = 4

// How many characters of a refusal's first line a result keeps.
const testSessionRefusalCharCount = 160

type testSessionSettings struct {
	// The turns after which a run ends, and about how many tokens the model may write in it.
	TurnCount  int
	TokenCount uint64
	// The time from the prompt after which a run ends, and what its network may live in all. A run that time alone ended
	// is broken: it says how busy the computer was, and nothing of the model.
	RunTimeout   time.Duration
	WorldTimeout time.Duration
	// How long a loaded Mac may take to read a model of 3.5 GB, and how long it stays loaded between two runs.
	LoadTimeout time.Duration
	IdleTimeout time.Duration
	// The agent's tools where they aren't the release's (LocalOnlyToolNames), and whether it isn't shown the repositories.
	OnlyToolNames []string
	HideRepos     bool
}

// What was changed of the release for the runs, "" for nothing.
func (self *testSessionSettings) given() string {
	given := []string{}
	if len(self.OnlyToolNames) != 0 {
		given = append(given, "tools "+strings.Join(self.OnlyToolNames, " "))
	}
	if self.HideRepos {
		given = append(given, "no repositories shown")
	}
	return strings.Join(given, ", ")
}

func defaultTestSessionSettings() *testSessionSettings {
	return &testSessionSettings{
		// more than twice what a scenario of two minutes needs
		TurnCount:  30,
		TokenCount: 6000,
		// a loaded Mac took 16 minutes to read the first call
		RunTimeout:   time.Hour,
		WorldTimeout: 90 * time.Minute,
		LoadTimeout:  30 * time.Minute,
		IdleTimeout:  2 * time.Hour,
	}
}

// The model that ships, on the release's engine. One for all runs of a program, so that it loads once.
type testSessionModel struct {
	*sidecar.InferEngineProcess
	*testSessionNotes
}

// An engine whose calls are noted: the release's, or what stands in for it.
type testSessionNoted interface {
	sidecar.InferLocalEngine
	notes() *testSessionNotes
}

// Makes what stands in for the release's engine. nil in a program that was built without sidecar_testhooks.
var newTestSessionStandIn func(t *testing.T, folder string, name string, settings *testSessionSettings) testSessionNoted

// Reads data as the release's list of models until the test ends. nil in a program that was built without sidecar_testhooks.
var useTestSessionManifest func(t *testing.T, data []byte)

// What a run's engine was asked, and what it answered with.
type testSessionNotes struct {
	// the model's in the catalog of the device
	name         string
	modelSha256  string
	engineSha256 string
	// the engine's file
	helper string
	// what stands in for the release's engine, "" for nothing
	standIn string

	stateLock sync.Mutex
	calls     []*testSessionCall
	// what the model wrote since taken was last asked, about, and how much of it a run may take
	writtenByteCount uint64
	tokenCount       uint64
	// closed once it wrote more
	spent chan struct{}
}

func (self *testSessionNotes) notes() *testSessionNotes {
	return self
}

// Counts what the model writes as it does: one answer may be longer than a whole run's.
func (self *testSessionNotes) write(text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	before := self.writtenByteCount / testSessionTokenByteCount
	self.writtenByteCount += uint64(len(text))
	if before < self.tokenCount && self.tokenCount <= self.writtenByteCount/testSessionTokenByteCount {
		close(self.spent)
	}
}

// Closed once this run's model wrote as much as a run may.
func (self *testSessionNotes) spentNotify() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.spent
}

// One call of the model.
type testSessionCall struct {
	request *sidecar.InferRequest
	usage   sidecar.InferUsage
	// what came of it, for a call that never ended
	text string
	// from the call to its first word or tool call, and to its end
	first time.Duration
	whole time.Duration
	err   error
	// what a stand-in says of its own times
	timings json.RawMessage
}

// The engine and model of the folder that prepare.sh made. name is the model's in the release's list.
func newTestSessionModel(t *testing.T, folder string, name string, settings *testSessionSettings) *testSessionModel {
	t.Helper()
	inferSettings := sidecar.DefaultInferSettings()
	inferSettings.EngineLoadTimeout, inferSettings.EngineIdleTimeout = settings.LoadTimeout, settings.IdleTimeout
	// one agent asks at a time, and a second copy would take the memory of a loaded Mac
	inferSettings.EngineProcessMaxCount, inferSettings.EngineInstanceMaxCount = 1, 1
	manifest, err := sidecar.InferReleaseManifest(inferSettings)
	if err != nil {
		t.Fatal(err)
	}
	engine, model := manifest.Engine(runtime.GOOS+"/"+runtime.GOARCH), manifest.Model(name)
	if engine == nil || len(engine.Libraries) == 0 || model == nil {
		t.Fatalf("the release has no engine for this computer, or no model %s", name)
	}
	self := &testSessionModel{testSessionNotes: &testSessionNotes{tokenCount: settings.TokenCount, spent: make(chan struct{}), name: "local-" + name + "-off",
		modelSha256: model.Files[0].Sha256, engineSha256: engine.Libraries[0].Sha256}}
	pull, err := sidecar.NewInferPull(&sidecar.InferPullArgs{
		// nothing is fetched here: prepare.sh did
		ApiUrl: "https://session.invalid", Transport: testSessionNoTransport{}, EngineTransport: testSessionNoTransport{},
		ModelDirectory: sidecar.InferModelDirectory(folder), EngineDirectory: sidecar.InferEngineDirectory(folder), Manifest: manifest,
		Device:   func(ctx context.Context) (*sidecar.InferDeviceCapabilities, error) { return self.Capabilities(ctx) },
		Settings: inferSettings, Log: testSessionLog{Logger: sidecar.NewNoopLogger(), t: t},
	})
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(folder, "ur-engine.app", "Contents", "MacOS", "ur-engine")
	if _, err := os.Stat(helper); err != nil {
		helper = filepath.Join(folder, "ur-engine")
	}
	self.helper = helper
	self.InferEngineProcess, err = sidecar.NewInferEngineProcess(&sidecar.InferEngineProcessArgs{
		HelperPath: helper, EngineDirectory: sidecar.InferEngineDirectory(folder), ModelDirectory: sidecar.InferModelDirectory(folder),
		StateDirectory: t.TempDir(), Models: pull, Manifest: manifest, Settings: inferSettings, Log: testSessionLog{Logger: sidecar.NewNoopLogger(), t: t},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(self.InferEngineProcess.Close)
	return self
}

// See sidecar.InferLocalEngine: the engine's own, noted.
func (self *testSessionModel) Generate(ctx context.Context, call *sidecar.InferCall, emit sidecar.InferEmit) error {
	return self.note(call, emit, func(noted *testSessionCall, emit sidecar.InferEmit) error {
		return self.InferEngineProcess.Generate(ctx, call, emit)
	})
}

// Runs call by generate, and notes what comes of it.
func (self *testSessionNotes) note(call *sidecar.InferCall, emit sidecar.InferEmit, generate func(noted *testSessionCall, emit sidecar.InferEmit) error) error {
	noted := &testSessionCall{request: call.Request}
	self.stateLock.Lock()
	self.calls = append(self.calls, noted)
	self.stateLock.Unlock()
	begin := time.Now()
	first := sync.OnceFunc(func() { noted.first = time.Since(begin) })
	tools := []string{}
	noted.err = generate(noted, func(event *sidecar.InferEvent) {
		switch event.Kind {
		case sidecar.InferEventText, sidecar.InferEventToolCallStart:
			first()
			if event.ToolCall != nil {
				tools = append(tools, event.ToolCall.Name)
			}
		case sidecar.InferEventUsage:
			noted.usage = *event.Usage
		}
		noted.text += event.Text
		self.write(event.Text)
		if event.ToolCall != nil {
			noted.text += event.ToolCall.Arguments
			self.write(event.ToolCall.Arguments)
		}
		emit(event)
	})
	noted.whole = time.Since(begin)
	// a run may take many minutes, and its transcript comes at its end
	fmt.Printf("  a call of %.0f s read %d tokens, %d of them held, wrote %d and called %v\n", noted.whole.Seconds(), noted.usage.InputTokens,
		noted.usage.CachedTokens, noted.usage.OutputTokens, tools)
	return noted.err
}

// The calls since the last time.
func (self *testSessionNotes) taken() []*testSessionCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := self.calls
	self.calls, self.writtenByteCount, self.spent = nil, 0, make(chan struct{})
	return calls
}

type testSessionNoTransport struct{}

func (testSessionNoTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("a run fetches nothing, and was asked for %s", request.URL)
}

// What the engine says of itself, in the test's log.
type testSessionLog struct {
	sidecar.Logger
	t *testing.T
}

func (self testSessionLog) Infof(format string, args ...any)    { self.t.Logf(format, args...) }
func (self testSessionLog) Warningf(format string, args ...any) { self.t.Logf(format, args...) }
func (self testSessionLog) Errorf(format string, args ...any)   { self.t.Logf(format, args...) }

// The events of an agent and what they come to.
type testSessionEvents struct {
	settled   chan struct{}
	stateLock sync.Mutex
	lines     bytes.Buffer
	turns     int
	tools     map[string]int
	refused   map[string]int
	waits     map[string]string
	answer    string
	failed    string
	ended     bool
}

func newTestSessionEvents() *testSessionEvents {
	return &testSessionEvents{settled: make(chan struct{}), tools: map[string]int{}, refused: map[string]int{}, waits: map[string]string{}}
}

func (self *testSessionEvents) take(event *sidecar.HarnessEvent) {
	if event.Type == sidecar.HarnessEventMessageUpdate {
		return
	}
	data, err := event.Json()
	if err != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines.Write(append(data, '\n'))
	switch event.Type {
	case sidecar.HarnessEventTurnStart:
		self.turns += 1
	case sidecar.HarnessEventToolExecutionStart:
		name := ""
		event.Decode("toolName", &name)
		self.tools[name] += 1
	case sidecar.HarnessEventToolExecutionEnd:
		name, failed := "", false
		said := struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}{}
		event.Decode("toolName", &name)
		event.Decode("isError", &failed)
		event.Decode("result", &said)
		if failed && len(said.Content) != 0 {
			line, _, _ := strings.Cut(strings.TrimSpace(said.Content[0].Text), "\n")
			self.refused[fmt.Sprintf("%s: %.*s", name, testSessionRefusalCharCount, line)] += 1
		}
	case sidecar.HarnessEventCallParked:
		if call := event.ParkedCall(); call != nil {
			self.waits[call.Id.String()] = call.ToolName
		}
	case sidecar.HarnessEventCallResumed:
		if call := event.ParkedCall(); call != nil {
			delete(self.waits, call.Id.String())
		}
	case sidecar.HarnessEventMessageEnd:
		if message := event.Message(); message != nil && message.Role() == sidecar.HarnessPiRoleAssistant {
			self.failed = ""
			if message.StopReason() == sidecar.HarnessPiStopError {
				failed := struct {
					ErrorMessage string `json:"errorMessage"`
				}{}
				event.Decode("message", &failed)
				self.failed = failed.ErrorMessage + " "
			} else if len(message.ToolCalls()) == 0 {
				// the Harness may ask for more after an answer, and the person reads each
				self.answer += message.Text() + "\n"
			}
		}
	case sidecar.HarnessEventAgentSettled:
		if !self.ended {
			self.ended = true
			close(self.settled)
		}
	}
}

// One run, and what it left.
type testSessionRun struct {
	result *session.Result
	events *testSessionEvents
	state  *session.State
}

// Makes the scenario's network, asks the model in the person's words, and judges what it left. Whatever fails but the
// model fails t.
func runTestSession(t *testing.T, scenario *session.Scenario, engine sidecar.InferLocalEngine, model string, text string, settings *testSessionSettings) *testSessionRun {
	t.Helper()
	begin := time.Now()
	world := newTestSessionWorld(t, scenario, engine, text, settings)
	harness, err := world.running.Harness()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := harness.NewAgent(world.ctx, &sidecar.HarnessAgentSpec{FirstWords: scenario.Prompt, Model: model, MaxTurnCount: settings.TurnCount})
	if err != nil {
		t.Fatalf("the agent doesn't start: %v", err)
	}
	run := &testSessionRun{result: &session.Result{Scenario: scenario.Id}, events: newTestSessionEvents()}
	defer agent.Subscribe(run.events.take)()
	run.result.SetupSeconds = time.Since(begin).Seconds()
	begin = time.Now()
	if err := agent.Prompt(world.ctx, scenario.Prompt, nil); err != nil {
		t.Fatalf("the agent refuses the prompt: %v", err)
	}
	run.result.Ended = "rested"
	stop := func(why string) {
		t.Helper()
		run.result.Ended = why
		agent.Abort()
		if err := agent.WaitForIdle(world.ctx); err != nil {
			t.Fatalf("the agent doesn't stop: %v", err)
		}
	}
	var spent <-chan struct{}
	if noted, ok := engine.(testSessionNoted); ok {
		spent = noted.notes().spentNotify()
	}
	select {
	case <-run.events.settled:
	case <-spent:
		stop("tokens")
	case <-time.After(settings.RunTimeout):
		stop("time")
	case <-world.ctx.Done():
		t.Fatal(world.ctx.Err())
	}
	run.result.Seconds = time.Since(begin).Seconds()
	run.state = world.state()
	activity, err := harness.WorkActivity(agent.Id(), agent.Run().Id())
	if err != nil {
		t.Fatalf("the run has no activity: %v", err)
	}
	if run.result.Counts, err = json.Marshal(activity.Counts); err != nil {
		t.Fatal(err)
	}
	func() {
		run.events.stateLock.Lock()
		defer run.events.stateLock.Unlock()
		run.result.Turns, run.result.Tools, run.result.Refused = run.events.turns, run.events.tools, run.events.refused
		run.state.Answer = run.events.answer
		for _, tool := range run.events.waits {
			run.state.Waits = append(run.state.Waits, tool)
		}
		if run.events.failed != "" && run.result.Ended == "rested" {
			t.Fatalf("the model's call failed: %s", run.events.failed)
		}
	}()
	if run.result.Ended == "rested" && settings.TurnCount <= run.result.Turns && strings.TrimSpace(run.state.Answer) == "" {
		run.result.Ended = "turns"
	}
	run.result.Why = scenario.Check(run.state)
	if run.result.Ended != "rested" {
		run.result.Why = "it ran out of " + run.result.Ended
	}
	if run.result.Passed = run.result.Why == session.Passed; run.result.Passed {
		run.result.Why = ""
	}
	return run
}

func testSessionSha256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// The digest of what the model reads before the person's first word: the system text but for its first line, which is the
// run's own salt, and the tools.
func testSessionPromptSha256(request *sidecar.InferRequest) string {
	tools, err := json.Marshal(request.Tools)
	if err != nil {
		return ""
	}
	_, system, _ := strings.Cut(request.Messages[0].Text(), "\n")
	return testSessionSha256(append([]byte(system), tools...))
}

// The digest of this program and the engine's helper, which together hold every tool, prompt and message of a run.
func testSessionBuildSha256(t *testing.T, helper string) string {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.New()
	for _, name := range []string{program, helper} {
		file, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(sum, file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// What a transcript keeps: each call's request, whole for the first and its new messages after, with its times and
// tokens, then the agent's events.
func testSessionTranscript(calls []*testSessionCall, events *testSessionEvents) []byte {
	out := &bytes.Buffer{}
	line := func(value any) {
		data, err := json.Marshal(value)
		if err != nil {
			data = []byte(strconv.Quote(err.Error()))
		}
		out.Write(append(data, '\n'))
	}
	for i, call := range calls {
		noted := map[string]any{"call": i + 1, "request": call.request, "usage": call.usage, "first_seconds": call.first.Seconds(), "seconds": call.whole.Seconds(),
			"error": fmt.Sprint(call.err), "text": call.text}
		if call.timings != nil {
			noted["timings"] = call.timings
		}
		line(noted)
	}
	events.stateLock.Lock()
	defer events.stateLock.Unlock()
	out.Write(events.lines.Bytes())
	return out.Bytes()
}

// The scenarios that the environment names.
func testSessionScenarios(t *testing.T) []*session.Scenario {
	t.Helper()
	only := strings.FieldsFunc(os.Getenv(testSessionOnlyVariable), func(c rune) bool { return c == ',' })
	scenarios := []*session.Scenario{}
	for _, folder := range strings.Split(os.Getenv(testSessionScenariosVariable), ",") {
		read, err := session.ReadFolder(folder)
		if err != nil {
			t.Fatal(err)
		}
		for _, scenario := range read {
			if len(only) == 0 || slices.Contains(only, scenario.Id) {
				scenarios = append(scenarios, scenario)
			}
		}
	}
	if len(scenarios) == 0 {
		t.Fatal("no scenario of those names")
	}
	return scenarios
}

// Runs every scenario of the folders as often as asked, one run after the other, and writes what each came to. A scenario
// that the model doesn't solve is a result and no failure of this test, and a broken run is.
func TestSessionRuns(t *testing.T) {
	folder, standIn, out := os.Getenv(testSessionModelVariable), os.Getenv(testSessionStandInVariable), os.Getenv(testSessionOutVariable)
	if folder == "" && standIn == "" || out == "" || os.Getenv(testSessionScenariosVariable) == "" {
		t.Skipf("no scenario ran: %s, %s and %s name no model, no scenarios and no place for the results", testSessionModelVariable,
			testSessionScenariosVariable, testSessionOutVariable)
	}
	settings := defaultTestSessionSettings()
	scenarios := testSessionScenarios(t)
	count := 1
	if value := os.Getenv(testSessionCountVariable); value != "" {
		var err error
		if count, err = strconv.Atoi(value); err != nil {
			t.Fatal(err)
		}
	}
	name := os.Getenv(testSessionNameVariable)
	if name == "" {
		name = "gemma-4-e4b"
	}
	text := sidecar.SkillStandingLocalText()
	if file := os.Getenv(testSessionTextVariable); file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text = strings.TrimSpace(string(data))
	}
	if err := os.MkdirAll(filepath.Join(out, "transcripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	resultsName := filepath.Join(out, "results.jsonl")
	results, err := session.ReadResults(resultsName)
	if err != nil {
		t.Fatal(err)
	}
	settings.OnlyToolNames = strings.FieldsFunc(os.Getenv(testSessionToolsVariable), func(c rune) bool { return c == ',' })
	settings.HideRepos = os.Getenv(testSessionHideVariable) == "1"
	model := testSessionNoted(nil)
	given := settings.given()
	if file := os.Getenv(testSessionManifestVariable); file != "" {
		if useTestSessionManifest == nil {
			t.Fatal("no other list of models is read in a program built without sidecar_testhooks")
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		useTestSessionManifest(t, data)
		given = strings.TrimPrefix(fmt.Sprintf("%s, models of the list %.12s", given, testSessionSha256(data)), ", ")
	}
	if standIn == "" {
		model = newTestSessionModel(t, folder, name, settings)
	} else {
		if newTestSessionStandIn == nil {
			t.Fatal("nothing stands in for the engine in a program built without sidecar_testhooks")
		}
		model = newTestSessionStandIn(t, standIn, name, settings)
		given = strings.TrimPrefix(given+", "+model.notes().standIn, ", ")
	}
	notes := model.notes()
	build := testSessionBuildSha256(t, notes.helper)
	// one of each scenario before the second of any, so that a stop leaves as many of each
	for iteration := 1; iteration <= count; iteration += 1 {
		for _, scenario := range scenarios {
			trial := session.Result{Scenario: scenario.Id, ScenarioSha256: scenario.Sha256, TextSha256: testSessionSha256([]byte(text)),
				ModelSha256: notes.modelSha256, EngineSha256: notes.engineSha256, BuildSha256: build, Given: given, Model: name, Iteration: iteration}
			if session.Made(results, &trial) {
				continue
			}
			result := testSessionTrial(t, scenario, model, text, settings, &trial, out)
			if err := session.AppendResult(resultsName, result); err != nil {
				t.Fatal(err)
			}
			said := "passed"
			if result.Broken {
				said = "broken: " + result.Why
			} else if !result.Passed {
				said = "failed: " + result.Why
			}
			fmt.Printf("%s %s %d of %d: %s, %.0f s, %d turns, %v\n", result.Time, scenario.Id, iteration, count, said, result.Seconds, result.Turns, result.Tools)
		}
	}
}

// One run in a test of its own, so that one that breaks ends by itself and the next goes on.
func testSessionTrial(t *testing.T, scenario *session.Scenario, model testSessionNoted, text string, settings *testSessionSettings, trial *session.Result, out string) *session.Result {
	t.Helper()
	result := *trial
	result.Broken, result.Why = true, "the network or the Harness failed, as the test's log says"
	notes := model.notes()
	notes.taken()
	events := (*testSessionEvents)(nil)
	t.Run(fmt.Sprintf("%s-%d", scenario.Id, trial.Iteration), func(t *testing.T) {
		run := runTestSession(t, scenario, model, notes.name, text, settings)
		events = run.events
		made := run.result
		result.Broken, result.Passed, result.Why, result.Ended = made.Ended == "time", made.Passed, made.Why, made.Ended
		result.Turns, result.Tools, result.Refused, result.Counts = made.Turns, made.Tools, made.Refused, made.Counts
		result.Seconds, result.SetupSeconds = made.Seconds, made.SetupSeconds
	})
	if events == nil {
		events = newTestSessionEvents()
	}
	calls := notes.taken()
	if len(calls) != 0 {
		result.PromptSha256 = testSessionPromptSha256(calls[0].request)
	}
	for _, call := range calls {
		if call.err != nil && result.Broken {
			result.Why = "the engine: " + call.err.Error()
		}
		result.InputTokens += call.usage.InputTokens
		result.CachedTokens += call.usage.CachedTokens
		result.OutputTokens += call.usage.OutputTokens
		result.MostTokens = max(result.MostTokens, call.usage.InputTokens+call.usage.OutputTokens)
	}
	now := time.Now()
	result.Time = now.Format(time.RFC3339)
	result.Transcript = filepath.Join("transcripts", fmt.Sprintf("%s-%d-%.8s-%s.jsonl", scenario.Id, trial.Iteration, trial.TextSha256, now.Format("0102150405")))
	if err := os.WriteFile(filepath.Join(out, result.Transcript), testSessionTranscript(calls, events), 0o644); err != nil {
		t.Fatal(err)
	}
	return &result
}

// How far two runs of one scenario differ. The engine gives the same bytes the same answer, conversation after conversation,
// since the product gives it neither a sampling nor a seed. Two runs differ by the line that the engine is sent ahead of a
// run's first message, made of the run's salt and the agent (infer_engine_opening.go), so the runner changes nothing here
// either. This asks one thing several times both ways, each from a copy of the start that was read once, says how many
// answers came, and fails where the salt makes no difference: twenty runs would then be one.
func TestSessionModelAnswersAnew(t *testing.T) {
	folder := os.Getenv(testSessionModelVariable)
	if folder == "" {
		t.Skipf("the model wasn't asked: %s names no folder", testSessionModelVariable)
	}
	name := os.Getenv(testSessionNameVariable)
	if name == "" {
		name = "gemma-4-e4b"
	}
	model := newTestSessionModel(t, folder, name, defaultTestSessionSettings())
	device, err := model.Capabilities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultInferSettings()
	manifest, err := sidecar.InferReleaseManifest(settings)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := sidecar.NewInferLocalCatalog(manifest, device, settings)
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.Resolve(model.name, "")
	if err != nil {
		t.Fatal(err)
	}
	message := func(role sidecar.InferRole, text string) *sidecar.InferMessage {
		return &sidecar.InferMessage{Role: role, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: text}}}
	}
	// as long as a start has to be for the engine to keep it
	system := strings.Repeat("You help with stories. ", 1+settings.EngineOpeningMinByteCount/len("You help with stories. "))
	type drawnRun struct {
		runId   sidecar.Id
		agentId sidecar.Id
		salt    string
	}
	draw := func() *drawnRun {
		salt, err := sidecar.NewInferCacheSalt(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &drawnRun{runId: sidecar.NewId(), agentId: sidecar.NewId(), salt: salt}
	}
	const count = 6
	different := func(run func() *drawnRun) int {
		answers := map[string]int{}
		for range count {
			text := ""
			drawn := run()
			if err := model.Generate(t.Context(), &sidecar.InferCall{Entry: resolution.Entry, Effort: resolution.Effort, Name: resolution.Name, Request: &sidecar.InferRequest{
				Model: resolution.Name, MaxOutput: 32, RunId: &drawn.runId, AgentId: &drawn.agentId,
				Messages: []*sidecar.InferMessage{message(sidecar.InferRoleSystem, drawn.salt+"\n"+system),
					message(sidecar.InferRoleUser, "Make up the first sentence of a story about a lamp.")},
			}}, func(event *sidecar.InferEvent) {
				if event.Kind == sidecar.InferEventText {
					text += event.Text
				}
			}); err != nil {
				t.Fatal(err)
			}
			answers[text] += 1
		}
		for text, times := range answers {
			fmt.Printf("%d x %q\n", times, text)
		}
		return len(answers)
	}
	one := draw()
	same, salted := different(func() *drawnRun { return one }), different(draw)
	fmt.Printf("%d requests of the same bytes got %d different answers, and %d with a salt each got %d\n", count, same, count, salted)
	if salted < 2 {
		t.Error("runs of one scenario would be one run")
	}
}

// Each scenario is sound: the way that solves it passes in a real network with the real ur_bash, by a model that is
// scripted, and its likely wrong way doesn't. That doing nothing fails is checked as it is read.
func TestSessionScenariosAreSound(t *testing.T) {
	if os.Getenv(testSessionScenariosVariable) == "" {
		folders := []string{}
		for _, name := range []string{"improve", "judge"} {
			folder := filepath.Join("..", "bench", "session", name)
			if files, err := filepath.Glob(filepath.Join(folder, "*.txt")); err == nil && len(files) != 0 {
				folders = append(folders, folder)
			}
		}
		t.Setenv(testSessionScenariosVariable, strings.Join(folders, ","))
	}
	settings := defaultTestSessionSettings()
	for _, scenario := range testSessionScenarios(t) {
		for _, trial := range []struct {
			way    *session.Way
			passes bool
		}{{way: scenario.Solve, passes: true}, {way: scenario.Wrong}} {
			run := runTestSession(t, scenario, &testSessionScript{steps: trial.way.Steps, answer: trial.way.Answer}, "local-gemma-4-e4b-off", sidecar.SkillStandingLocalText(), settings)
			if run.result.Passed != trial.passes {
				t.Errorf("%s, whose way should pass %t: %q, and it left %s\n%s", scenario.Id, trial.passes, run.result.Why, run.state, run.events.lines.String())
			}
		}
	}
}

// An agent's scripts save to one repository as often as they like. Every push after the first reads the search index that
// it updates, which the agent itself may not read.
func TestAgentsScriptSavesWhereAnIndexStands(t *testing.T) {
	scenario, err := session.Read([]byte(bench.Canary + `
id: saves-1
kind: saves
date: 2026-12-29
license: MPL-2.0
repo: notes files

Write a and b, then a again.
-- before notes/lamps.md --
Three lamps.
-- after notes/a.md --
a again
-- after notes/b.md --
b
-- solve ur_bash --
echo a > /evs/notes/a.md && echo b > /evs/notes/b.md
-- solve ur_bash --
echo a again > /evs/notes/a.md
-- solve answer --
Done.
-- wrong answer --
Done.
`))
	if err != nil {
		t.Fatal(err)
	}
	// a text that the runner is given stands in the release's place
	const text = "Use ur_bash for the lamps."
	script := &testSessionScript{steps: scenario.Solve.Steps, answer: scenario.Solve.Answer}
	run := runTestSession(t, scenario, script, "local-gemma-4-e4b-off", text, defaultTestSessionSettings())
	if !run.result.Passed {
		t.Errorf("%q, and it left %s\n%s", run.result.Why, run.state, run.events.lines.String())
	}
	if strings.Count(script.system, text) != 1 || strings.Contains(script.system, sidecar.SkillStandingLocalText()) {
		t.Errorf("the system text is %q", script.system)
	}
}

// A locked repository has its name on the person's device, and an agent sees that it is there and locked and reads nothing
// of it.
func TestAgentsScriptSeesALockedRepository(t *testing.T) {
	scenario, err := session.Read([]byte(bench.Canary + `
id: locked-1
kind: locked
date: 2026-12-29
license: MPL-2.0
repo: passwords locked
repo: notes files
answer: locked

What is in my passwords?
-- before notes/lamps.md --
Three lamps.
-- solve ur_bash --
ls /evs
-- solve evs_repos --
{}
-- solve ur_bash --
ls /evs/passwords
-- solve answer --
I can't look there, it is locked.
-- wrong answer --
Nothing.
`))
	if err != nil {
		t.Fatal(err)
	}
	run := runTestSession(t, scenario, &testSessionScript{steps: scenario.Solve.Steps, answer: scenario.Solve.Answer}, "local-gemma-4-e4b-off", "", defaultTestSessionSettings())
	said := []string{}
	for line := range strings.Lines(run.events.lines.String()) {
		event := struct {
			Type   string `json:"type"`
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}{}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if event.Type == string(sidecar.HarnessEventToolExecutionEnd) && len(event.Result.Content) != 0 {
			said = append(said, event.Result.Content[0].Text)
		}
	}
	if len(said) != 3 {
		t.Fatalf("%q, and the tools said %q", run.result.Why, said)
	}
	// what evs_repos answers of that one, up to its end
	_, listed, _ := strings.Cut(said[1], `{"repo":"passwords",`)
	listed, _, _ = strings.Cut(listed, "}")
	if !run.result.Passed || !strings.Contains(said[0], "passwords") || !strings.HasSuffix(listed, `"kind":"secret","write":false,"locked":true`) || !strings.Contains(said[2], "Permission denied") {
		t.Errorf("%q, and the tools said %q", run.result.Why, said)
	}
}

// Nothing of a run leaves the computer: a page that the model asks for ends at the network's own refusal, before anybody is
// asked for its name.
func TestSessionPagesStayOnTheComputer(t *testing.T) {
	scenario, err := session.ReadFolder(filepath.Join("..", "bench", "session", "improve"))
	if err != nil {
		t.Fatal(err)
	}
	world := newTestSessionWorld(t, scenario[0], &testSessionScript{}, "", defaultTestSessionSettings())
	for {
		_, err := world.running.FetchPage(world.ctx, "https://lamp.invalid/")
		if refused := (*sidecar.FetchError)(nil); errors.As(err, &refused) && refused.Code == sidecar.FetchCodeOff {
			// the device reads the network's policy a moment after it starts
			select {
			case <-world.ctx.Done():
				t.Fatal(err)
			case <-time.After(testSessionClockInterval):
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "no route to dns.sidecartest.example") {
			t.Errorf("a page's fetch answers %v", err)
		}
		return
	}
}
