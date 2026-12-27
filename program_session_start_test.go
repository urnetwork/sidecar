//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// PROG-M13-03's normal entry (DESIGN-COMPUTE §29.4, §29.5; QD-1647): a session started and prompted through the
// daemon's harness.agent and harness.prompt, as `ur harness` and an app in remote mode reach it, on one consented
// device whose Harness writes its sessions to its own record through the session journal and its prompt programs to
// the member's vault through ProgramSession, on sidecartest's streams. The first prompt records a kind prompt program
// whose entry is the prompted agent; a launched child takes its program; both runs' roots name it; later prompts,
// launches and messages between its agents write no version, and the person's act does.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The model every test agent runs on.
const testProgramModel = "engy-glm-5.2-high"

// A router answering each call with the next text, every model allowed.
type testProgramRouter struct {
	catalog *sidecar.InferCatalog

	stateLock sync.Mutex
	answers   []string
	requests  []*sidecar.InferRequest
	// While set, a call waits for it to close before it answers, and one whose context ends first answers a canceled
	// stream; held takes one value as each such call starts waiting.
	hold chan struct{}
	held chan struct{}
}

func newTestProgramRouter(t *testing.T) *testProgramRouter {
	t.Helper()
	catalog, err := sidecar.NewInferCatalog([]*sidecar.InferCatalogEntry{{
		Provider: "engy", Model: "glm-5.2", Kind: sidecar.InferCatalogKindDirect, Label: sidecar.ComputeLabelNone,
		Efforts: []sidecar.InferEffort{sidecar.InferEffortHigh}, DefaultEffort: sidecar.InferEffortHigh,
		ContextWindow: 128 * 1024, MaxOutput: 8 * 1024, Tools: true, StructuredOutput: true,
		Modalities: []sidecar.InferModality{sidecar.InferModalityText}, License: "Apache-2.0",
		Remote: &sidecar.InferRemoteModel{ProviderModelId: "glm-5.2", InputNanoUsdPerMillion: 45_000_000, OutputNanoUsdPerMillion: 300_000_000},
	}}, sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	return &testProgramRouter{catalog: catalog}
}

func (self *testProgramRouter) Catalog(ctx context.Context) (*sidecar.InferCatalog, error) {
	return self.catalog, nil
}

func (self *testProgramRouter) Infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	var hold, held chan struct{}
	answer := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests = append(self.requests, request)
		hold, held = self.hold, self.held
		if len(self.answers) == 0 {
			return "done"
		}
		answer := self.answers[0]
		self.answers = self.answers[1:]
		return answer
	}()
	events := make(chan *sidecar.InferEvent, 4)
	if hold != nil {
		go func() {
			defer close(events)
			events <- &sidecar.InferEvent{Kind: sidecar.InferEventStart}
			held <- struct{}{}
			select {
			case <-hold:
				events <- &sidecar.InferEvent{Kind: sidecar.InferEventText, Text: answer}
				events <- &sidecar.InferEvent{Kind: sidecar.InferEventEnd}
			case <-ctx.Done():
				events <- &sidecar.InferEvent{Kind: sidecar.InferEventError,
					Error: &sidecar.InferError{Code: sidecar.InferErrorCanceled, Message: "canceled"}}
			}
		}()
		return events, nil
	}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventStart}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventText, Text: answer}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: &sidecar.InferUsage{InputTokens: 10, OutputTokens: 2}}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventEnd}
	close(events)
	return events, nil
}

func (self *testProgramRouter) Check(ctx context.Context, request *sidecar.InferRequest) error {
	return nil
}

// The requests made so far.
func (self *testProgramRouter) made() []*sidecar.InferRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

// The sidecar skill as these tests fix it, keeping each registration's program and parent as a card would name them.
type testProgramSkill struct {
	stateLock sync.Mutex
	programs  map[string]*sidecar.Id
	parents   map[string]*sidecar.Id
}

func (self *testProgramSkill) Text(profile sidecar.HarnessProfile) (string, error) {
	return "You are an agent of the person's network.", nil
}

func (self *testProgramSkill) Register(ctx context.Context, registration *sidecar.HarnessAgentRegistration) (string, error) {
	name := registration.Name
	if name == "" {
		name = "session"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.programs == nil {
		self.programs, self.parents = map[string]*sidecar.Id{}, map[string]*sidecar.Id{}
	}
	copyOf := func(id *sidecar.Id) *sidecar.Id {
		if id == nil {
			return nil
		}
		copied := *id
		return &copied
	}
	self.programs[name], self.parents[name] = copyOf(registration.Program), copyOf(registration.Parent)
	return name, nil
}

// The program the agent of name registered with, and whether it registered.
func (self *testProgramSkill) programOf(name string) (*sidecar.Id, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	program, ok := self.programs[name]
	return program, ok
}

// The launching agent the agent of name registered under, nil for a session's own.
func (self *testProgramSkill) parentOf(name string) *sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.parents[name]
}

// A HarnessPrograms that counts the records the Harness asks of the real one beneath it.
type testProgramRecords struct {
	sidecar.HarnessPrograms

	stateLock sync.Mutex
	starts    []*sidecar.ProgramPromptStart
	errs      []error
}

func (self *testProgramRecords) RecordPromptProgram(ctx context.Context, start *sidecar.ProgramPromptStart) error {
	err := self.HarnessPrograms.RecordPromptProgram(ctx, start)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *start
	self.starts = append(self.starts, &copied)
	self.errs = append(self.errs, err)
	return err
}

// The records asked so far and what each answered.
func (self *testProgramRecords) asked() ([]*sidecar.ProgramPromptStart, []error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.starts), slices.Clone(self.errs)
}

// One consented device of the member running a Harness as a Sidecar wires one: its record, session journal, run
// store, ProgramStore and ProgramSession, and the daemon's harness methods over the Harness.
type testProgramHost struct {
	t        *testing.T
	world    *testRecordWorld
	record   *sidecar.SidecarRecord
	journal  *sidecar.SessionJournal
	runs     *sidecar.RunStore
	router   *testProgramRouter
	skill    *testProgramSkill
	store    *sidecar.ProgramStore
	records  *testProgramRecords
	harness  *sidecar.Harness
	methods  map[string]*sidecar.DaemonMethod
	redactor *sidecar.Redactor
}

// The pid the person's ur calls from; any other caller reads as one under a harness.
const testProgramPersonPid = 4242

func newTestProgramHost(t *testing.T) *testProgramHost {
	t.Helper()
	return newTestProgramHostOn(t, nil)
}

// newTestProgramHost, its device changed by configure before its record opens.
func newTestProgramHostOn(t *testing.T, configure func(*testRecordDevice)) *testProgramHost {
	t.Helper()
	world := newTestRecordWorld(t)
	device := world.device(true)
	if configure != nil {
		configure(device)
	}
	files := sidecartest.NewFakeStore()
	runs, err := sidecar.NewRunStore(files.Root(), sidecar.DefaultSidecarSettings().Mcp, world.clock)
	if err != nil {
		t.Fatal(err)
	}
	record := testProgramRecordOver(device, runs)
	sessionFiles, err := files.Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x57}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := sidecar.NewSessionJournal(&sidecar.SessionJournalArgs{Record: record, Store: sessionFiles,
		Redactor: redactor, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	store, err := sidecar.NewProgramStore(record, nil)
	if err != nil {
		t.Fatal(err)
	}
	session, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{
		Store:    func() (*sidecar.ProgramStore, error) { return store, nil },
		Redactor: func() (*sidecar.Redactor, error) { return redactor, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	router := newTestProgramRouter(t)
	sources := sidecar.NewSessionHarnessSources(&sidecar.SessionHarnessSourcesArgs{
		Journal: journal, Writer: record.Writer(), Redactor: redactor, Runs: runs, Version: "1.0.0", Clock: world.clock,
		Catalog: router.Catalog,
	})
	host := &testProgramHost{t: t, world: world, record: record, journal: journal, runs: runs, router: router,
		skill: &testProgramSkill{}, store: store, records: &testProgramRecords{HarnessPrograms: session}, redactor: redactor}
	host.harness, err = sidecar.NewHarness(&sidecar.HarnessArgs{
		Router: router, Journal: sources.Journal, Observer: sources.Observer, Skill: host.skill, Runs: runs,
		Tools: map[string]*sidecar.HarnessToolSpec{}, TurnHooks: map[string]sidecar.HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), Programs: host.records,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.harness.Close)
	sources.Bind(host.harness)
	host.methods = sidecar.HarnessDaemonMethodsForTest(host.harness, testProgramPersonPid)
	return host
}

// The record's view of a run's taint, as a Sidecar's reads it: the run file's, through the Harness's run store.
type testProgramRunView struct {
	runs *sidecar.RunStore
}

func (self testProgramRunView) RunTainted(runId sidecar.Id) bool {
	return self.runs.Tainted(runId)
}

// The device's record, its runs' taint read from runs, its direct writes prepared.
func testProgramRecordOver(device *testRecordDevice, runs *sidecar.RunStore) *sidecar.SidecarRecord {
	device.t.Helper()
	record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
		SidecarId:         device.sidecarId,
		IdentityPublicKey: sidecartest.IdentityPublicKeyOf(device.key),
		Store:             device.store,
		Sign:              device.sign,
		Spool:             device.spool,
		Runs:              testProgramRunView{runs: runs},
		Gap:               func(runId sidecar.Id, code string) {},
		Streams:           device.tap,
		Auth:              func() sidecar.RecordAuthView { return device.world.auth.Tip() },
		Clock:             device.world.clock,
		Settings:          device.settings,
		SignProvenance:    device.signProvenance,
	})
	if err != nil {
		device.t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(device.t.Context()); err != nil {
		device.t.Fatal(err)
	}
	return record
}

// Calls a daemon method from pid, confirmed or not, decoding its reply into result.
func (self *testProgramHost) call(name string, pid int64, confirmed bool, params any, result any) error {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	reply, err := self.methods[name].Handler(self.t.Context(), &sidecar.DaemonCall{
		Hello: &sidecar.DaemonHello{PeerPid: pid}, Params: encoded, Confirmed: confirmed,
	})
	if err != nil {
		return err
	}
	if result != nil {
		replied, err := json.Marshal(reply)
		if err != nil {
			self.t.Fatal(err)
		}
		if err := json.Unmarshal(replied, result); err != nil {
			self.t.Fatal(err)
		}
	}
	return nil
}

// A new session through harness.agent, as the person's ur opens one, and its agent.
func (self *testProgramHost) newSession(name string) (sidecar.HarnessAgent, *sidecar.HarnessAgentReply) {
	self.t.Helper()
	reply := &sidecar.HarnessAgentReply{}
	if err := self.call(sidecar.HarnessDaemonMethodAgent, testProgramPersonPid, true,
		&sidecar.HarnessAgentParams{Name: name, Model: testProgramModel}, reply); err != nil {
		self.t.Fatal(err)
	}
	agentId, err := sidecar.ParseId(reply.Agent)
	if err != nil {
		self.t.Fatal(err)
	}
	agent, ok := self.harness.Agent(agentId)
	if !ok || !reply.Created {
		self.t.Fatalf("harness.agent did not open a new session: %+v", reply)
	}
	return agent, reply
}

// A prompt through harness.prompt from pid, confirmed or not, in mode, then the agent's run settled.
func (self *testProgramHost) prompt(agent sidecar.HarnessAgent, pid int64, confirmed bool, mode string, text string) *sidecar.HarnessPromptReply {
	self.t.Helper()
	reply := &sidecar.HarnessPromptReply{}
	if err := self.call(sidecar.HarnessDaemonMethodPrompt, pid, confirmed,
		&sidecar.HarnessPromptParams{Agent: agent.Id().String(), Text: text, Mode: mode}, reply); err != nil {
		self.t.Fatal(err)
	}
	self.idle(agent)
	return reply
}

// Waits for agent's run to settle.
func (self *testProgramHost) idle(agent sidecar.HarnessAgent) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), sidecar.ScaledForTest(60*time.Second))
	defer cancel()
	if err := agent.WaitForIdle(ctx); err != nil {
		self.t.Fatal(err)
	}
}

// The program of a run, as the record holds its root once the device has pushed.
func (self *testProgramHost) programOfRun(runId sidecar.Id) *sidecar.Id {
	self.t.Helper()
	if err := self.record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	program, err := self.store.ProgramOfRun(self.t.Context(), runId)
	if err != nil {
		self.t.Fatalf("the program of run %s: %v", runId, err)
	}
	return program
}

// The newest version of program once the device has pushed.
func (self *testProgramHost) programVersion(program sidecar.Id) *sidecar.ProgramVersion {
	self.t.Helper()
	if err := self.record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	version, err := self.store.Get(self.t.Context(), program)
	if err != nil {
		self.t.Fatalf("program %s: %v", program, err)
	}
	return version
}

// The kind-58 versions of program the vault holds once the device has pushed.
func (self *testProgramHost) versionsOf(program sidecar.Id) []*sidecar.RecordReadEntry {
	self.t.Helper()
	if err := self.record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	if err := self.record.Reader().Sync(self.t.Context(), self.world.vaultId); err != nil {
		self.t.Fatal(err)
	}
	entries, _ := self.record.Reader().EntriesOfKinds(self.world.vaultId, 0, sidecar.RecordKindProgram)
	versions := []*sidecar.RecordReadEntry{}
	for _, entry := range entries {
		body := &protocol.ProgramBody{}
		if len(entry.Body) != 0 && proto.Unmarshal(entry.Body, body) == nil && bytes.Equal(body.GetProgramId(), program.Bytes()) {
			versions = append(versions, entry)
		}
	}
	return versions
}

// A prompt typed into a new session through the daemon starts a kind prompt program: the session's agent registers
// with a new program's id, its root names it, its first prompt writes one version naming the agent its entry, with
// the agent's spec, named from the prompt's first line, trusted since the prompt was the person's. A child the session's
// agent launches takes the program: its registration and its root link name it, and its own first prompt writes no
// version.
func TestNewSessionStartsPromptProgram(t *testing.T) {
	host := newTestProgramHost(t)
	host.router.answers = []string{"The notes are drafted.", "Checked."}
	agent, opened := host.newSession("planner")
	program := sidecar.HarnessAgentProgramForTest(agent)
	if program == nil || *program == (sidecar.Id{}) {
		t.Fatal("a new session's agent has no program")
	}
	if registered, ok := host.skill.programOf("planner"); !ok || registered == nil || *registered != *program {
		t.Fatalf("the agent registered with program %v, not %s", registered, program)
	}
	if asked, _ := host.records.asked(); len(asked) != 0 || len(host.router.made()) != 0 {
		t.Fatal("opening the session recorded a program or called the model before any prompt")
	}

	reply := host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt,
		"\n  Draft the release notes for 3.2\nList every fix since 3.1.")
	if reply.Disposition != sidecar.HarnessPromptStarted || reply.Untrusted {
		t.Fatalf("the person's prompt: %+v", reply)
	}
	asked, errs := host.records.asked()
	if len(asked) != 1 || errs[0] != nil {
		t.Fatalf("the first prompt asked %d records: %v", len(asked), errs)
	}
	if runId := agent.Run().Id(); asked[0].ProgramId != *program || asked[0].RunId != runId {
		t.Fatalf("the record named program %s run %s", asked[0].ProgramId, asked[0].RunId)
	}
	version := host.programVersion(*program)
	got := version.Program
	if got.Kind != sidecar.ProgramKindPrompt || got.Name != "Draft the release notes for 3.2" || got.Entry != opened.Name ||
		!got.Trusted || got.Favorite || version.Replaces != nil || version.Source != sidecar.RecordSourceObserved ||
		len(got.Agents) != 1 || len(got.Edges) != 0 || len(got.Inputs) != 0 {
		t.Fatalf("the prompt program: %+v, version %+v", got, version)
	}
	spec := got.Agents[0].Spec
	if spec.Name != opened.Name || spec.Model != opened.Model || spec.Profile != sidecar.HarnessProfileLocal ||
		spec.Parent != nil || spec.Program != nil || spec.MaxTurnCount != 0 || got.Agents[0].Role != "" {
		t.Fatalf("the entry agent's spec: %+v", got.Agents[0])
	}
	if root := host.programOfRun(agent.Run().Id()); root == nil || *root != *program {
		t.Fatalf("the session's root names program %v, not %s", root, program)
	}

	// a child the session's agent launches takes its program, and its first prompt writes no version
	child, err := host.harness.Launch(t.Context(), agent.Id(), &sidecar.HarnessLaunchSpec{
		Name: "checker", Model: testProgramModel, Instructions: "Check the notes against the changelog.",
	})
	if err != nil {
		t.Fatal(err)
	}
	host.idle(child)
	if childProgram := sidecar.HarnessAgentProgramForTest(child); childProgram == nil || *childProgram != *program {
		t.Fatalf("the child runs in program %v, not its parent's", childProgram)
	}
	if registered, ok := host.skill.programOf("checker"); !ok || registered == nil || *registered != *program {
		t.Fatalf("the child registered with program %v", registered)
	}
	if root := host.programOfRun(child.Run().Id()); root == nil || *root != *program {
		t.Fatalf("the child's root link names program %v", root)
	}
	if asked, _ := host.records.asked(); len(asked) != 1 {
		t.Fatalf("the launch asked %d records in all", len(asked))
	}
	if versions := host.versionsOf(*program); len(versions) != 1 {
		t.Fatalf("the vault holds %d versions of the program", len(versions))
	}
}

// DUE-17. An agent for another of the person's devices takes its parent's program only once both devices have read, on
// the record, the parent's first entry signed by the parent agent itself. A record whose agents sign nothing, which
// AgentSubkeys.SignRecordEntries leaves it, proves no parent.
func TestPromptProgramProvesRemoteParent(t *testing.T) {
	for _, signed := range []bool{true, false} {
		host := newTestProgramHostOn(t, func(device *testRecordDevice) {
			if signed {
				newTestAgentSubkeys(t, device)
			}
		})
		host.router.answers = []string{"I read the notes.", "I read them again."}
		agent, opened := host.newSession("survey")
		program := *sidecar.HarnessAgentProgramForTest(agent)
		for _, text := range []string{"Survey the notes.", "Read them again."} {
			host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, text)
			if text == "Survey the notes." {
				// Nothing went out yet, which is why a launch sends the record before it gives up.
				if err := host.store.CheckChildPromptForTest(t.Context(), program, opened.Name, agent.Run().Id(), agent.Id()); !errors.Is(err, sidecar.ErrProgramNotFound) {
					t.Fatalf("a first prompt no device can read yet answered %v", err)
				}
			}
			if err := host.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			err := host.store.CheckChildPromptForTest(t.Context(), program, opened.Name, agent.Run().Id(), agent.Id())
			if signed && err != nil {
				t.Fatalf("after %q the parent's signed first prompt was refused: %v", text, err)
			}
			if !signed && (!errors.Is(err, sidecar.ErrProgramRunUnavailable) || !strings.Contains(err.Error(), "not signed by its agent")) {
				t.Fatalf("after %q an unsigned first prompt answered %v", text, err)
			}
		}
		if err := host.store.CheckChildPromptForTest(t.Context(), program, opened.Name, agent.Run().Id(), sidecar.NewId()); err == nil {
			t.Fatal("another agent's id proved the parent")
		}
	}
}

// Check that a new run receives only the redacted first turn through the daemon.
func TestPromptProgramRedactedFirstTurnThroughDaemonAndRunAgain(t *testing.T) {
	host := newTestProgramHost(t)
	host.router.answers = []string{"Prepared.", "Updated.", "Repeated."}
	agent, _ := host.newSession("report")
	id := *sidecar.HarnessAgentProgramForTest(agent)
	secret := "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	first := "Prepare the report\n\tRotate " + secret + " before sending."
	later := "Do not replay this later turn."
	want, _ := host.redactor.RedactKind(sidecar.RecordKindProgram, []byte(first))
	if bytes.Contains(want, []byte(secret)) {
		t.Fatal("redaction fixture did not match")
	}
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, first)
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, later)
	versions := host.versionsOf(id)
	body := &protocol.ProgramBody{}
	if len(versions) != 1 || proto.Unmarshal(versions[0].Body, body) != nil ||
		body.GetStartingPrompt() != string(want) || bytes.Contains(versions[0].Body, []byte(secret)) ||
		bytes.Contains(versions[0].Body, []byte(later)) {
		t.Fatal("the vault did not preserve only the redacted first prompt")
	}
	observed := host.programVersion(id)
	view, err := json.Marshal(observed)
	if err != nil || bytes.Contains(view, []byte("before sending")) {
		t.Fatal("the program view exposed the task")
	}
	agent.Close()
	// An observed prompt cannot choose a reviewer. The person confirms a single worker
	// for this replay, whose scripted router has no independent reviewer.
	if len(observed.Program.Agents) != 1 || observed.Program.Agents[0].Spec.Reviewer != nil {
		t.Fatal("the observed prompt must leave the review choice to the person")
	}
	approved := *observed.Program
	approved.Agents = slices.Clone(approved.Agents)
	approved.Agents[0].Spec.Reviewer = &sidecar.HarnessReviewer{On: false, Model: "auto"}
	if _, err := host.store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: &approved, Replaces: &observed.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	current := host.programVersion(id)
	if current.Replaces == nil || *current.Replaces != observed.EntryId || current.Source != sidecar.RecordSourceApprover {
		t.Fatal("the replay lacks the person's confirmed review choice")
	}
	run, err := sidecar.NewProgramRun(&sidecar.ProgramRunSources{Program: host.store.Get,
		Harness: func() (*sidecar.Harness, error) { return host.harness, nil }}, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := run.Start(t.Context(), &sidecar.ProgramRunArgs{Program: id, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	repeated, ok := host.harness.Agent(result.Agent)
	if !ok || result.Run == agent.Run().Id() {
		t.Fatal("Run again did not start a new entry")
	}
	host.idle(repeated)
	calls := host.router.made()
	if len(calls) != 3 || len(calls[2].Messages) < 2 ||
		calls[2].Messages[len(calls[2].Messages)-1].Role != sidecar.InferRoleUser ||
		calls[2].Messages[len(calls[2].Messages)-1].Text() != string(want) {
		t.Fatal("Run again did not deliver exactly the redacted first prompt")
	}
	for _, message := range calls[2].Messages {
		if bytes.Contains([]byte(message.Text()), []byte(secret)) || bytes.Contains([]byte(message.Text()), []byte(later)) {
			t.Fatal("the new entry received history or an original credential")
		}
	}
}
