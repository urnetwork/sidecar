//go:build !js && !ios_extension && !sidecar_http

// PROG-M13-10's import in the Harness (DESIGN-COMPUTE §29.9, R-PROG-4, R-PROG-11, D-PROG-5; QD-1642, QD-1645): a real
// .agentx file from PROG-M13-07's writer, every reader check, the sheet with each agent's checks as a run meets them,
// the person's model choices, and the untrusted program written under a new id with nothing of the file's trust,
// schedule, budget id, source or history, nothing started. Trust's tests are program_trust_test.go's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A model the catalog does not name, so the router's checks refuse it.
const testImportRefusedModel = "engy-refused-1-high"

// A catalog model the router's rules refuse, which the sheet never offers.
const testImportRuledOutModel = "engy-qwen-4-high"

// A second model the router allows.
const testImportOtherModel = "engy-kimi-3-high"

// The member's program versions in memory, as ProgramStore keeps them: each put a new version, a first version of an id
// once, a later one on the newest.
type testProgramImportStore struct {
	stateLock sync.Mutex
	versions  map[Id]*ProgramVersion
	puts      []*ProgramPutArgs
}

// An empty store.
func newTestProgramImportStore() *testProgramImportStore {
	return &testProgramImportStore{versions: map[Id]*ProgramVersion{}}
}

// Appends args' version.
func (self *testProgramImportStore) put(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if args.Source == RecordSourceApprover && !args.Confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	program := args.Program.clone()
	current := self.versions[program.Id]
	if args.Replaces == nil && current != nil || args.Replaces != nil && (current == nil || current.EntryId != *args.Replaces) {
		return nil, ErrProgramVersionConflict
	}
	version := &ProgramVersion{Program: program, EntryId: NewId(), Replaces: args.Replaces, Source: args.Source}
	self.versions[program.Id] = version
	copied := *args
	copied.Program = program
	self.puts = append(self.puts, &copied)
	return &RecordEntryRef{EntryId: version.EntryId}, nil
}

// The newest versions.
func (self *testProgramImportStore) definitions(ctx context.Context) ([]*ProgramVersion, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := []*ProgramVersion{}
	for _, version := range self.versions {
		copied := *version
		copied.Program = version.Program.clone()
		versions = append(versions, &copied)
	}
	return versions, nil
}

// The newest version of id.
func (self *testProgramImportStore) program(id Id) *Program {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if version := self.versions[id]; version != nil {
		return version.Program.clone()
	}
	return nil
}

// The puts so far.
func (self *testProgramImportStore) putCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.puts)
}

// One import test's world: a Harness with a local and an enclave tool over a router of three models, one of them ruled
// out, the person's ceilings, the member's store and a clock.
type testProgramImportWorld struct {
	*harnessTestWorld
	store       *testProgramImportStore
	importer    *ProgramImport
	ceilings    *ProgramRunCeilings
	ceilingsErr error
	vault       programVaultScope
	tagged      bool
	now         time.Time
	reads       int
}

// The tools the world's Harness serves.
func testProgramImportTools() map[string]*HarnessToolSpec {
	return map[string]*HarnessToolSpec{
		"file_read": harnessTestSpec(&harnessTestTool{name: "file_read", tier: HarnessToolTierRead}, false, HarnessProfileLocal),
		"web_read":  harnessTestSpec(&harnessTestTool{name: "web_read", tier: HarnessToolTierRead}, false, HarnessProfileLocal),
		"shell":     harnessTestSpec(&harnessTestTool{name: "shell", tier: HarnessToolTierWrite}, false, HarnessProfileEnclave),
	}
}

// A world over harness, or a new Harness where nil.
func newTestProgramImportWorld(t *testing.T, harness *harnessTestWorld) *testProgramImportWorld {
	t.Helper()
	if harness == nil {
		router := newHarnessScriptedRouter(t,
			testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh),
			testInferRemoteEntry("engy", "qwen-4", ComputeLabelA1, InferEffortHigh),
			testInferRemoteEntry("engy", "kimi-3", ComputeLabelA1, InferEffortHigh))
		router.check = func(request *InferRequest) error {
			if request.Model == testImportRuledOutModel {
				return &InferError{Code: InferErrorModelRefused, Model: request.Model, Message: "the person's rules refuse it"}
			}
			return nil
		}
		harness = newHarnessTestWorld(t, router, testProgramImportTools(), nil)
	}
	world := &testProgramImportWorld{harnessTestWorld: harness, store: newTestProgramImportStore(),
		ceilings: &ProgramRunCeilings{DayNanoUsd: 5_000_000_000, MonthNanoUsd: 50_000_000_000},
		vault:    programVaultScope{memberId: Id{3}, vaultId: Id{4}}, now: time.Date(2026, time.December, 15, 9, 0, 0, 0, time.UTC)}
	settings := DefaultProgramSettings()
	world.importer = newProgramImportOver(&programImportSources{
		read: func(ctx context.Context, input io.Reader) (*agentxArchive, error) {
			world.reads += 1
			return readAgentxArchive(input, settings)
		},
		harness:  func() (*Harness, error) { return world.harness, nil },
		ceilings: func(ctx context.Context) (*ProgramRunCeilings, error) { return world.ceilings, world.ceilingsErr },
		vault:    func() (programVaultScope, error) { return world.vault, nil },
		put:      world.store.put,
		tagged:   func() bool { return world.tagged },
		now:      func() time.Time { return world.now },
	}, settings)
	return world
}

// A program as another person exported it: trusted and starred there, naming a share URL as its source and a parent,
// its lead in the enclave profile with a local and an enclave tool and a budget past the importer's ceilings, its
// checker on a model this device refuses.
func testImportProgram() *Program {
	parent := NewId()
	return &Program{
		Id: NewId(), Kind: ProgramKindDerived, Parent: &parent, Name: "Weekly report", Description: "Drafts the weekly report.",
		Source: "https://programs-abcdefgh.net.example/share1", Entry: "lead", Trusted: true, Favorite: true,
		Agents: []ProgramAgent{
			{Spec: HarnessAgentSpec{Name: "lead", Model: harnessTestModel, Profile: HarnessProfileEnclave,
				Tools:        []string{"file_read", "shell"},
				Budget:       &HarnessBudget{Id: Id{77}, DayNanoUsd: 6_000_000_000, MonthNanoUsd: 40_000_000_000, RunNanoUsd: 7_000_000_000},
				Instructions: "IMPORTED-INSTRUCTION: write the weekly report, then launch checker."}, Role: "Writes the report"},
			{Spec: HarnessAgentSpec{Name: "checker", Model: testImportRefusedModel, Profile: HarnessProfileLocal,
				Instructions: "Check the report's figures."}, Role: "Checks it"},
		},
		Edges:  []ProgramEdge{{From: "lead", To: "checker", Kind: ProgramEdgeLaunches}},
		Inputs: []ProgramInput{{Name: "goal", Kind: ProgramInputText, Prompt: "What should it cover?"}},
	}
}

// program's .agentx file, with prepared's schedule and history.
func testImportFile(t *testing.T, program *Program, prepared *agentxPreparedMembers) []byte {
	t.Helper()
	data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), prepared, nil)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Reviews data as the person, failing t on an error.
func (self *testProgramImportWorld) review(t *testing.T, data []byte) *ProgramImportReview {
	t.Helper()
	sheet, err := self.importer.Review(context.Background(), bytes.NewReader(data), true)
	if err != nil {
		t.Fatal(err)
	}
	return sheet
}

// The checker's model choice the sheet offers.
func testImportChoices() *ProgramImportChoices {
	return &ProgramImportChoices{Models: map[string]string{"checker": testImportOtherModel}}
}

// The import names the exact file by its SHA-256, on the sheet and as the program's Source, whatever source the file
// itself names, and the program is the importer's: kind imported, a new id, untrusted, unstarred, with no parent.
func TestProgramImportNamesTheFileHash(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	program := testImportProgram()
	data := testImportFile(t, program, nil)
	sum := sha256.Sum256(data)
	sheet := world.review(t, data)
	if sheet.Sha256 != hex.EncodeToString(sum[:]) || sheet.FileKind != ProgramKindDerived || sheet.Trusted ||
		sheet.ReviewId == "" || sheet.Name != program.Name || sheet.Entry != "lead" || len(sheet.Agents) != 2 {
		t.Fatalf("the sheet: %+v", sheet)
	}
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	stored := world.store.program(result.ProgramId)
	if stored == nil || result.Source != sheet.Sha256 || stored.Source != sheet.Sha256 || result.Trusted || stored.Trusted ||
		stored.Kind != ProgramKindImported || result.Kind != ProgramKindImported || stored.Favorite || stored.Parent != nil ||
		stored.Id == program.Id || result.EntryId == (Id{}) {
		t.Fatalf("the imported program: %+v, %+v", result, stored)
	}
	if put := world.store.puts[0]; put.Source != RecordSourceApprover || !put.Confirmed || put.Replaces != nil {
		t.Fatalf("the write: %+v", put)
	}
	if stored.Agents[0].Spec.Instructions != program.Agents[0].Spec.Instructions || stored.Name != program.Name ||
		!slices.Equal(stored.Edges, program.Edges) || !slices.Equal(stored.Inputs, program.Inputs) {
		t.Fatalf("the agents and instructions did not arrive as the file has them: %+v", stored)
	}
}

// What history the file carries stays in it (QD-1645): the sheet shows its size, untrusted, and the import writes the
// manifest alone, with no session, file or instruction text on the sheet.
func TestProgramImportLeavesHistoryInTheFile(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	session := BlobOf([]byte("{\"type\":\"session\",\"text\":\"PRIVATE-SESSION\"}\n"))
	attachment := []byte("PRIVATE-ATTACHMENT")
	blob := BlobOf(attachment)
	defer session.Close()
	defer blob.Close()
	program := testImportProgram()
	data := testImportFile(t, program, &agentxPreparedMembers{
		sessions: []agentxPreparedSession{{agent: "lead", body: session}},
		files:    []agentxPreparedFile{{digest: sha256.Sum256(attachment), body: blob}},
	})
	sheet := world.review(t, data)
	history := sheet.History
	if !history.InFile || history.Imported || !history.Untrusted ||
		history.ByteCount != int64(len("{\"type\":\"session\",\"text\":\"PRIVATE-SESSION\"}\n")+len(attachment)) {
		t.Fatalf("the history: %+v", history)
	}
	shown, err := json.Marshal(sheet)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"PRIVATE-SESSION", "PRIVATE-ATTACHMENT", "IMPORTED-INSTRUCTION", "programs-abcdefgh", "\"Id\""} {
		if bytes.Contains(shown, []byte(private)) {
			t.Fatalf("the sheet carries %q: %s", private, shown)
		}
	}
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	if world.store.putCount() != 1 {
		t.Fatalf("the import wrote %d versions", world.store.putCount())
	}
	stored := world.store.program(result.ProgramId)
	written, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(written, []byte("PRIVATE-SESSION")) || bytes.Contains(written, []byte("PRIVATE-ATTACHMENT")) {
		t.Fatal("the program carries the file's history")
	}
	// a file without history says so
	sheet = world.review(t, testImportFile(t, testImportProgram(), nil))
	if sheet.History.InFile || sheet.History.ByteCount != 0 || !sheet.History.Untrusted {
		t.Fatalf("no history: %+v", sheet.History)
	}
}

// Each model is checked as a run will check it: one the router refuses is marked, with the models the router allows
// offered and one its rules refuse left out; Import needs a choice for it from those, and refuses a choice for another
// agent or of a model not offered, keeping the review open for the person to choose again.
func TestProgramImportModelRefusedMarked(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	sheet := world.review(t, testImportFile(t, testImportProgram(), nil))
	lead, checker := sheet.Agents[0], sheet.Agents[1]
	if lead.ModelRefused || lead.Check != "" || !checker.ModelRefused || checker.Check != ProgramRunRefusedModel ||
		checker.CheckMessage == "" {
		t.Fatalf("the agents: %+v, %+v", lead, checker)
	}
	if !slices.Contains(sheet.Models, harnessTestModel) || !slices.Contains(sheet.Models, testImportOtherModel) ||
		slices.Contains(sheet.Models, testImportRuledOutModel) || slices.Contains(sheet.Models, testImportRefusedModel) {
		t.Fatalf("the models offered: %v", sheet.Models)
	}
	for _, choices := range []*ProgramImportChoices{
		nil,
		{Models: map[string]string{}},
		{Models: map[string]string{"checker": testImportRuledOutModel}},
		{Models: map[string]string{"checker": testImportRefusedModel}},
		{Models: map[string]string{"checker": testImportOtherModel, "lead": testImportOtherModel}},
		{Models: map[string]string{"checker": testImportOtherModel, "nobody": testImportOtherModel}},
	} {
		if _, err := world.importer.Import(context.Background(), sheet.ReviewId, choices, true); !errors.Is(err, ErrProgramImportModelChoice) {
			t.Fatalf("choices %+v: %v", choices, err)
		}
	}
	if world.store.putCount() != 0 {
		t.Fatal("a refused choice wrote the program")
	}
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	stored := world.store.program(result.ProgramId)
	if stored.Agents[1].Spec.Model != testImportOtherModel || stored.Agents[0].Spec.Model != harnessTestModel {
		t.Fatalf("the models written: %s, %s", stored.Agents[0].Spec.Model, stored.Agents[1].Spec.Model)
	}
	// the router that ruled a model in at the sheet and out at Import refuses the choice then
	sheet = world.review(t, testImportFile(t, testImportProgram(), nil))
	router := world.router
	router.check = func(request *InferRequest) error {
		if request.Model == testImportOtherModel || request.Model == testImportRuledOutModel {
			return &InferError{Code: InferErrorModelRefused, Model: request.Model, Message: "refused now"}
		}
		return nil
	}
	if _, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true); !errors.Is(err, ErrProgramImportModelChoice) {
		t.Fatalf("a choice refused since the sheet: %v", err)
	}
	if world.store.putCount() != 1 {
		t.Fatal("a choice refused since the sheet wrote the program")
	}
}

// The program runs here in the local profile: each tool the file names that it lacks is dropped and listed, an agent
// naming none takes the profile's set, and one naming only tools the profile lacks refuses the file, since an empty
// list would widen it to the profile's whole set.
func TestProgramImportToolsBeyondProfileDropped(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	sheet := world.review(t, testImportFile(t, testImportProgram(), nil))
	lead, checker := sheet.Agents[0], sheet.Agents[1]
	if lead.FileProfile != HarnessProfileEnclave || lead.Profile != HarnessProfileLocal || lead.ProfileTools ||
		!slices.Equal(lead.Tools, []string{"file_read"}) || !slices.Equal(lead.DroppedTools, []string{"shell"}) {
		t.Fatalf("the lead's tools: %+v", lead)
	}
	if !checker.ProfileTools || !slices.Equal(checker.Tools, []string{"file_read", "web_read"}) || len(checker.DroppedTools) != 0 {
		t.Fatalf("the checker's tools: %+v", checker)
	}
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	stored := world.store.program(result.ProgramId)
	if spec := stored.Agents[0].Spec; spec.Profile != HarnessProfileLocal || !slices.Equal(spec.Tools, []string{"file_read"}) {
		t.Fatalf("the lead written: %+v", spec)
	}
	if spec := stored.Agents[1].Spec; spec.Profile != HarnessProfileLocal || len(spec.Tools) != 0 {
		t.Fatalf("the checker written: %+v", spec)
	}
	enclaveOnly := testImportProgram()
	enclaveOnly.Agents[0].Spec.Tools = []string{"shell", "no_such_tool"}
	if _, err := world.importer.Review(context.Background(), bytes.NewReader(testImportFile(t, enclaveOnly, nil)), true); !errors.Is(err, ErrProgramImportTools) {
		t.Fatalf("an agent left with no tool: %v", err)
	}
	if len(world.importer.reviews) != 0 {
		t.Fatalf("a refused file left %d reviews held", len(world.importer.reviews))
	}
}

// Each budget is capped by the person's ceilings, a run's by the day's, under an id of the importer's, so the imported
// program starts with it as it stands; where the ceilings do not read, the file's budget is dropped.
func TestProgramImportBudgetsCapped(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	sheet := world.review(t, testImportFile(t, testImportProgram(), nil))
	lead := sheet.Agents[0]
	if lead.FileBudget == nil || *lead.FileBudget != (ProgramImportSheetBudget{DayNanoUsd: 6_000_000_000, MonthNanoUsd: 40_000_000_000,
		RunNanoUsd: 7_000_000_000}) || lead.Budget == nil || *lead.Budget != (ProgramImportSheetBudget{DayNanoUsd: 5_000_000_000,
		MonthNanoUsd: 40_000_000_000, RunNanoUsd: 5_000_000_000}) || !lead.BudgetCapped {
		t.Fatalf("the lead's budget: %+v", lead)
	}
	if checker := sheet.Agents[1]; checker.FileBudget != nil || checker.Budget != nil || checker.BudgetCapped {
		t.Fatalf("the checker's budget: %+v", checker)
	}
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	stored := world.store.program(result.ProgramId)
	budget := stored.Agents[0].Spec.Budget
	if budget == nil || budget.Id == (Id{}) || budget.Id == (Id{77}) || budget.DayNanoUsd != 5_000_000_000 ||
		budget.MonthNanoUsd != 40_000_000_000 || budget.RunNanoUsd != 5_000_000_000 {
		t.Fatalf("the lead's budget written: %+v", budget)
	}
	run, err := NewProgramRun(&ProgramRunSources{
		Program: func(ctx context.Context, id Id) (*ProgramVersion, error) {
			return &ProgramVersion{Program: stored}, nil
		},
		Harness:  func() (*Harness, error) { return world.harness, nil },
		Ceilings: func(ctx context.Context) (*ProgramRunCeilings, error) { return world.ceilings, nil },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run.check(context.Background(), world.harness, stored); err != nil {
		t.Fatalf("the imported program fails a run's checks: %v", err)
	}
	world.ceilings, world.ceilingsErr = nil, ErrComputePolicyUnread
	sheet = world.review(t, testImportFile(t, testImportProgram(), nil))
	if lead := sheet.Agents[0]; lead.Budget != nil || !lead.BudgetCapped || lead.FileBudget == nil {
		t.Fatalf("unread ceilings: %+v", lead)
	}
	result, err = world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	if budget := world.store.program(result.ProgramId).Agents[0].Spec.Budget; budget != nil {
		t.Fatalf("unread ceilings wrote %+v", budget)
	}
}

// A file's schedule is shown and arrives off: Import writes the program alone, untrusted, which cannot be scheduled.
func TestProgramImportScheduleArrivesOff(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	sheet := world.review(t, testImportFile(t, testImportProgram(), &agentxPreparedMembers{
		schedule: &agentxPreparedSchedule{Trigger: "daily 09:00", Runner: "desktop"},
	}))
	if sheet.Schedule == nil || !sheet.Schedule.Off || sheet.Schedule.Trigger != "daily 09:00" || sheet.Schedule.Runner != "desktop" {
		t.Fatalf("the schedule: %+v", sheet.Schedule)
	}
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	if world.store.putCount() != 1 || world.store.puts[0].Program.Id != result.ProgramId {
		t.Fatalf("the import wrote %d versions", world.store.putCount())
	}
	stored := world.store.program(result.ProgramId)
	if actions := programActions(stored, false); slices.Contains(actions, "schedule") || !slices.Contains(actions, "trust") {
		t.Fatalf("an untrusted import's actions: %v", actions)
	}
	if sheet := world.review(t, testImportFile(t, testImportProgram(), nil)); sheet.Schedule != nil {
		t.Fatalf("no schedule in the file: %+v", sheet.Schedule)
	}
}

// Nothing an import brings runs: review and import register no agent, start none and call no model.
func TestProgramImportNothingRuns(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	sheet := world.review(t, testImportFile(t, testImportProgram(), nil))
	if world.store.putCount() != 0 {
		t.Fatal("the review wrote a version")
	}
	if _, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true); err != nil {
		t.Fatal(err)
	}
	world.skill.stateLock.Lock()
	registrations := len(world.skill.registrations)
	world.skill.stateLock.Unlock()
	if registrations != 0 || len(world.harness.Agents()) != 0 || len(world.router.made()) != 0 {
		t.Fatalf("%d registrations, %d agents, %d calls", registrations, len(world.harness.Agents()), len(world.router.made()))
	}
}

// Each import of a file is a program of its own, under a new id: the same file twice is two programs, neither the
// file's id.
func TestProgramImportNewIdEachTime(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	program := testImportProgram()
	data := testImportFile(t, program, nil)
	ids := []Id{}
	for range 2 {
		sheet := world.review(t, data)
		result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, result.ProgramId)
	}
	if ids[0] == ids[1] || ids[0] == program.Id || ids[1] == program.Id || world.store.putCount() != 2 {
		t.Fatalf("the imports' ids: %v of %v", ids, program.Id)
	}
	for _, id := range ids {
		if stored := world.store.program(id); stored == nil || stored.Kind != ProgramKindImported || stored.Trusted {
			t.Fatalf("program %s: %+v", id, stored)
		}
	}
}

// Review and Import are the person's acts: unconfirmed, on a tagged sidecar, or for a file a reader check refuses,
// nothing is read or held; a review is single use, held to the vault it was made in, expires after ReviewTtl, and the
// holder holds at most its bound.
func TestProgramImportIsPersonsAct(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	data := testImportFile(t, testImportProgram(), nil)
	if _, err := world.importer.Review(context.Background(), bytes.NewReader(data), false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed review: %v", err)
	}
	world.tagged = true
	if _, err := world.importer.Review(context.Background(), bytes.NewReader(data), true); !errors.Is(err, ErrProgramTaggedSidecar) {
		t.Fatalf("a tagged sidecar's review: %v", err)
	}
	world.tagged = false
	if world.reads != 0 {
		t.Fatalf("a refused review read the file %d times", world.reads)
	}
	// a file a reader check refuses: one data byte changed past the gzip header
	broken := slices.Clone(data)
	broken[len(broken)/2] ^= 0xff
	if _, err := world.importer.Review(context.Background(), bytes.NewReader(broken), true); !errors.Is(err, errAgentxRefused) {
		t.Fatalf("a damaged file: %v", err)
	}
	if len(world.importer.reviews) != 0 {
		t.Fatal("a refused file was held")
	}
	sheet := world.review(t, data)
	if _, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed import: %v", err)
	}
	world.vault = programVaultScope{memberId: Id{5}, vaultId: Id{6}}
	if _, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true); !errors.Is(err, ErrProgramVaultUnavailable) {
		t.Fatalf("an import into another vault: %v", err)
	}
	if _, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true); !errors.Is(err, ErrProgramImportReviewExpired) {
		t.Fatalf("a spent review: %v", err)
	}
	sheet = world.review(t, data)
	world.now = world.now.Add(DefaultProgramSettings().ReviewTtl)
	if _, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true); !errors.Is(err, ErrProgramImportReviewExpired) {
		t.Fatalf("an expired review: %v", err)
	}
	if world.store.putCount() != 0 {
		t.Fatal("a refused import wrote the program")
	}
	for range world.importer.limits.reviewMaxCount {
		world.review(t, data)
	}
	if _, err := world.importer.Review(context.Background(), bytes.NewReader(data), true); !errors.Is(err, errProgramImportUnavailable) {
		t.Fatalf("a review past the bound: %v", err)
	}
	// expired reviews no longer count
	world.now = world.now.Add(DefaultProgramSettings().ReviewTtl)
	world.review(t, data)
}

// ReviewFile reads an absolute path to a regular file alone: a relative path, a directory, a link and a named pipe are
// refused before anything is read.
func TestProgramImportReviewFileTakesARegularFile(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	directory := t.TempDir()
	path := filepath.Join(directory, "weekly.agentx")
	if err := os.WriteFile(path, testImportFile(t, testImportProgram(), nil), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := world.importer.ReviewFile(context.Background(), path, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("unconfirmed: %v", err)
	}
	refused := []string{"weekly.agentx", directory, filepath.Join(directory, "missing.agentx"), directory + "/./weekly.agentx"}
	if runtime.GOOS != "windows" {
		link := filepath.Join(directory, "link.agentx")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		refused = append(refused, link)
	}
	for _, bad := range refused {
		if _, err := world.importer.ReviewFile(context.Background(), bad, true); !errors.Is(err, ErrProgramImportSource) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if world.reads != 0 {
		t.Fatalf("refused paths were read %d times", world.reads)
	}
	sheet, err := world.importer.ReviewFile(context.Background(), path, true)
	if err != nil || len(sheet.Agents) != 2 {
		t.Fatalf("a regular file: %+v, %v", sheet, err)
	}
	if !strings.HasPrefix(sheet.Name, "Weekly") {
		t.Fatalf("the sheet's name: %q", sheet.Name)
	}
}
