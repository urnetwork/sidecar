//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// What the program meter keeps of each program's last runs (infer_program_usage.go).

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// A program's agent keeps its last run while another runs beside it, a run finds its own counts and those of the run it
// continues, and nothing past the bounds stays. A second book over the store reads the same, and a file that does not
// read is reported and started again.
func TestProgramUsageKeepsEachProgramsLastRuns(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, inferProgramUsageClass)
	clock := newHarnessTestClock()
	settings := &InferProgramUsageSettings{RunMaxCount: 4, ProgramRunMaxCount: 2, WindowDayCount: 10, FileMaxByteCount: 1024 * 1024}
	book := newInferProgramUsageBook(settings, clock, func() (SidecarStore, error) { return store, nil }, nil)
	digest, other := inferProgramUse{program: NewId(), agent: "digest"}, inferProgramUse{program: NewId(), agent: "digest"}
	count := func(run Id, use inferProgramUse, input uint64, cached uint64) {
		clock.Advance(time.Minute)
		book.count(&InferCall{Request: &InferRequest{RunId: &run, programUse: &use}}, &InferUsage{InputTokens: input, CachedTokens: cached, OutputTokens: 7})
	}
	inputs := func(book *inferProgramUsageBook, use inferProgramUse, runs ...Id) [2]uint64 {
		t.Helper()
		own, last, err := book.history(runs, use)
		if err != nil {
			t.Fatal(err)
		}
		read := [2]uint64{}
		for i, usage := range []*InferUsage{own, last} {
			if usage != nil {
				read[i] = usage.InputTokens
			}
		}
		return read
	}
	first, second, third := NewId(), NewId(), NewId()
	if read := inputs(book, digest, first); read != [2]uint64{} {
		t.Fatalf("a new program's history: %v", read)
	}
	count(first, digest, 1000, 400)
	count(first, digest, 1000, 900)
	count(second, digest, 30, 0)
	// the first run goes on beside the second, which started last
	count(first, digest, 1000, 900)
	own, last, err := book.history([]Id{first}, digest)
	if err != nil || own == nil || own.InputTokens != 3000 || own.CachedTokens != 2200 || own.OutputTokens != 21 || last == nil || last.InputTokens != 30 {
		t.Fatalf("the first run's history: %+v, %+v, %v", own, last, err)
	}
	if read := inputs(book, digest, NewId()); read != [2]uint64{0, 30} {
		t.Errorf("the next run's history: %v", read)
	}
	if read := inputs(book, digest, NewId(), first); read != [2]uint64{3000, 30} {
		t.Errorf("a run continuing the first: %v", read)
	}
	if read := inputs(book, inferProgramUse{program: digest.program, agent: "reviewer"}, NewId()); read != [2]uint64{} {
		t.Errorf("another agent of the program: %v", read)
	}
	if read := inputs(book, other, NewId()); read != [2]uint64{} {
		t.Errorf("another program: %v", read)
	}

	// the program's bound drops the run used longest ago
	count(third, digest, 5, 0)
	if read := inputs(newInferProgramUsageBook(settings, clock, book.store, nil), digest, second); read != [2]uint64{0, 5} {
		t.Errorf("a dropped run's history in a second book: %v", read)
	}
	// runs of no program are found by their run alone, and count to the bound of all
	plain := NewId()
	for _, run := range []Id{NewId(), NewId(), NewId(), plain} {
		count(run, inferProgramUse{}, 11, 0)
	}
	if read := inputs(book, inferProgramUse{}, plain); read != [2]uint64{11, 0} {
		t.Errorf("a run of no program: %v", read)
	}
	if read := inputs(book, digest, NewId()); read != [2]uint64{} {
		t.Errorf("a program's run past the bound of all runs: %v", read)
	}
	clock.Advance(11 * 24 * time.Hour)
	if read := inputs(book, inferProgramUse{}, plain); read != [2]uint64{} {
		t.Errorf("a run past the window: %v", read)
	}

	writer, err := store.Create(inferProgramUsageFileName)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte(`{"version":9}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := book.history([]Id{first}, digest); !errors.Is(err, errInferProgramUsageFile) {
		t.Errorf("a file of another version: %v", err)
	}
	count(first, digest, 8, 0)
	if read := inputs(book, digest, first); read != [2]uint64{8, 0} {
		t.Errorf("the book started again: %v", read)
	}
}

// A call that is no run's own turn, the gateway's among them, leaves no history, and neither does a device before it
// enrolls.
func TestProgramUsageCountsARunsTurnsAlone(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, inferProgramUsageClass)
	book := newInferProgramUsageBook(nil, newHarnessTestClock(), func() (SidecarStore, error) { return store, nil }, nil)
	run := NewId()
	usage := &InferUsage{InputTokens: 10}
	for _, call := range []*InferCall{nil, {}, {Request: &InferRequest{RunId: &run}}, {Request: &InferRequest{programUse: &inferProgramUse{}}}} {
		book.count(call, usage)
	}
	book.count(&InferCall{Request: &InferRequest{RunId: &run, programUse: &inferProgramUse{}}}, nil)
	if _, err := store.Open(inferProgramUsageFileName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("a call of no run's turn was counted: %v", err)
	}
	unenrolled := newInferProgramUsageBook(nil, nil, func() (SidecarStore, error) { return nil, errors.New("not enrolled") }, nil)
	unenrolled.count(&InferCall{Request: &InferRequest{RunId: &run, programUse: &inferProgramUse{}}}, usage)
	if _, _, err := unenrolled.history([]Id{run}, inferProgramUse{}); err == nil {
		t.Error("a device with no store read a history")
	}
}

// The share is the run's own, else its program's, else the bench's for the task type at the model's strength, a bench of
// the code tasks together standing for each of them, and the placement says which. A model without a price has none.
func TestRunPlacementNamesItsShare(t *testing.T) {
	entry := testInferRemoteEntry("teetest", "model", ComputeLabelA1, InferEffortHigh)
	entry.Kind, entry.HarnessStrength = InferCatalogKindTee, HarnessStrengthWeak
	entry.Remote = &InferRemoteModel{InputNanoUsdPerMillion: 1000, CachedInputNanoUsdPerMillion: 100, OutputNanoUsdPerMillion: 5000}
	entry.BenchCache = []InferBenchCache{
		{TaskType: "code", Strength: "weak", InputTokens: 100, CachedTokens: 80},
		{TaskType: "code", Strength: "strong", InputTokens: 100, CachedTokens: 10},
		{TaskType: "research", Strength: "weak", InputTokens: 100, CachedTokens: 50},
	}
	estimate := &InferTaskEstimate{TaskType: string(PickerBuild), InputTokens: 1_000_000, OutputTokens: 200_000}
	require := func(name string, from string, ppm uint64, nanoUsd uint64) {
		t.Helper()
		placement := estimate.placement(entry)
		if placement == nil || placement.Provider != "teetest" || placement.From != from || placement.CachedPpm != ppm ||
			placement.CachedTokens != ppm || placement.InputTokens != 1_000_000 || placement.OutputTokens != 200_000 || placement.NanoUsd != nanoUsd {
			t.Errorf("%s: %+v, want %d nano-USD at %d from %q", name, placement, nanoUsd, ppm, from)
		}
	}
	require("a first run", InferPlacementFromBench, 800_000, 1280)
	estimate.TaskType = string(PickerOps)
	require("a task type the bench did not run", "", 0, 2000)
	estimate.PreviousRun = &InferUsage{InputTokens: 10, CachedTokens: 5}
	require("a second run", InferPlacementFromProgram, 500_000, 1550)
	estimate.Run = &InferUsage{InputTokens: 10}
	require("a run that read nothing from the cache", InferPlacementFromRun, 0, 2000)
	entry.Remote = nil
	if placement := estimate.placement(entry); placement != nil {
		t.Errorf("a model without a price: %+v", placement)
	}
}

// With no estimate given, the picker's list prices a finished task from the release's own token classes at the catalog's
// price and the model's signed share, names the least expensive TEE seller, and leaves a model the release does not
// project, one the policy does not vouch for and one that failed its probe out of the choice.
func TestPickerPricesATaskAtTheSignedShare(t *testing.T) {
	entry := func(name string, kind InferCatalogKind, input int64, cached uint64) *InferModelsEntry {
		return &InferModelsEntry{Name: name, Kind: kind, Signed: true, HarnessStrength: HarnessStrengthStrong,
			Remote:     &InferRemoteModel{InputNanoUsdPerMillion: input, CachedInputNanoUsdPerMillion: input / 10},
			BenchCache: []InferBenchCache{{TaskType: "files", Strength: "strong", InputTokens: 100, CachedTokens: cached}}}
	}
	table := testPickerTable(t, "chutes-first", "chatgpt-mentor")
	for _, name := range []string{"cheap-second", "failed-third", "unsigned-fourth"} {
		table.projected[pickerCellId{Task: PickerFiles, Combination: name}] = table.projected[pickerCellId{Task: PickerFiles, Combination: "chutes-first"}]
	}
	listing := &InferModelsListing{Entries: []*InferModelsEntry{
		entry("chutes-first", InferCatalogKindTee, 1_000_000_000, 0),
		// dearer input, and the least expensive once its share counts
		entry("cheap-second", InferCatalogKindTee, 2_000_000_000, 90),
		entry("failed-third", InferCatalogKindTee, 10, 0),
		entry("unsigned-fourth", InferCatalogKindTee, 10, 0),
		entry("unknown-fifth", InferCatalogKindTee, 10, 0),
	}}
	listing.Entries[2].Probe = &HarnessProbe{ProbedOn: "2026-12-20", Quantization: "fp8", Failed: []HarnessProbeCheck{HarnessProbeBatch}}
	listing.Entries[3].Signed = false
	listing.placeTask(table, PickerFiles)
	// 1000 input tokens an attempt, 70% of the attempts finishing
	for i, want := range []float64{1429 * 1000, 1429 * 380} {
		if price := listing.Entries[i].SolvedTaskNanoUsd; price == nil || math.Abs(*price-want) > 1 {
			t.Errorf("%s costs %v for a finished task, want %.0f", listing.Entries[i].Name, price, want)
		}
	}
	if listing.Entries[3].SolvedTaskNanoUsd != nil || listing.Entries[4].SolvedTaskNanoUsd != nil {
		t.Error("a model the policy does not vouch for, or the release does not project, has a price")
	}
	if listing.TaskPlacement != "cheap-second" {
		t.Errorf("the task is placed on %q", listing.TaskPlacement)
	}
	again := &InferModelsListing{Entries: []*InferModelsEntry{entry("chutes-first", InferCatalogKindTee, 1000, 0)}}
	again.placeTask(nil, PickerFiles)
	if again.TaskPlacement != "" || again.Entries[0].SolvedTaskNanoUsd != nil {
		t.Error("a device without the release's table priced a task")
	}
}

// A run's first model_change holds what the run was expected to cost: a program's first run has no history, its second
// takes the first's counts, and a run of another program between them changes neither.
func TestHarnessRunRecordsItsPlacement(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	// the device's own router, whose turns take the route that names their program
	world.harness.router = world.router.harnessSidecarRouter
	infer, err := sidecarComputeComponent[sidecarInfer](world.router.sidecar, computeInferComponentName)
	if err != nil {
		t.Fatal(err)
	}
	instance, _, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, inferProgramUsageClass)
	infer.programs = newInferProgramUsageBook(nil, newHarnessTestClock(), func() (SidecarStore, error) { return store, nil }, nil)
	infer.router.usage = infer.programs.count
	script := newHarnessToolsLoadScript(world)

	program, other := NewId(), NewId()
	start := func(program Id) *InferRunPlacement {
		t.Helper()
		started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "digest", Model: harnessStrengthTestWeakModel, Task: string(PickerBuild),
			Program: &program, Budget: &HarnessBudget{Id: NewId()}, Reviewer: &HarnessReviewer{Model: "auto"}})
		if err != nil {
			t.Fatal(err)
		}
		agent := started.(*harnessAgent)
		changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange)
		placement := &InferRunPlacement{}
		if len(changes) != 1 || !changes[0].object.decode(harnessPlacementMember, placement) {
			t.Fatalf("the run's %d model changes hold no placement", len(changes))
		}
		// two calls, whose fake usage is 3 input and 1 output tokens each
		script.push("first answer", "second answer")
		for _, text := range []string{"Write the digest.", "Once more."} {
			log := harnessCollect(t, agent)
			if err := agent.Prompt(t.Context(), text, nil); err != nil {
				t.Fatal(err)
			}
			events := log.until(t, HarnessEventAgentSettled)
			reason, message := "", ""
			events[len(events)-1].Decode("stopReason", &reason)
			events[len(events)-1].Decode("errorMessage", &message)
			if err := agent.WaitForIdle(t.Context()); err != nil || reason != HarnessStopEnded {
				t.Fatalf("the program's turn ended %q: %s, %v", reason, message, err)
			}
		}
		agent.Close()
		return placement
	}
	if first := start(program); first.From != "" || first.InputTokens != 0 || first.NanoUsd != 0 || !strings.HasPrefix(harnessStrengthTestWeakModel, first.Provider+"-") {
		t.Errorf("the first run's placement: %+v", first)
	}
	if unrelated := start(other); unrelated.From != "" {
		t.Errorf("another program's first run: %+v", unrelated)
	}
	for i, call := range world.check.direct.called() {
		if call.Request.programUse == nil || call.Request.RunId == nil {
			t.Errorf("call %d names no program or no run", i+1)
		}
	}
	if _, last, err := infer.programs.history(nil, inferProgramUse{program: program, agent: "digest"}); err != nil || last == nil {
		t.Errorf("the book holds nothing of the program's first run: %v", err)
	}
	second := start(program)
	if second.From != InferPlacementFromProgram || second.InputTokens != 6 || second.CachedTokens != 0 || second.OutputTokens != 2 || second.NanoUsd == 0 {
		t.Errorf("the second run's placement: %+v", second)
	}
}
