//go:build !ios_extension && !sidecar_http && !js

// A run's work with files as its Coverage counts it (DESIGN-COMPUTE §39.21).
package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Finds count by tier and by whether history served one, cards by what became of the file, and the counts outlast the
// store that held them.
func TestRunCountsItsFiles(t *testing.T) {
	backend := NewSidecarMemoryBackend()
	instance, runs, clock := newTestRunStoreOn(t, backend)
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, NativeHarness: true}); err != nil {
		t.Fatal(err)
	}
	for _, found := range []*FileFindResult{{tier: 5}, {tier: 2, linked: true}, {tier: 5}, {}, {tier: 5, linked: true}} {
		if err := runs.CountFind(t.Context(), runId, found); err != nil {
			t.Fatal(err)
		}
	}
	for _, action := range []string{HarnessFileOpened, HarnessFileOpened, HarnessFileSaved, HarnessFileCopied, HarnessFileMerged, HarnessFileConflict,
		HarnessFileWaiting, HarnessFileDraft, HarnessFileShared, HarnessFileExported} {
		if err := runs.CountFile(t.Context(), runId, action); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := NewRunStore(instance.Store(&testNetworkId), defaultSidecarMcpSettings(), clock)
	if err != nil {
		t.Fatal(err)
	}
	run, err := reopened.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"finds":[{"tier":0,"count":1},{"tier":2,"linked":true,"count":1},{"tier":5,"count":2},{"tier":5,"linked":true,"count":1}],` +
		`"opens":2,"saves":2,"merges":1,"conflicts":1,"drafts":1,"exports":2}`
	coverage := &protocol.Coverage{RunId: runId.Bytes(), Sources: []string{RecordCoverageSourceHarness}, Files: run.Files.Coverage()}
	if err := RecordBodyValidate(RecordKindCoverage, coverage); err != nil {
		t.Fatal(err)
	}
	if held, err := json.Marshal(runFileCountsOf(coverage.GetFiles())); err != nil || string(held) != want {
		t.Fatalf("the coverage counts %s, %v, want %s", held, err, want)
	}
	if err := runs.CountFind(t.Context(), NewId(), &FileFindResult{}); !errors.Is(err, ErrRunUnknown) {
		t.Fatalf("a find in no run was counted: %v", err)
	}
	if (*RunFileCounts)(nil).Coverage() != nil || runFileCountsOf(nil) != nil {
		t.Fatal("a run that found nothing has counts")
	}
}

// The run store a Sidecar's Harness is given counts too: a find and a card go to the network's store by way of what the
// recorder and the run see of it, which takes a store that does not count for one of an older kind and says nothing.
func TestSidecarRunsCountAHarnesssFiles(t *testing.T) {
	device, instance, _ := newIdentityTestSidecar(t)
	networkId := device.Identity().NetworkId
	device.instance, device.networkId = instance, &networkId
	runs, err := device.Runs()
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, NativeHarness: true}); err != nil {
		t.Fatal(err)
	}
	var source HarnessRunStore = &harnessSidecarRuns{sidecar: device}
	run := &HarnessRun{runs: source, runId: runId}
	run.countFind(t.Context(), &FileFindResult{tier: 2})
	recorder := &harnessRecorder{args: &harnessRecorderArgs{Runs: source, Log: device.log}}
	recorder.countFileWithLock(t.Context(), runId, &harnessRecordRun{running: true}, HarnessFileOpened)
	held, err := runs.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	if held.Files == nil || held.Files.Opens != 1 || len(held.Files.Finds) != 1 || held.Files.Finds[0].Tier != 2 {
		t.Fatalf("the network's store counts %+v", held.Files)
	}
}

// An entry whose finds no writer counts so is refused.
func TestRunFindCountsValid(t *testing.T) {
	for name, finds := range map[string][]*protocol.FileFindCount{
		"a tier no name matches in": {{Tier: 7, Count: 1}},
		"no find":                   {{Tier: 5}},
		"a tier twice":              {{Tier: 5, Count: 1}, {Tier: 5, Count: 2}},
		"out of order":              {{Tier: 5, Linked: true, Count: 1}, {Tier: 5, Count: 2}},
	} {
		coverage := &protocol.Coverage{RunId: testNetworkId.Bytes(), Files: &protocol.FileCounts{Finds: finds}}
		if err := RecordBodyValidate(RecordKindCoverage, coverage); err == nil {
			t.Errorf("%s passes", name)
		}
	}
}

// A find tells its run how its first result's name matched and whether history served any result, and nothing of either
// where it found none.
func TestFileFindTellsHowItWasServed(t *testing.T) {
	now := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	id, device := NewId(), NewId()
	turns := []*fileTurn{{user: "the harbour survey", seconds: now.AddDate(0, 0, -1).Unix(),
		links: []*protocol.FileLink{{Kind: 1, Who: 1, Where: 2, SidecarId: device.Bytes(), FileId: id.Bytes(), Path: "docs/soundings.md"}}}}
	names := []*fileNameSet{
		newFileNameSet(fileScope{where: 2, deviceId: device}, "", &fileCandidate{file: &FileName{Path: "docs/soundings.md", FileId: id}, folded: fileFoldName("docs/soundings.md")}),
		newFileNameSet(fileScope{}, "", &fileCandidate{file: &FileName{Path: "docs/budget.md", FileId: NewId()}, folded: fileFoldName("docs/budget.md")}),
	}
	for _, c := range []struct {
		args   FileFindArgs
		tier   uint32
		linked bool
	}{
		{args: FileFindArgs{Query: "budget.md"}, tier: 5},
		{args: FileFindArgs{Query: "docs/budget.md"}, tier: runFindTierMax},
		{args: FileFindArgs{Query: "harbour survey"}, linked: true},
		{args: FileFindArgs{Pattern: "*.md"}},
		{args: FileFindArgs{Query: "zeppelin"}},
	} {
		found, err := findFileNames(t.Context(), c.args, DefaultFileFindSettings(), now, names, &fileFindAccess{turns: turns})
		if err != nil {
			t.Fatal(err)
		}
		if found.tier != c.tier || found.linked != c.linked {
			t.Errorf("%+v gave %v at tier %d, linked %t, want %d, %t", c.args, found.Lines(), found.tier, found.linked, c.tier, c.linked)
		}
	}
}

// What the person does with a file once the agent has answered is in the run's newest coverage, with no other prompt.
func TestHarnessCoverageCountsFilesOfAnIdleRun(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	world.router.script(harnessTextCall("ok"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "counted"})
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "go")
	log.until(t, HarnessEventAgentSettled)
	newest := func() *protocol.Coverage {
		coverages, _ := world.record.ofKind(RecordKindCoverage)
		return harnessRecordBody(t, coverages[len(coverages)-1], &protocol.Coverage{})
	}
	if newest().GetFiles() != nil {
		t.Fatalf("a run that opened nothing counts %v", newest().GetFiles())
	}
	for _, action := range []string{HarnessFileOpened, HarnessFileConflict, HarnessFileMerged, HarnessFileDraft} {
		agent.(*harnessAgent).emitFile(&HarnessFile{Action: action, Path: "notes/plan.md", Name: "plan.md"})
	}
	want := &protocol.FileCounts{Opens: 1, Conflicts: 1, Merges: 1, Drafts: 1}
	if held := newest(); !proto.Equal(held.GetFiles(), want) || strings.Contains(held.String(), "plan") {
		t.Fatalf("the coverage is %v, want the counts %v and no name", held, want)
	}
}
