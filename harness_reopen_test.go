//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The open-run registry as a test keeps it, in memory: what a daemon's sealed store holds across its restart.
type harnessTestOpenRuns struct {
	stateLock sync.Mutex
	runs      map[Id]*harnessOpenRun
}

func newHarnessTestOpenRuns() *harnessTestOpenRuns {
	return &harnessTestOpenRuns{runs: map[Id]*harnessOpenRun{}}
}

func (self *harnessTestOpenRuns) Put(run *harnessOpenRun) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *run
	self.runs[run.RunId] = &copied
	return nil
}

func (self *harnessTestOpenRuns) Remove(runId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.runs, runId)
	return nil
}

func (self *harnessTestOpenRuns) List() ([]*harnessOpenRun, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runs := []*harnessOpenRun{}
	for _, run := range self.runs {
		copied := *run
		runs = append(runs, &copied)
	}
	return runs, nil
}

// The record a reopen reads a run back from: the test journal's nodes of the run, in the order they were journaled.
type harnessTestRunReader struct {
	journal *harnessTestJournal
}

func (self *harnessTestRunReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	self.journal.stateLock.Lock()
	defer self.journal.stateLock.Unlock()
	nodes := []*HarnessJournalNode{}
	for _, id := range self.journal.order {
		if node, ok := self.journal.runNodes[runId][id]; ok {
			nodes = append(nodes, node)
		}
	}
	return nodes, nil
}

// A Harness that closes with its host leaves its open runs registered, a launched child's too, and the next one takes
// them up. A run its person closed is gone.
func TestHarnessCloseLeavesItsOpenRuns(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{OpenRuns: openRuns})
	keeper := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
	child, err := world.harness.Launch(t.Context(), keeper.Id(), &HarnessLaunchSpec{Name: "keeper-child", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	closed := world.agent(t, &HarnessAgentSpec{Name: "closed"})
	closed.Close()
	world.harness.Close()

	runs, err := openRuns.List()
	if err != nil {
		t.Fatal(err)
	}
	held := map[Id]bool{}
	for _, run := range runs {
		held[run.RunId] = true
	}
	if len(held) != 2 || !held[keeper.Run().Id()] || !held[child.Run().Id()] {
		t.Fatalf("the stopped host left %d runs registered, not its two open ones", len(held))
	}

	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: harnessAgentTestSpecs(), TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 2 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	for _, agent := range reopened {
		agent.Close()
	}
	if runs, err := openRuns.List(); err != nil || len(runs) != 0 {
		t.Fatalf("%d runs stayed registered after their person closed them: %v", len(runs), err)
	}
}

// A run cut off by its host's stop, or by a crash that closed nothing, is taken up again with the files it had. Once its
// person closes it they are removed, as the files of a run closed before the stop are.
func TestHarnessRunReopenedWithItsFiles(t *testing.T) {
	for _, crashed := range []bool{false, true} {
		openRuns := newHarnessTestOpenRuns()
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
		keeper := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
		closed := world.agent(t, &HarnessAgentSpec{Name: "closed"})
		folders := map[string]string{}
		for _, agent := range []HarnessAgent{keeper, closed} {
			workspace := agent.(*harnessAgent).workspace
			folders[agent.Name()] = workspace.HostPath()
			if _, err := workspace.WriteFile("work/draft.md", []byte("the draft of "+agent.Name())); err != nil {
				t.Fatal(err)
			}
		}
		closed.Close()
		if _, err := os.Stat(folders["closed"]); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("crashed %v: the closed run's files stand: %v", crashed, err)
		}
		if !crashed {
			world.harness.Close()
		}
		// two restarts, the first host cut off again before the run went on
		for range 2 {
			restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
				Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
				WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(restarted.Close)
			reopened, err := restarted.Reopen(t.Context())
			if err != nil || len(reopened) != 1 {
				t.Fatalf("crashed %v: reopened %d: %v", crashed, len(reopened), err)
			}
			again := reopened[0].(*harnessAgent)
			if again.workspace.HostPath() != folders["keeper"] {
				t.Fatalf("crashed %v: the run went on in %s, not where its files are", crashed, again.workspace.HostPath())
			}
			if draft, _, err := again.workspace.ReadFile("work/draft.md", 1024); err != nil || string(draft) != "the draft of keeper" {
				t.Fatalf("crashed %v: the draft: %q, %v", crashed, draft, err)
			}
			if !crashed {
				restarted.Close()
				continue
			}
			again.Close()
			if _, err := os.Stat(folders["keeper"]); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the files stand after their person closed the run: %v", err)
			}
			break
		}
	}
}

// A run whose folder is gone goes on in a fresh one, which the registry then names, so the files it makes there are
// found at the next restart.
func TestHarnessRunReopenedWithoutItsFolder(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
	keeper := world.agent(t, &HarnessAgentSpec{Name: "keeper"}).(*harnessAgent)
	if err := os.RemoveAll(keeper.workspace.HostPath()); err != nil {
		t.Fatal(err)
	}
	parent, folder := t.TempDir(), ""
	for restart := range 2 {
		restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
			Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
			WorkspaceParent: parent, OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		reopened, err := restarted.Reopen(t.Context())
		if err != nil || len(reopened) != 1 {
			t.Fatalf("restart %d: reopened %d: %v", restart, len(reopened), err)
		}
		workspace := reopened[0].(*harnessAgent).workspace
		if restart == 0 {
			folder = workspace.HostPath()
			if _, err := workspace.WriteFile("after.md", []byte("made after the restart")); err != nil {
				t.Fatal(err)
			}
		} else if made, _, err := workspace.ReadFile("after.md", 1024); err != nil || string(made) != "made after the restart" || workspace.HostPath() != folder {
			t.Fatalf("what the run made after its first restart: %q, %v", made, err)
		}
		if runs, err := openRuns.List(); err != nil || len(runs) != 1 || runs[0].Workspace != folder {
			t.Fatalf("restart %d: the registry does not name the run's folder: %v", restart, err)
		}
		restarted.Close()
	}
}

// A daemon that stops with a run open takes it up at its restart: the same agent and run, its session tree restored,
// its next call carrying the conversation before the restart, the run's downtime counted as its gap; a closed run is
// not reopened.
func TestHarnessRunReopenedAfterDaemonRestart(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
	world.harness.runReader = &harnessTestRunReader{journal: world.journal}
	agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
	closed := world.agent(t, &HarnessAgentSpec{Name: "closed"})
	closed.Close()
	router.script(harnessTextCall("the answer before the restart"))
	if err := agent.Prompt(context.Background(), "the question before the restart", nil); err != nil {
		t.Fatal(err)
	}
	<-router.called
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runs, _ := openRuns.List(); len(runs) != 1 || runs[0].RunId != agent.Run().Id() {
		t.Fatalf("the registry holds %d runs", len(runs))
	}

	// the restart: a new Harness on the same run files, registry and record
	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(context.Background())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	again := reopened[0]
	if again.Id() != agent.Id() || again.Run().Id() != agent.Run().Id() || again.Name() != "keeper" {
		t.Fatalf("the reopened agent: %s %s %s", again.Id(), again.Run().Id(), again.Name())
	}
	if file, err := world.runs.Get(agent.Run().Id()); err != nil || !slices.Contains(file.Gaps, RecordCoverageGapDowntime) {
		t.Fatalf("the reopened run's gaps: %v, %v", file, err)
	}
	router.script(harnessTextCall("after"))
	if err := again.Prompt(context.Background(), "the question after the restart", nil); err != nil {
		t.Fatal(err)
	}
	request := <-router.called
	texts := []string{}
	for _, message := range request.Messages {
		texts = append(texts, message.Text())
	}
	joined := strings.Join(texts, "\n")
	if !strings.Contains(joined, "the question before the restart") || !strings.Contains(joined, "the answer before the restart") ||
		!strings.HasSuffix(joined, "the question after the restart") {
		t.Fatalf("the reopened run's call: %q", joined)
	}
	if err := again.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// a second reopen takes nothing it holds open already
	if more, err := restarted.Reopen(context.Background()); err != nil || len(more) != 0 {
		t.Fatalf("a second reopen: %d, %v", len(more), err)
	}
}
