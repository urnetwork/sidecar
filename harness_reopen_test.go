//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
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

// The same registry with each run's folder named in its record, as the product's has it: a run that left its folder empty
// hears nothing of it when it is taken up again.
type testFolderOpenRuns struct {
	*harnessTestOpenRuns
}

// Names the folder in the run's record.
func (self *testFolderOpenRuns) workspaceUpdate(runId Id, name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[runId]
	if run == nil {
		return fs.ErrNotExist
	}
	run.Workspace = name
	return nil
}

// Every folder that a run's record names.
func (self *testFolderOpenRuns) workspaceNames() (map[string]bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := map[string]bool{}
	for _, run := range self.runs {
		names[run.Workspace] = true
	}
	return names, nil
}

// The record a reopen reads a run back from: the test journal's nodes of the run, in the order they were journaled.
type harnessTestRunReader struct {
	journal *harnessTestJournal
	// how often readAfter answered
	followCount atomic.Int64
}

// A node's place in the journal stands for its writer's seq.
func (self *harnessTestRunReader) readAfter(ctx context.Context, runId Id, after uint64, take func(node *HarnessJournalNode)) (uint64, error) {
	defer self.followCount.Add(1)
	nodes := []*HarnessJournalNode{}
	func() {
		self.journal.stateLock.Lock()
		defer self.journal.stateLock.Unlock()
		for i, id := range self.journal.order {
			if node, ok := self.journal.runNodes[runId][id]; ok && after < uint64(i+1) {
				nodes, after = append(nodes, node), uint64(i+1)
			}
		}
	}()
	for _, node := range nodes {
		take(node)
	}
	return after, nil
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
		starts := newTestHarnessStarts(t)
		world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, starts.args())
		starts.first(world)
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
		if crashed {
			starts.kill(world.harness)
		} else {
			world.harness.Close()
		}
		// two restarts, the first host cut off again before the run went on
		for range 2 {
			restarted, reopened, err := starts.next()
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
	starts := newTestHarnessStarts(t)
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, starts.args())
	starts.first(world)
	keeper := world.agent(t, &HarnessAgentSpec{Name: "keeper"}).(*harnessAgent)
	starts.kill(world.harness)
	if err := os.RemoveAll(keeper.workspace.HostPath()); err != nil {
		t.Fatal(err)
	}
	folder := ""
	for restart := range 2 {
		restarted, reopened, err := starts.next()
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
		if named := starts.registered(); len(named) != 1 || named[keeper.Run().Id()] != filepath.Base(folder) {
			t.Fatalf("restart %d: the registry does not name the run's folder: %v", restart, named)
		}
		restarted.Close()
	}
}

// A daemon that stops with a run open takes it up at its restart: the same agent and run, its session tree restored,
// its next call carrying the conversation before the restart and a note that its folder is gone, the run's downtime
// counted as its gap; a closed run is not reopened.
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
		!strings.HasSuffix(joined, "the question after the restart\n"+harnessWorkspaceGoneNote) {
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

// A record that answers a read with err while there is one.
type harnessTestAnswerlessRunReader struct {
	*harnessTestRunReader
	// the one run it has no answer for, zero for every run
	only      Id
	err       atomic.Pointer[error]
	readCount atomic.Int64
}

// The run's nodes, or err.
func (self *harnessTestAnswerlessRunReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	self.readCount.Add(1)
	if err := self.err.Load(); err != nil && (self.only == (Id{}) || self.only == runId) {
		return nil, *err
	}
	return self.harnessTestRunReader.Nodes(ctx, runId)
}

// A daemon that starts before the network is there, or while the store's holder is away, has no answer to the read of its open
// runs: it asks again by itself until it has one, and the run is the same (DESIGN-COMPUTE 7.10, R-HARN-13). A refusal is an
// answer, so that run waits for the next start.
func TestHarnessRunReopenedOnceItsRecordAnswers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	for _, test := range []struct {
		name    string
		err     error
		isLater bool
	}{
		{name: "the holder is away", err: &EvsHolderOfflineError{}, isLater: true},
		{name: "no network", err: fmt.Errorf("evs read: %w", storeTransportFailure{error: errTestNoRoute}), isLater: true},
		{name: "overtaken by the vault's other writers", err: ErrEvsReadStale, isLater: true},
		{name: "refused", err: &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}},
	} {
		openRuns := newHarnessTestOpenRuns()
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: openRuns})
		before := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
		record := &harnessTestAnswerlessRunReader{harnessTestRunReader: &harnessTestRunReader{journal: world.journal}}
		record.err.Store(&test.err)
		clock := newHarnessTestClock()
		restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
			Clock: clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
			WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: record})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		if opened, err := restarted.Reopen(ctx); len(opened) != 0 || !errors.Is(err, test.err) || !errors.Is(err, ErrHarnessReopenUnread) {
			t.Fatalf("%s: a run that doesn't read back was reopened: %d, %v", test.name, len(opened), err)
		}
		if runs, err := openRuns.List(); err != nil || len(runs) != 1 {
			t.Fatalf("%s: the registry holds %d runs, %v", test.name, len(runs), err)
		}
		if !test.isLater {
			followed := make(chan struct{})
			go func() {
				defer close(followed)
				restarted.followers.Wait()
			}()
			select {
			case <-followed:
			case <-ctx.Done():
				t.Fatalf("%s: a refused read is asked again", test.name)
			}
			continue
		}
		ask := restarted.settings.SessionClaimAskAgainAfter
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(ask))
		clock.Advance(ask)
		// no answer yet, so it waits for the next pass
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(ask))
		if count := record.readCount.Load(); count != 2 || len(restarted.Agents()) != 0 {
			t.Fatalf("%s: %d reads without an answer opened %d agents", test.name, count, len(restarted.Agents()))
		}
		record.err.Store(nil)
		clock.Advance(ask)
		awaitTestState(t, "the run is open", func() bool { return len(restarted.Agents()) == 1 })
		if again := restarted.Agents()[0]; again.Id() != before.Id() || again.Run().Id() != before.Run().Id() {
			t.Fatalf("%s: the reopened agent is another: %s %s", test.name, again.Id(), again.Run().Id())
		}
	}
}

// A launched child whose own run reads back waits for its parent's, which has no answer yet: open before it, the child stayed
// without a parent, and what it spent counted against no budget of the parent's.
func TestHarnessChildReopenedAfterItsParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	openRuns := newHarnessTestOpenRuns()
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), &HarnessArgs{OpenRuns: openRuns})
	keeper := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
	child, err := world.harness.Launch(ctx, keeper.Id(), &HarnessLaunchSpec{Name: "keeper-child", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	world.harness.Close()

	away := error(&EvsHolderOfflineError{})
	record := &harnessTestAnswerlessRunReader{harnessTestRunReader: &harnessTestRunReader{journal: world.journal}, only: keeper.Run().Id()}
	record.err.Store(&away)
	clock := newHarnessTestClock()
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: clock, Tools: harnessAgentTestSpecs(), TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: record})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	if opened, err := restarted.Reopen(ctx); len(opened) != 0 || !errors.Is(err, away) {
		t.Fatalf("%d runs were reopened while the parent's has no answer: %v", len(opened), err)
	}
	ask := restarted.settings.SessionClaimAskAgainAfter
	waiting := func(want int) bool {
		clock.stateLock.Lock()
		defer clock.stateLock.Unlock()
		at, count := clock.now.Add(ask), 0
		for _, timer := range clock.timers {
			if timer.at.Equal(at) {
				count += 1
			}
		}
		return want <= count
	}
	// no answer yet, so both wait for the next pass
	awaitTestState(t, "both runs wait", func() bool { return waiting(2) })
	clock.Advance(ask)
	awaitTestState(t, "both runs wait again", func() bool { return waiting(2) })
	if count := len(restarted.Agents()); count != 0 {
		t.Fatalf("%d agents are open while the parent's run has no answer", count)
	}
	record.err.Store(nil)
	clock.Advance(ask)
	awaitTestState(t, "the parent is open", func() bool {
		_, open := restarted.agentOf(keeper.Id())
		return open
	})
	childOpen := func() bool {
		_, open := restarted.agentOf(child.Id())
		return open
	}
	// asked before the parent was open, the child waits for one pass more
	awaitTestState(t, "the child is open or waits", func() bool { return childOpen() || waiting(1) })
	if !childOpen() {
		clock.Advance(ask)
	}
	awaitTestState(t, "the child is open", childOpen)
	parent, _ := restarted.agentOf(keeper.Id())
	if again, _ := restarted.agentOf(child.Id()); again.parent != parent {
		t.Fatal("the reopened child has another parent than the reopened agent that launched it")
	}
}

// A Harness that stops closes no run: what somebody closed is over, and every other run stays registered with its
// workspace, comes back at the next start and waits there, nothing called for it. One that a schedule runs ends with
// the stop, and on a device that left the network nothing stays.
func TestHarnessStopLeavesItsRunsOpen(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	left := false
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns, Left: func() bool { return left }})
	world.harness.runReader = &harnessTestRunReader{journal: world.journal}
	keeper := world.agent(t, &HarnessAgentSpec{Name: "keeper"}).(*harnessAgent)
	closed := world.agent(t, &HarnessAgentSpec{Name: "closed"}).(*harnessAgent)
	// Before the first prompt: a run that has just gone idle still reads its schedule.
	keeper.run.schedule = &programScheduledRun{}
	if outcome := keeper.closeOutcome(true); outcome != harnessRunEnds {
		t.Errorf("a scheduled run comes to %d at a stop", outcome)
	}
	keeper.run.schedule = nil
	router.script(harnessTextCall("begun"))
	if err := keeper.Prompt(context.Background(), "begin", nil); err != nil {
		t.Fatal(err)
	}
	if err := keeper.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := keeper.workspace.WriteFile("draft.txt", []byte("unsaved")); err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if _, err := os.Stat(closed.workspace.HostPath()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a closed run's workspace stayed: %v", err)
	}

	world.harness.Close()
	if runs, _ := openRuns.List(); len(runs) != 1 || runs[0].RunId != keeper.Run().Id() {
		t.Fatalf("the registry holds %d runs after the stop", len(runs))
	}
	if content, err := os.ReadFile(filepath.Join(keeper.workspace.HostPath(), "draft.txt")); err != nil || string(content) != "unsaved" {
		t.Fatalf("an open run's workspace after the stop: %q, %v", content, err)
	}

	calls := len(router.made())
	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}, Left: func() bool { return left }})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := restarted.Reopen(context.Background())
	if err != nil || len(reopened) != 1 || reopened[0].Id() != keeper.Id() {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	if err := reopened[0].WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(router.made()) != calls {
		t.Errorf("a start made %d model calls", len(router.made())-calls)
	}

	left = true
	restarted.Close()
	if runs, _ := openRuns.List(); len(runs) != 0 {
		t.Errorf("%d runs stayed on a device that left the network", len(runs))
	}
	if _, err := os.Stat(reopened[0].(*harnessAgent).workspace.HostPath()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a workspace stayed on a device that left the network: %v", err)
	}
}

// A daemon starts where its network isn't there yet. The run opens once its record can be read, and a person who returns to it by its
// name gets it, and never a new one that knows nothing of it.
func TestHarnessRunReopensOnceItsRecordReads(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
	world.harness.runReader = &harnessTestRunReader{journal: world.journal}
	agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
	router.script(harnessTextCall("the answer before the restart"))
	if err := agent.Prompt(context.Background(), "the question before the restart", nil); err != nil {
		t.Fatal(err)
	}
	<-router.called
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, byName := range []bool{false, true} {
		reader := &harnessTestAnswerlessRunReader{harnessTestRunReader: &harnessTestRunReader{journal: world.journal}}
		away := errors.New("the vault can't be reached")
		reader.err.Store(&away)
		restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
			Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
			WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: reader})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		if !byName {
			if reopened, err := restarted.Reopen(t.Context()); len(reopened) != 0 || !errors.Is(err, ErrHarnessReopenUnread) {
				t.Fatalf("away: reopened %d: %v", len(reopened), err)
			}
			reader.err.Store(nil)
			testAwaitSteps(t, "the run", world.clock, restarted.settings.SessionClaimAskAgainAfter, func() bool {
				again, open := restarted.Agent(agent.Id())
				return open && again.Run().Id() == agent.Run().Id()
			})
		} else {
			if named, err := restarted.namedOpenAgent(t.Context(), "keeper"); named != nil || !errors.Is(err, ErrHarnessReopenUnread) {
				t.Fatalf("away: %v, %v", named, err)
			}
			reader.err.Store(nil)
			if named, err := restarted.namedOpenAgent(t.Context(), "keeper"); err != nil || named == nil || named.Run().Id() != agent.Run().Id() {
				t.Fatalf("by its name: %v, %v", named, err)
			}
			if named, err := restarted.namedOpenAgent(t.Context(), "nobody"); err != nil || named != nil {
				t.Fatalf("a name that no run has: %v, %v", named, err)
			}
		}
		restarted.Close()
	}
}
