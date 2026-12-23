//go:build !ios_extension && !sidecar_http

// The record on its network's log (DESIGN-COMPUTE §53.2): MANY-1's counted syncs, and MANY-2's power cut and fault at
// every step of a run's journal, each held to what its caller was told. External, as record_writer_test.go.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One device's record and session journal on a disk whose power can be cut.
type testManyWorld struct {
	*testSessionJournalWorld
	disk *sidecar.DiskForTest
}

func newTestManyWorld(t *testing.T) *testManyWorld {
	t.Helper()
	world := newTestRecordWorld(t)
	self := &testManyWorld{
		testSessionJournalWorld: &testSessionJournalWorld{t: t, world: world, device: world.device(true), ingest: sidecar.DefaultSidecarSettings().Ingest},
	}
	self.start(sidecar.NewDiskForTest(t))
	return self
}

// The process's next life, on disk. What it spooled was on the same disk, so a new spool stands for none.
func (self *testManyWorld) start(disk *sidecar.DiskForTest) {
	self.t.Helper()
	self.disk = disk
	self.device.store, self.store = disk.Store("record"), disk.Store("session")
	self.open(nil)
}

// One tool call of run: its result's node, its state and its tool_call as one append.
func (self *testManyWorld) toolCall(run *sidecar.SessionRun, call int) (*sidecar.SessionJournaled, error) {
	return self.toolCallWith(self.t.Context(), run, call)
}

// toolCall under ctx.
func (self *testManyWorld) toolCallWith(ctx context.Context, run *sidecar.SessionRun, call int) (*sidecar.SessionJournaled, error) {
	key, parentKey := fmt.Sprintf("call %d", call), ""
	if 0 < call {
		parentKey = fmt.Sprintf("call %d", call-1)
	}
	node := testSessionToolResult(key, parentKey, "read", fmt.Sprintf("the synthetic result %d of %s", call, run.RunId), "", nil)
	if parentKey == "" {
		node.Item = bytes.Replace(node.Item, []byte(`"parentId":""`), []byte(`"parentId":null`), 1)
	}
	journaled, err := self.journal.JournalWith(ctx, run, func() *sidecar.RecordDraft {
		return &sidecar.RecordDraft{
			Kind: sidecar.RecordKindToolCall, Source: sidecar.RecordSourceObserved, RunId: &run.RunId, AgentId: run.AgentId,
			Body: &protocol.ToolCallBody{ToolName: "read", ToolUseId: key},
		}
	}, node)
	if err != nil {
		return nil, err
	}
	return journaled[0], nil
}

// Checks the vault against what the callers were told of each run: every node of theirs is there, the nodes there are
// the run's first ones in order, and each has its one tool_call. The reader verifies every chain (stored).
func (self *testManyWorld) check(name string, runs []*sidecar.SessionRun, told map[sidecar.Id][]*sidecar.SessionJournaled) {
	self.t.Helper()
	runKeys, callCounts := self.checkTold(name, runs, told)
	for i, run := range runs {
		if runKeys[run.RunId] != callCounts[run.RunId] {
			self.t.Errorf("%s: run %d has %d nodes and %d tool_calls", name, i, runKeys[run.RunId], callCounts[run.RunId])
		}
	}
}

// Checks all of that but that each node has its tool_call, answering each run's nodes and tool_calls.
func (self *testManyWorld) checkTold(name string, runs []*sidecar.SessionRun, told map[sidecar.Id][]*sidecar.SessionJournaled) (map[sidecar.Id]int, map[sidecar.Id]int) {
	self.t.Helper()
	nodes, _, entries := self.stored()
	runKeys, callCounts := map[sidecar.Id]int{}, map[sidecar.Id]int{}
	parents := map[sidecar.Id]sidecar.Id{}
	for _, entry := range entries {
		runId, err := sidecar.IdFromBytes(entry.Header.Header.GetRunId())
		if err != nil {
			continue
		}
		switch entry.Kind() {
		case sidecar.RecordKindSessionEntry:
			runKeys[runId] += 1
		case sidecar.RecordKindToolCall:
			callCounts[runId] += 1
		}
	}
	for nodeId, node := range nodes {
		if len(node.GetParentNodeId()) != 0 {
			parents[nodeId] = sidecar.Id(node.GetParentNodeId())
		}
	}
	for _, parentId := range parents {
		if nodes[parentId] == nil {
			self.t.Errorf("%s: a node is there without its parent", name)
		}
	}
	for i, run := range runs {
		if count := len(told[run.RunId]); runKeys[run.RunId] < count {
			self.t.Errorf("%s: run %d has %d nodes, its caller was told of %d", name, i, runKeys[run.RunId], count)
		}
		for _, journaled := range told[run.RunId] {
			if nodes[journaled.NodeId] == nil {
				self.t.Errorf("%s: node %q of run %d is gone, its caller told it is durable", name, journaled.Key, i)
			}
		}
	}
	return runKeys, callCounts
}

// MANY-1: two hundred agents each record twenty tool calls at once. Every entry is there in order, and the syncs a
// caller waits for are under a tenth of the 24,000 the same calls made where each write synced its own file: six a call,
// the file and the directory of its node's entry, of its state and of its tool_call's entry. A sync here takes as long
// as every agent not yet waiting takes to append, as a medium slower than its callers does; an append under a lock held
// through a sync would never come, and the test would hang. So the log's checkpoint, which ends a segment with appends
// held back, comes after the calls: it syncs each file they left once, with no caller waiting.
func TestRecordManyAgentsShareSyncs(t *testing.T) {
	const agentCount, callCount, priorSyncCount = 200, 20, 24000
	world := newTestManyWorld(t)
	world.disk.CheckpointPast(math.MaxInt64)
	// the process's first append marks the directory as one with a log, once
	if _, err := world.toolCall(testSessionRun(), 0); err != nil {
		t.Fatal(err)
	}
	runs := []*sidecar.SessionRun{}
	for range agentCount {
		runs = append(runs, testSessionRun())
	}
	var ended, active atomic.Int64
	active.Store(agentCount)
	wake := sync.NewCond(&sync.Mutex{})
	appendsBefore := world.disk.Appends()
	look := func() {
		wake.L.Lock()
		defer wake.L.Unlock()
		wake.Broadcast()
	}
	world.disk.OnAppendSync(func() {
		wake.L.Lock()
		defer wake.L.Unlock()
		for int64(world.disk.Appends()-appendsBefore) < ended.Load()+active.Load() {
			wake.Wait()
		}
	}, look)
	logBefore, otherBefore := world.disk.Syncs()

	toldLock := sync.Mutex{}
	told := map[sidecar.Id][]*sidecar.SessionJournaled{}
	var agents sync.WaitGroup
	for _, run := range runs {
		agents.Go(func() {
			defer func() {
				active.Add(-1)
				look()
			}()
			for call := range callCount {
				journaled, err := world.toolCall(run, call)
				if err != nil {
					t.Error(err)
					return
				}
				ended.Add(1)
				toldLock.Lock()
				told[run.RunId] = append(told[run.RunId], journaled)
				toldLock.Unlock()
			}
		})
	}
	agents.Wait()
	logAfter, otherAfter := world.disk.Syncs()
	if otherAfter != otherBefore {
		t.Errorf("%d syncs of files with callers waiting", otherAfter-otherBefore)
	}
	if err := world.disk.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	logCut, otherCut := world.disk.Syncs()
	waited, background := logAfter-logBefore, logCut-logAfter+otherCut-otherAfter
	t.Logf("%d agents, %d tool calls: %d syncs a caller waited for, %d of the checkpoint after", agentCount, agentCount*callCount, waited, background)
	if priorSyncCount/10 <= waited {
		t.Errorf("%d syncs a caller waits for, want under a tenth of %d", waited, priorSyncCount)
	}
	// each file that is still there once, however often it was written
	if surviving := 3 * agentCount * callCount; surviving+surviving/10 < background {
		t.Errorf("%d syncs behind the callers for at most %d files", background, surviving)
	}

	world.start(world.disk.Cut(sidecar.DiskCutsForTest[0]))
	world.check("after the cut", runs, told)
	for i, run := range runs {
		if len(told[run.RunId]) != callCount {
			t.Errorf("run %d: %d tool calls recorded", i, len(told[run.RunId]))
		}
	}
}

// A tool call as the Harness records one: its result's node, state and tool_call in one append and one sync, which its run
// waits for, and in the run's order, after an entry its queue still holds.
func TestRecordHarnessToolCallIsOneSync(t *testing.T) {
	world := newTestManyWorld(t)
	world.disk.CheckpointPast(math.MaxInt64)
	harness, run := sidecar.NewHarnessRecordForTest(t, world.record, world.journal), testSessionRun()
	// the process's first append marks the directory as one with a log, once
	if err := harness.ToolResult(run, "a", "", "the first synthetic result"); err != nil {
		t.Fatal(err)
	}
	logBefore, otherBefore := world.disk.Syncs()
	if err := harness.ToolResult(run, "b", "a", "the second synthetic result"); err != nil {
		t.Fatal(err)
	}
	if err := harness.Wait(run); err != nil {
		t.Fatal(err)
	}
	if logAfter, otherAfter := world.disk.Syncs(); logAfter-logBefore != 1 || otherAfter != otherBefore {
		t.Errorf("a tool call made %d syncs of the log and %d of files", logAfter-logBefore, otherAfter-otherBefore)
	}

	release := make(chan struct{})
	harness.Queue(run, &sidecar.RecordDraft{Kind: sidecar.RecordKindToolCall,
		Body: &protocol.ToolCallBody{ToolName: "read", ToolUseId: "queued before"}}, release)
	appended := world.disk.Appends()
	recorded := make(chan error, 1)
	go func() { recorded <- harness.ToolResult(run, "c", "b", "the third synthetic result") }()
	for !harness.Waited(run) {
		runtime.Gosched()
	}
	if count := world.disk.Appends(); count != appended {
		t.Errorf("%d appends before the entry queued first", count-appended)
	}
	close(release)
	if err := <-recorded; err != nil {
		t.Fatal(err)
	}
	first, last := harness.Seqs(run)

	world.start(world.disk.Cut(sidecar.DiskCutsForTest[0]))
	_, _, entries := world.stored()
	order := []string{}
	var result *sidecar.RecordReadEntry
	for _, entry := range entries {
		if entry.Kind() == sidecar.RecordKindSessionEntry {
			result = entry
			order = append(order, "result")
			continue
		}
		body := &protocol.ToolCallBody{}
		if err := proto.Unmarshal(entry.BodyBytes(), body); err != nil {
			t.Fatal(err)
		}
		order = append(order, body.GetToolUseId())
		content := entry.Header.Header.GetContent()
		if body.GetToolUseId() == "queued before" {
			if first >= entry.Header.Header.GetSeq() || last <= entry.Header.Header.GetSeq() {
				t.Errorf("the run's entries go from %d to %d around %d", first, last, entry.Header.Header.GetSeq())
			}
			continue
		}
		if len(content) != 1 || !bytes.Equal(content[0].GetObjectId(), result.EntryId.Bytes()) {
			t.Errorf("%s names %d entries, not its result's", body.GetToolUseId(), len(content))
		}
	}
	if want := []string{"result", "call-a", "result", "call-b", "queued before", "result", "call-c"}; !slices.Equal(order, want) {
		t.Errorf("recorded in the order %q", order)
	}
}

// Agents at work while the log checkpoints itself over and over: none waits for good, and all they were told is there in
// order after a cut.
func TestRecordManyAgentsGoOnThroughCheckpoints(t *testing.T) {
	const agentCount, callCount = 20, 10
	world := newTestManyWorld(t)
	world.disk.CheckpointPast(64 * 1024)
	runs := []*sidecar.SessionRun{}
	for range agentCount {
		runs = append(runs, testSessionRun())
	}
	_, before := world.disk.Syncs()
	toldLock := sync.Mutex{}
	told := map[sidecar.Id][]*sidecar.SessionJournaled{}
	var agents sync.WaitGroup
	for _, run := range runs {
		agents.Go(func() {
			for call := range callCount {
				journaled, err := world.toolCall(run, call)
				if err != nil {
					t.Error(err)
					return
				}
				toldLock.Lock()
				told[run.RunId] = append(told[run.RunId], journaled)
				toldLock.Unlock()
			}
		})
	}
	agents.Wait()
	// the last one begun may still be under way, and this one waits for it
	if err := world.disk.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if _, after := world.disk.Syncs(); after == before {
		t.Error("the log made no checkpoint")
	}
	world.start(world.disk.Cut(sidecar.DiskCutsForTest[0]))
	world.check("after the cut", runs, told)
}

// The steps of the workload below.
const recordManyTestCallCount = 3

// Two runs' tool calls in turn, a checkpoint between, until one fails.
func (self *testManyWorld) work(runs []*sidecar.SessionRun, goesOn bool) map[sidecar.Id][]*sidecar.SessionJournaled {
	told := map[sidecar.Id][]*sidecar.SessionJournaled{}
	for call := range recordManyTestCallCount {
		for i, run := range runs {
			journaled, err := self.toolCall(run, call)
			if err == nil {
				told[run.RunId] = append(told[run.RunId], journaled)
			} else if goesOn {
				// the caller asks again, as a harness does, once
				if journaled, err = self.toolCall(run, call); err != nil {
					self.t.Fatalf("a call after one fault: %v", err)
				}
				told[run.RunId] = append(told[run.RunId], journaled)
			} else {
				return told
			}
			if call == 1 && i == 0 {
				if err := self.disk.Checkpoint(); err != nil && !goesOn {
					return told
				}
			}
		}
	}
	return told
}

// The steps one whole run of the workload makes.
func recordManyTestSteps(t *testing.T) int {
	t.Helper()
	world := newTestManyWorld(t)
	before := world.disk.Steps()
	world.work([]*sidecar.SessionRun{testSessionRun(), testSessionRun()}, false)
	return world.disk.Steps() - before
}

// MANY-2: the power cut at every step of the runs' appends, syncs and checkpoint. After the restart everything a
// caller was told is durable is there, each node with its tool_call, every chain verifies, and the runs go on.
func TestRecordManySurviveACutAtEveryStep(t *testing.T) {
	steps := recordManyTestSteps(t)
	if steps < 20 {
		t.Fatalf("the workload makes %d steps", steps)
	}
	for dieAt := 1; dieAt <= steps; dieAt += 1 {
		for i, cut := range sidecar.DiskCutsForTest {
			if i != 0 && i != 1+dieAt%(len(sidecar.DiskCutsForTest)-1) {
				// what no sync covered is gone, and one other end a step
				continue
			}
			name := fmt.Sprintf("died at step %d of %d, cut %d", dieAt, steps, cut)
			world := newTestManyWorld(t)
			runs := []*sidecar.SessionRun{testSessionRun(), testSessionRun()}
			world.disk.DieAfter(dieAt)
			told := world.work(runs, false)
			world.device.spool = newTestRecordSpool()
			world.start(world.disk.Cut(cut))
			world.check(name, runs, told)
			for _, run := range runs {
				// each run goes on from the node it stands at
				next := len(told[run.RunId])
				if _, _, ok := world.journal.Node(run.RunId, fmt.Sprintf("call %d", next)); ok {
					next += 1
				}
				journaled, err := world.toolCall(run, next)
				if err != nil {
					t.Fatalf("%s: the run does not go on: %v", name, err)
				}
				told[run.RunId] = append(told[run.RunId], journaled)
			}
			world.check(name+", then on", runs, told)
			if t.Failed() {
				return
			}
		}
	}
}

// What a release of before the log left, whole or killed at any step of the same work, opens with no step of anyone's:
// the captures it had begun are finished, everything its callers were told of is there, and the runs go on in the log.
func TestRecordManyGoOnFromAReleaseWithoutALog(t *testing.T) {
	start := func() *testManyWorld {
		world := newTestManyWorld(t)
		world.start(sidecar.NewDiskWithoutLogForTest(t))
		return world
	}
	runs := []*sidecar.SessionRun{testSessionRun(), testSessionRun()}
	whole := start()
	before := whole.disk.Steps()
	whole.work(runs, false)
	steps := whole.disk.Steps() - before
	if log, _ := whole.disk.Syncs(); log != 0 {
		t.Fatalf("the release of before made %d syncs of a log", log)
	}
	for dieAt := 1; dieAt <= steps+1; dieAt += 1 {
		name := fmt.Sprintf("the release of before died at step %d of %d", dieAt, steps)
		world := start()
		runs := []*sidecar.SessionRun{testSessionRun(), testSessionRun()}
		world.disk.DieAfter(dieAt)
		told := world.work(runs, false)
		world.device.spool = newTestRecordSpool()
		world.start(world.disk.Cut(sidecar.DiskCutsForTest[0]))
		// it wrote a node, its state and its tool_call apart, so a kill may leave the first alone
		world.checkTold(name, runs, told)
		for _, run := range runs {
			next := len(told[run.RunId])
			for {
				if _, _, ok := world.journal.Node(run.RunId, fmt.Sprintf("call %d", next)); !ok {
					break
				}
				next += 1
			}
			if _, err := world.toolCall(run, next); err != nil {
				t.Fatalf("%s: the run does not go on: %v", name, err)
			}
		}
		if log, _ := world.disk.Syncs(); log == 0 {
			t.Errorf("%s: the runs went on without a log", name)
		}
		if t.Failed() {
			return
		}
	}
}

// One failed write, sync or rename at each step, the machine still on: the failure reaches a caller or costs nothing,
// the call asked again takes, and nothing told durable is lost to it, then or after a cut.
func TestRecordManyGoOnAfterAFaultAtEveryStep(t *testing.T) {
	steps := recordManyTestSteps(t)
	for faultAt := 1; faultAt <= steps; faultAt += 1 {
		for _, appliesFirst := range []bool{false, true} {
			name := fmt.Sprintf("a fault at step %d of %d, applied %t", faultAt, steps, appliesFirst)
			world := newTestManyWorld(t)
			runs := []*sidecar.SessionRun{testSessionRun(), testSessionRun()}
			world.disk.FaultAfter(faultAt, appliesFirst)
			told := world.work(runs, true)
			world.start(world.disk.Cut(sidecar.DiskCutsForTest[0]))
			world.check(name, runs, told)
			if t.Failed() {
				return
			}
		}
	}
}

// A disk that fails every sync gives each of many agents its error, however many write at once, and none goes round for
// ever. Once the disk syncs again each call takes, once.
func TestRecordManyEndOnADiskThatFailsEverySync(t *testing.T) {
	const agentCount = 32
	world := newTestManyWorld(t)
	// the process's first append marks the directory as one with a log, once
	if _, err := world.toolCall(testSessionRun(), 0); err != nil {
		t.Fatal(err)
	}
	runs := []*sidecar.SessionRun{}
	for range agentCount {
		runs = append(runs, testSessionRun())
	}
	told := map[sidecar.Id][]*sidecar.SessionJournaled{}
	callAll := func() []error {
		errs := make([]error, agentCount)
		journaled := make([]*sidecar.SessionJournaled, agentCount)
		var calls sync.WaitGroup
		for i, run := range runs {
			calls.Go(func() { journaled[i], errs[i] = world.toolCall(run, 0) })
		}
		calls.Wait()
		for i, run := range runs {
			if errs[i] == nil {
				told[run.RunId] = append(told[run.RunId], journaled[i])
			}
		}
		return errs
	}
	world.disk.FailSyncs(1)
	for i, err := range callAll() {
		if !errors.Is(err, sidecar.ErrSidecarStoreFailed) || errors.Is(err, sidecar.ErrSidecarStoreBatchStale) {
			t.Errorf("agent %d on a disk that syncs nothing: %v", i, err)
		}
	}
	world.disk.FailSyncs(0)
	for i, err := range callAll() {
		if err != nil {
			t.Errorf("agent %d once the disk syncs: %v", i, err)
		}
	}
	world.start(world.disk.Cut(sidecar.DiskCutsForTest[0]))
	world.check("after the failures", runs, told)
}

// A context that counts how often it is asked whether it ended: a journal call of one node asks before each round, and
// again at the node.
type roundCountContext struct {
	context.Context
	askedCount atomic.Int64
}

func (self *roundCountContext) Err() error {
	self.askedCount.Add(1)
	return self.Context.Err()
}

func (self *roundCountContext) rounds() int {
	return int(self.askedCount.Load()+1) / 2
}

// Two hundred agents record at once on a disk that fails one sync in ten, whose syncs take no time or some: each call
// takes, asked again where its own syncs failed twice, and every entry told is there once. Logs how many rounds a call
// needed with no limit in its way, which LogAppendRounds is set by.
func TestRecordManyAgentsWhileSyncsFail(t *testing.T) {
	const agentCount, callCount, faultInterval = 200, 5, 10
	for _, yieldCount := range []int{0, 1000} {
		world := newTestManyWorld(t)
		limit := world.disk.AppendRounds()
		world.disk.SetAppendRounds(math.MaxInt32)
		world.disk.CheckpointPast(math.MaxInt64)
		// the process's first append marks the directory as one with a log, once
		if _, err := world.toolCall(testSessionRun(), 0); err != nil {
			t.Fatal(err)
		}
		runs := []*sidecar.SessionRun{}
		for range agentCount {
			runs = append(runs, testSessionRun())
		}
		world.disk.OnAppendSync(func() {
			for range yieldCount {
				runtime.Gosched()
			}
		}, nil)
		world.disk.FailSyncs(faultInterval)
		resultLock := sync.Mutex{}
		told := map[sidecar.Id][]*sidecar.SessionJournaled{}
		roundCounts := map[int]int{}
		failedCount := 0
		var agents sync.WaitGroup
		for _, run := range runs {
			agents.Go(func() {
				for call := 0; call < callCount; {
					ctx := &roundCountContext{Context: t.Context()}
					journaled, err := world.toolCallWith(ctx, run, call)
					func() {
						resultLock.Lock()
						defer resultLock.Unlock()
						roundCounts[ctx.rounds()] += 1
						if err != nil {
							failedCount += 1
							return
						}
						told[run.RunId] = append(told[run.RunId], journaled)
					}()
					if err == nil {
						call += 1
					} else if !errors.Is(err, sidecar.ErrSidecarStoreFailed) {
						t.Errorf("a call on a disk that fails some syncs: %v", err)
						return
					}
				}
			})
		}
		agents.Wait()
		world.disk.FailSyncs(0)
		world.disk.OnAppendSync(nil, nil)
		most, pastLimitCount := 0, 0
		for rounds, count := range roundCounts {
			most = max(most, rounds)
			if limit < rounds {
				pastLimitCount += count
			}
		}
		t.Logf("a sync of %d yields: at most %d rounds a call, %d calls past the limit of %d, %d failed; calls by rounds %v",
			yieldCount, most, pastLimitCount, limit, failedCount, roundCounts)

		world.start(world.disk.Cut(sidecar.DiskCutsForTest[0]))
		world.check(fmt.Sprintf("after syncs of %d yields failed", yieldCount), runs, told)
		for i, run := range runs {
			if len(told[run.RunId]) != callCount {
				t.Errorf("run %d: %d tool calls recorded", i, len(told[run.RunId]))
			}
		}
	}
}
