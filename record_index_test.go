//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// When a record's index files are pushed (record_index.go; DESIGN-DETAILS 15.2.9's when row; DESIGN-COMPUTE §39.10): at
// once as a run begins and as it ends, else one CardInterval after the last push, CardInterval after a start for what
// the process before left, step after step while a build stops at its bound, again after CardInterval where one failed,
// and at once for a Flush. The builds here are the test's own; record_index_world_test.go pushes real ones.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A host of record's index files over client for the external tests, on a schedule the test steps itself.
type RecordIndexTestHost struct {
	host *recordIndexHost
	// What the builds since the last step failed with.
	failures []error
}

// A host as bindRecordIndex makes one, which hears record's pushes; admits stands for the person's choices.
func NewRecordIndexTestHost(record *SidecarRecord, client *EvsClient, clock Clock, admits func() bool) (*RecordIndexTestHost, error) {
	host, err := newRecordIndexHost(&recordIndexArgs{
		record: record, client: client, auth: record.writer.auth, mayMerge: func() bool { return true },
		admits: func(logId Id, kind protocol.RepoKind) bool { return admits() }, interval: DefaultSidecarSettings().Record.CardInterval, clock: clock,
	})
	if err != nil {
		return nil, err
	}
	record.setIndexing(host)
	record.writer.setPushedHook(host.pushed)
	self := &RecordIndexTestHost{host: host}
	host.build = func(ctx context.Context, logId Id) (bool, bool, error) {
		done, more, err := host.buildStream(ctx, logId)
		if err != nil {
			self.failures = append(self.failures, err)
		}
		return done, more, err
	}
	return self, nil
}

// Finds the logs a start owes a look, as Run does first.
func (self *RecordIndexTestHost) Begin() {
	self.host.begin()
}

// Builds what is due now, and answers when the next is due and what a build failed with.
func (self *RecordIndexTestHost) Step(ctx context.Context) (time.Time, error) {
	self.failures = nil
	next := self.host.step(ctx)
	return next, errors.Join(self.failures...)
}

// What logId's ur/index covers of stream refId in writerId's own row, and the names of its newest bucket's documents.
func ReadRecordIndexTest(ctx context.Context, client *EvsClient, logId Id, refId Id, writerId Id, names ...[]byte) (uint64, []string, error) {
	repo := client.Repo(logId)
	store := newIndexEvsStore(repo, nil, true)
	indexId, err := store.refId(ctx)
	if err != nil {
		return 0, nil, err
	}
	isAdmin, err := repo.indexAdmins()
	if err != nil {
		return 0, nil, err
	}
	view, err := indexLoadView(ctx, &indexViewArgs{
		store: store, repoId: logId, refId: indexId, repoKind: protocol.RepoKind_REPO_KIND_VAULT, companion: true, isAdmin: isAdmin, settings: DefaultIndexFormatSettings(),
	})
	if err != nil {
		return 0, nil, err
	}
	root := view.writeRoot()
	_, writerRows := indexCoverageRows(root, refId)
	bucket := root.newestBucket()
	if bucket == nil {
		return writerRows[writerId], nil, nil
	}
	documents, err := view.bucketDocuments(ctx, bucket)
	if err != nil {
		return 0, nil, err
	}
	repoKey, err := client.args.Gkm.EnsureWritable(ctx, logId)
	if err != nil {
		return 0, nil, err
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		return 0, nil, err
	}
	held := []string{}
	for _, name := range names {
		key, err := indexDocKey(refKey, refId, name, 0)
		if err != nil {
			return 0, nil, err
		}
		if 0 < len(documents.of(key)) {
			held = append(held, string(name))
		}
	}
	return writerRows[writerId], held, nil
}

// The names of a run's card and of the turn a session entry of nodeId begins.
func RecordIndexTestNames(runId Id, nodeId Id) (card []byte, turn []byte) {
	return indexRunCardName(runId), indexTurnName(runId, nodeId)
}

// A host whose builds are the test's, on a clock the test moves.
type testRecordIndexSchedule struct {
	host  *recordIndexHost
	clock *testConfigClock
	logId Id
	// Each build's time, and what the next ones answer: done, more and an error, done alone past them.
	builtAt []time.Time
	answers []testRecordIndexAnswer
	// What happens while the next build runs, nil for nothing.
	meanwhile func()
}

// What one build answers: whether it is done, whether more is left, and its error.
type testRecordIndexAnswer struct {
	done bool
	more bool
	err  error
}

// The indexer's schedule on a test's clock, its passes counted and its state set by the test.
func newTestRecordIndexSchedule(t *testing.T) *testRecordIndexSchedule {
	t.Helper()
	self := &testRecordIndexSchedule{clock: newTestConfigClock(), logId: evsTestId("vault")}
	host, err := newRecordIndexHost(&recordIndexArgs{
		record: &SidecarRecord{}, client: &EvsClient{}, auth: func() RecordAuthView { return RecordAuthUnavailable{} }, interval: 5 * time.Minute,
		settings: &RecordIndexSettings{RunCount: 2, LookInterval: 5 * time.Second, FlushTimeout: 3 * time.Second}, clock: self.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	host.build = func(ctx context.Context, logId Id) (bool, bool, error) {
		self.builtAt = append(self.builtAt, self.clock.Now())
		answer := testRecordIndexAnswer{done: true}
		if 0 < len(self.answers) {
			answer, self.answers = self.answers[0], self.answers[1:]
		}
		if meanwhile := self.meanwhile; meanwhile != nil {
			self.meanwhile = nil
			meanwhile()
		}
		return answer.done, answer.more, answer.err
	}
	self.host = host
	return self
}

// A push that carried one entry of kind in run.
func (self *testRecordIndexSchedule) push(kind RecordKind, run string) {
	header := &protocol.RecordHeader{Kind: uint32(kind)}
	if run != "" {
		header.RunId = evsTestId(run).Bytes()
	}
	self.host.pushed(self.logId, []*StoredRecordHeader{{Header: header}})
}

// Steps the host, wants count builds of it, and answers how long until the next is due, -1 for none.
func (self *testRecordIndexSchedule) step(t *testing.T, when string, count int) time.Duration {
	t.Helper()
	past := len(self.builtAt)
	next := self.host.step(t.Context())
	if built := len(self.builtAt) - past; built != count {
		t.Fatalf("%s: %d builds, want %d", when, built, count)
	}
	if next.IsZero() {
		return -1
	}
	return next.Sub(self.clock.Now())
}

// A run's first entry and its end push the index at once; between them the entries wait out the interval together.
func TestRecordIndexIsPushedAsARunBeginsAndEndsAndByItsInterval(t *testing.T) {
	schedule := newTestRecordIndexSchedule(t)
	if next := schedule.step(t, "before any push", 0); next != -1 {
		t.Fatalf("an idle host is due in %s", next)
	}
	schedule.push(RecordKindContext, "a")
	if next := schedule.step(t, "as the run begins", 1); next != -1 {
		t.Fatalf("with nothing owed the host is due in %s", next)
	}
	schedule.clock.Advance(time.Minute)
	schedule.push(RecordKindSessionEntry, "a")
	schedule.push(RecordKindToolCall, "a")
	if next := schedule.step(t, "while the run goes on", 0); next != 4*time.Minute {
		t.Fatalf("the entries wait %s", next)
	}
	schedule.clock.Advance(4 * time.Minute)
	schedule.step(t, "at the interval", 1)
	schedule.push(RecordKindToolCall, "a")
	schedule.push(RecordKindCoverage, "a")
	schedule.step(t, "as the run ends", 1)

	// an entry of no run begins none
	schedule.push(RecordKindNote, "")
	if next := schedule.step(t, "an entry of no run", 0); next != 5*time.Minute {
		t.Fatalf("a lone entry waits %s", next)
	}
}

// The runs a log remembers are bounded: past the bound a run that goes on reads as one that begins, no more.
func TestRecordIndexRemembersABoundedCountOfRuns(t *testing.T) {
	schedule := newTestRecordIndexSchedule(t)
	for _, run := range []string{"a", "b", "c"} {
		schedule.push(RecordKindContext, run)
		schedule.step(t, "as run "+run+" begins", 1)
		if count := len(schedule.host.logs[schedule.logId].runIds); 2 < count {
			t.Fatalf("the log remembers %d runs", count)
		}
	}
	schedule.push(RecordKindToolCall, "c")
	schedule.step(t, "while run c goes on", 0)
}

// A build that stopped at its bound goes on at once, one that something blocks waits out the interval, and so does one
// that failed, with what a push brings meanwhile.
func TestRecordIndexBuildsAgainWhatItLeft(t *testing.T) {
	schedule := newTestRecordIndexSchedule(t)
	schedule.answers = []testRecordIndexAnswer{{more: true}, {more: true}, {done: true}}
	schedule.push(RecordKindContext, "a")
	if next := schedule.step(t, "in three steps", 3); next != -1 {
		t.Fatalf("a finished log is due in %s", next)
	}
	schedule.answers = []testRecordIndexAnswer{{}, {err: errors.New("evs is away")}}
	schedule.push(RecordKindContext, "b")
	if next := schedule.step(t, "beside a blocked document", 1); next != 5*time.Minute {
		t.Fatalf("a blocked log is due in %s", next)
	}
	schedule.clock.Advance(5 * time.Minute)
	if next := schedule.step(t, "with evs away", 1); next != 5*time.Minute {
		t.Fatalf("a failed build is due in %s", next)
	}
	schedule.push(RecordKindToolCall, "b")
	if next := schedule.step(t, "before the interval", 0); next != 5*time.Minute {
		t.Fatalf("an entry moved the failed build to %s", next)
	}
	schedule.clock.Advance(5 * time.Minute)
	if next := schedule.step(t, "once evs is back", 1); next != -1 {
		t.Fatalf("a finished log is due in %s", next)
	}
}

// A run that begins or ends while a build runs is not in it, and is pushed as that build ends, once, also where the
// build failed; an entry of a run that goes on waits out the interval as it does at any other time.
func TestRecordIndexIsPushedAtOnceForARunThatMovedDuringABuild(t *testing.T) {
	schedule := newTestRecordIndexSchedule(t)
	for _, moved := range []struct {
		when   string
		kind   RecordKind
		answer testRecordIndexAnswer
	}{
		{when: "a run begins", kind: RecordKindContext, answer: testRecordIndexAnswer{done: true}},
		{when: "the run ends", kind: RecordKindCoverage, answer: testRecordIndexAnswer{done: true}},
		{when: "another begins, the build failing", kind: RecordKindContext, answer: testRecordIndexAnswer{err: errors.New("evs is away")}},
	} {
		schedule.answers = []testRecordIndexAnswer{moved.answer}
		schedule.meanwhile = func() { schedule.push(moved.kind, "b") }
		schedule.push(RecordKindCoverage, "a")
		if next := schedule.step(t, "as "+moved.when, 1); next != 0 {
			t.Fatalf("as %s the next build is due in %s", moved.when, next)
		}
		if next := schedule.step(t, "after "+moved.when, 1); next != -1 {
			t.Fatalf("after %s the host is due in %s", moved.when, next)
		}
	}
	schedule.meanwhile = func() { schedule.push(RecordKindToolCall, "b") }
	schedule.push(RecordKindCoverage, "a")
	if next := schedule.step(t, "as a run goes on", 1); next != 5*time.Minute {
		t.Fatalf("an entry of a run that goes on waits %s", next)
	}
}

// The network's state as this device reads it once it is there: the logs it writes, and one it only reads.
type testRecordIndexAuth struct {
	RecordAuthUnavailable
	logs     *RecordLogIds
	writerId Id
	writes   []Id
}

// A pin past the first entry.
func (self *testRecordIndexAuth) Pin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: 1}
}

// The logs set, nil while none is there.
func (self *testRecordIndexAuth) Logs() *RecordLogIds {
	return self.logs
}

// Whether the writer may write the log.
func (self *testRecordIndexAuth) Writes(repoId Id, sidecarId Id) bool {
	return sidecarId == self.writerId && slices.Contains(self.writes, repoId)
}

// A record is bound before the network's state can be read. The start's look waits for that state, then owes each log
// this device writes a build, a team's directory and other ledgers among them, and looks once.
func TestRecordIndexLooksOnceTheNetworksStateIsThere(t *testing.T) {
	schedule := newTestRecordIndexSchedule(t)
	writerId, teamRecordId, directoryId := evsTestId("laptop"), evsTestId("team record"), evsTestId("directory")
	ledgerId, readId := evsTestId("ledger"), evsTestId("a ledger it reads")
	schedule.host.args.record = &SidecarRecord{writer: &recordWriter{sidecarId: writerId}}
	var auth atomic.Value
	auth.Store(func() RecordAuthView { return RecordAuthUnavailable{} })
	schedule.host.args.auth = func() RecordAuthView { return auth.Load().(func() RecordAuthView)() }
	built := make(chan Id, 16)
	schedule.host.build = func(ctx context.Context, logId Id) (bool, bool, error) {
		built <- logId
		return true, false, nil
	}
	armed := func(when string, want time.Duration) {
		t.Helper()
		select {
		case wait := <-schedule.clock.armed:
			if wait != want {
				t.Fatalf("%s the host waits %s, want %s", when, wait, want)
			}
		case <-t.Context().Done():
			t.Fatalf("%s the host set no wait", when)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go schedule.host.Run(ctx)
	armed("with no state", 5*time.Second)
	schedule.clock.Advance(5 * time.Second)
	armed("still with none", 5*time.Second)
	state := &testRecordIndexAuth{
		logs:     &RecordLogIds{Team: true, TeamRecordId: &teamRecordId, DirectoryId: &directoryId, LedgerIds: []Id{ledgerId, readId}},
		writerId: writerId, writes: []Id{teamRecordId, directoryId, ledgerId},
	}
	auth.Store(func() RecordAuthView { return state })
	schedule.clock.Advance(5 * time.Second)
	armed("once the state is there", 5*time.Minute)
	schedule.clock.Advance(5 * time.Minute)
	logIds := []Id{}
	for range state.writes {
		select {
		case logId := <-built:
			logIds = append(logIds, logId)
		case <-t.Context().Done():
			t.Fatalf("the start built %d logs", len(logIds))
		}
	}
	cancel()
	<-schedule.host.done
	want := slices.Clone(state.writes)
	slices.SortFunc(want, Id.Cmp)
	if !slices.Equal(logIds, want) || len(built) != 0 {
		t.Fatalf("the start built %v and %d more, want %v", logIds, len(built), want)
	}
	if next := schedule.host.begin(); !next.IsZero() {
		t.Fatalf("the host looks again at %s", next)
	}
}

// A host that exits stays for the build under way, whose log no longer reads as owed.
func TestRecordIndexFlushWaitsForTheBuildUnderWay(t *testing.T) {
	schedule := newTestRecordIndexSchedule(t)
	record := &SidecarRecord{}
	record.setIndexing(schedule.host)
	ended, end := context.WithCancel(t.Context())
	end()
	schedule.meanwhile = func() {
		// nothing else is owed, so a flush that answers now lets the device exit before the build's push
		if err := record.FlushIndex(ended); !errors.Is(err, context.Canceled) {
			t.Errorf("a flush while a build runs answered %v", err)
		}
	}
	schedule.push(RecordKindCoverage, "a")
	schedule.step(t, "as the run ends", 1)
	if err := record.FlushIndex(t.Context()); err != nil || len(schedule.builtAt) != 1 {
		t.Fatalf("a flush once the build ended: %v, %d builds", err, len(schedule.builtAt))
	}
}

// A host that exits pushes what waits, and nothing where nothing does (15.2.9's when row).
func TestRecordIndexFlushesWhatWaits(t *testing.T) {
	schedule := newTestRecordIndexSchedule(t)
	record := &SidecarRecord{}
	if err := record.FlushIndex(t.Context()); err != nil {
		t.Fatalf("a record with no index: %v", err)
	}
	record.setIndexing(schedule.host)
	schedule.push(RecordKindContext, "a")
	schedule.step(t, "as the run begins", 1)
	schedule.push(RecordKindToolCall, "a")
	if err := record.FlushIndex(t.Context()); err != nil || len(schedule.builtAt) != 2 {
		t.Fatalf("the flush: %v, %d builds", err, len(schedule.builtAt))
	}
	if err := record.FlushIndex(t.Context()); err != nil || len(schedule.builtAt) != 2 {
		t.Fatalf("a flush with nothing waiting: %v, %d builds", err, len(schedule.builtAt))
	}
	lost := errors.New("evs is away")
	schedule.push(RecordKindCoverage, "a")
	schedule.answers = []testRecordIndexAnswer{{err: lost}}
	if err := record.FlushIndex(t.Context()); !errors.Is(err, lost) || len(schedule.builtAt) != 3 {
		t.Fatalf("a flush that failed: %v, %d builds", err, len(schedule.builtAt))
	}
}
