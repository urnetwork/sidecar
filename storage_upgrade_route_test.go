package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A hosted store that answers for a list of repos, and what the device's log says.
type testHostedStand struct {
	view    *storageHostedView
	there   map[Id]bool
	err     error
	asked   [][]Id
	caught  int
	settled int
}

func newTestHostedRepos(t *testing.T, store SidecarStore, clock *evsTestClock, stand *testHostedStand) *storageHostedRepos {
	t.Helper()
	return newStorageHostedRepos(&storageHostedReposArgs{
		Store: func() (SidecarStore, error) { return store, nil },
		View:  func() *storageHostedView { return stand.view },
		Ask: func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
			stand.asked = append(stand.asked, repoIds)
			return stand.there, stand.err
		},
		CatchUp: func(ctx context.Context) error { stand.caught += 1; return nil },
		Settled: func() error { stand.settled += 1; return nil },
		Ctx:     t.Context, Clock: clock, Log: loggerOrDefault(nil),
	})
}

// Runs a wake, and the question it may have begun, to its end.
func (self *storageHostedRepos) wakeForTest() {
	self.wake()
	self.asking <- struct{}{}
	<-self.asking
}

// The list outlives a start, and one that can't be read is none.
func TestStorageHostedReposAreKept(t *testing.T) {
	store, clock, stand := newEvsTestStore(t), newEvsTestClock(), &testHostedStand{}
	first, second := NewId(), NewId()
	repos := newTestHostedRepos(t, store, clock, stand)
	repos.add(first, second)
	repos.setLog(true)
	repos.remove(first)
	repos = newTestHostedRepos(t, store, clock, stand)
	if repos.has(first) || !repos.has(second) || !repos.hasLog() {
		t.Fatalf("after a start: %v, log %t", repos.repoIds, repos.hasLog())
	}
	repos.clear()
	if repos = newTestHostedRepos(t, store, clock, stand); repos.any() || repos.hasLog() {
		t.Fatalf("after clear: %v", repos.repoIds)
	}
	writer, err := store.Create(storageHostedReposFileName)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("{\"version\":1,\"repo_ids\":\"AAAA\"}")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if repos = newTestHostedRepos(t, store, clock, stand); repos.any() {
		t.Fatal("a list that doesn't decode was read")
	}
}

// A device drops the list as it goes over to another store, its own new one for instance. An answer to what it asked before
// that says nothing of the store it uses since, and changes nothing. The next question is heard again.
func TestStorageHostedReposDropAnAnswerFromBeforeTheListWent(t *testing.T) {
	store, clock, configId, repoId := newEvsTestStore(t), newEvsTestClock(), NewId(), NewId()
	stand := &testHostedStand{
		view:  &storageHostedView{configRepoId: configId, repoIds: []Id{configId, repoId}, sources: []Id{NewId()}},
		there: map[Id]bool{configId: true, repoId: true},
	}
	repos := newTestHostedRepos(t, store, clock, stand)
	ask, told := repos.args.Ask, 0
	repos.args.Added, repos.args.LogCame = func() { told += 1 }, func() { told += 1 }
	repos.args.Ask = func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
		there, err := ask(ctx, configRepoId, repoIds)
		if len(stand.asked) == 1 {
			// the device goes over while the answer is on its way
			repos.clear()
		}
		return there, err
	}
	repos.wakeForTest()
	for when, held := range map[string]*storageHostedRepos{"now": repos, "after a start": newTestHostedRepos(t, store, clock, stand)} {
		if len(stand.asked) != 1 || held.any() || held.hasLog() || told != 0 {
			t.Errorf("%s the list has %v and the log %t, by an answer from before it was dropped, and %d were told", when, held.repoIds, held.hasLog(), told)
		}
	}
	clock.advance(storageHostedReposAskInterval)
	repos.ask(t.Context())
	if len(stand.asked) != 2 || !repos.has(repoId) || !repos.hasLog() || told != 2 {
		t.Errorf("asked %d times, the next answer: %v, the log %t, %d told", len(stand.asked), repos.repoIds, repos.hasLog(), told)
	}
}

// A call that home didn't answer waits for the question that another call asked. The device goes over to its own store
// meanwhile, so the log that the call looked at is the one of the store left: nothing is asked by it.
func TestStorageHostedReposAskNothingByTheLogThatWasLeft(t *testing.T) {
	store, clock, configId, repoId := newEvsTestStore(t), newEvsTestClock(), NewId(), NewId()
	stand := &testHostedStand{there: map[Id]bool{configId: true, repoId: true}}
	repos := newTestHostedRepos(t, store, clock, stand)
	left := &storageHostedView{configRepoId: configId, repoIds: []Id{configId, repoId}, sources: []Id{NewId()}}
	looked := make(chan struct{}, 1)
	repos.args.View = func() *storageHostedView {
		looked <- struct{}{}
		return left
	}
	// the question under way
	repos.asking <- struct{}{}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		repos.ask(t.Context())
	}()
	testAwait(t, looked, "the call that waits")
	repos.clear()
	<-repos.asking
	testAwait(t, ended, "the call that waited")
	if len(stand.asked) != 0 || repos.any() || repos.hasLog() {
		t.Errorf("a call that waited while the list was dropped asked %d times, and the list has %v, the log %t", len(stand.asked), repos.repoIds, repos.hasLog())
	}
}

// From the moment that a device begins to go over to its own store until it reads that one's log, the log at hand is still the
// one of the store left, which names a move. Nothing is asked by it. Once it went over, a move that its own log names is.
func TestStorageHostedReposAskNothingWhileTheDeviceGoesOver(t *testing.T) {
	clock, configId, repoId, ownId := newEvsTestClock(), NewId(), NewId(), NewId()
	stand := &testHostedStand{
		view:  &storageHostedView{configRepoId: configId, repoIds: []Id{configId, repoId}, sources: []Id{NewId()}},
		there: map[Id]bool{configId: true, repoId: true},
	}
	repos := newTestHostedRepos(t, newEvsTestStore(t), clock, stand)
	repos.goOver()
	repos.wakeForTest()
	repos.ask(t.Context())
	if len(stand.asked) != 0 || repos.any() || repos.hasLog() {
		t.Errorf("while the device goes over our servers were asked %d times, and the list has %v, the log %t", len(stand.asked), repos.repoIds, repos.hasLog())
	}
	asked := len(stand.asked)
	stand.view = &storageHostedView{configRepoId: ownId, repoIds: []Id{ownId}, sources: []Id{NewId()}}
	repos.wentOver()
	clock.advance(storageHostedReposAskInterval)
	repos.wakeForTest()
	if len(stand.asked) != asked+1 || !slices.Equal(stand.asked[asked], []Id{ownId}) {
		t.Errorf("once the device went over our servers were asked %v", stand.asked[asked:])
	}
}

// The hosted store is asked at the first use and when a source goes, never without a move, and a call that home didn't
// answer has it asked at most once a minute. A question that fails changes nothing.
func TestStorageHostedReposAreAskedFor(t *testing.T) {
	configId, first, second, source := NewId(), NewId(), NewId(), NewId()
	clock := newEvsTestClock()
	stand := &testHostedStand{view: &storageHostedView{configRepoId: configId, repoIds: []Id{configId, first, second}}}
	repos := newTestHostedRepos(t, newEvsTestStore(t), clock, stand)
	repos.wakeForTest()
	repos.ask(t.Context())
	if len(stand.asked) != 0 {
		t.Fatal("the hosted store was asked with no move known of")
	}
	stand.view = &storageHostedView{configRepoId: configId, repoIds: []Id{configId, first, second}, sources: []Id{source}}
	stand.there = map[Id]bool{configId: true, first: true}
	repos.wakeForTest()
	repos.wakeForTest()
	if len(stand.asked) != 1 || !slices.Equal(stand.asked[0], stand.view.repoIds) || !repos.has(first) || repos.has(second) || !repos.hasLog() {
		t.Fatalf("asked %d times, %v", len(stand.asked), repos.repoIds)
	}
	stand.there = map[Id]bool{second: true}
	repos.ask(t.Context())
	if len(stand.asked) != 1 {
		t.Fatal("asked twice in a minute")
	}
	clock.advance(storageHostedReposAskInterval)
	stand.err = errors.New("away")
	repos.ask(t.Context())
	if len(stand.asked) != 2 || !repos.has(first) || repos.has(second) {
		t.Fatalf("after a failed question: asked %d times, %v", len(stand.asked), repos.repoIds)
	}
	clock.advance(storageHostedReposAskInterval)
	stand.err = nil
	repos.ask(t.Context())
	if !repos.has(first) || !repos.has(second) || stand.settled != 0 {
		t.Fatalf("%v, settled %d times", repos.repoIds, stand.settled)
	}
	// the source goes: asked anew, a minute after the last time, and the log is read before the change
	stand.view = &storageHostedView{configRepoId: configId, repoIds: stand.view.repoIds}
	repos.wakeForTest()
	if len(stand.asked) != 3 {
		t.Fatal("asked within a minute")
	}
	clock.advance(storageHostedReposAskInterval)
	repos.wakeForTest()
	repos.wakeForTest()
	if len(stand.asked) != 4 || stand.caught != 1 || stand.settled != 1 {
		t.Fatalf("asked %d times, read %d, settled %d", len(stand.asked), stand.caught, stand.settled)
	}
}

// Our servers refuse a device that asks before they took the network's log, at the start of a move, and the log names no
// other source after that: the question that got no answer goes again, at the next call about any repo. So does one that a
// silent store at home called for within a minute, once that minute is over. One that was answered goes again for neither.
func TestStorageHostedReposAreAskedForAgain(t *testing.T) {
	configId, source := NewId(), NewId()
	clock := newEvsTestClock()
	stand := &testHostedStand{
		view: &storageHostedView{configRepoId: configId, repoIds: []Id{configId}, sources: []Id{source}},
		err:  errors.New("refused"),
	}
	repos := newTestHostedRepos(t, newEvsTestStore(t), clock, stand)
	requireAsked := func(when string, count int) {
		t.Helper()
		repos.wakeForTest()
		if len(stand.asked) != count {
			t.Fatalf("%s the hosted store was asked %d times, not %d", when, len(stand.asked), count)
		}
	}
	requireAsked("at the start of the move", 1)
	requireAsked("within a minute of a refusal", 1)
	stand.err = nil
	clock.advance(storageHostedReposAskInterval)
	requireAsked("a minute after a refusal", 2)
	clock.advance(storageHostedReposAskInterval)
	requireAsked("a minute after an answer", 2)
	repos.wakeFor(true)
	repos.asking <- struct{}{}
	<-repos.asking
	if len(stand.asked) != 3 {
		t.Fatalf("with home silent the hosted store was asked %d times", len(stand.asked))
	}
	// the last of the store went, and home closes it, less than a minute after that
	repos.wakeFor(true)
	requireAsked("with home silent again within a minute", 3)
	stand.there = map[Id]bool{configId: true}
	clock.advance(storageHostedReposAskInterval)
	requireAsked("a minute later", 4)
	if !repos.hasLog() {
		t.Fatal("the log that went to the hosted store isn't known of")
	}
}

// Our servers take the log seconds after they refused a device that asked for it, and its person waits meanwhile: the next
// question goes after 2 seconds, then after twice as long each time, and never more than a minute after the last.
func TestStorageHostedReposAreAskedSoonAfterARefusal(t *testing.T) {
	configId := NewId()
	clock := newEvsTestClock()
	stand := &testHostedStand{
		view: &storageHostedView{configRepoId: configId, repoIds: []Id{configId}, sources: []Id{NewId()}},
		err:  errors.New("refused"),
	}
	repos := newTestHostedRepos(t, newEvsTestStore(t), clock, stand)
	repos.wakeForTest()
	waits := []time.Duration{}
	since := time.Duration(0)
	for asked := len(stand.asked); since < 5*time.Minute && len(waits) < 7; {
		clock.advance(time.Second)
		since += time.Second
		repos.wakeForTest()
		if asked != len(stand.asked) {
			asked, waits, since = len(stand.asked), append(waits, since), 0
		}
	}
	if wants := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute}; !slices.Equal(waits, wants) {
		t.Fatalf("after each refusal the hosted store was asked again in %v, not in %v", waits, wants)
	}
	// an answer ends that, and the next refusal begins anew
	stand.err, stand.there = nil, map[Id]bool{}
	clock.advance(storageHostedReposAskInterval)
	repos.wakeForTest()
	asked := len(stand.asked)
	stand.err, stand.view = errors.New("refused"), &storageHostedView{configRepoId: configId, repoIds: stand.view.repoIds, sources: []Id{NewId()}}
	clock.advance(storageHostedReposAskInterval)
	repos.wakeForTest()
	clock.advance(2 * time.Second)
	repos.wakeForTest()
	if len(stand.asked) != asked+2 {
		t.Fatalf("after an answer and one more refusal the hosted store was asked %d times, not twice", len(stand.asked)-asked)
	}
}

// A source that ends before the settings arrived, as "Not now" ends one, changes no store.
func TestStorageHostedReposDontSettleWithoutTheSettings(t *testing.T) {
	configId, first := NewId(), NewId()
	stand := &testHostedStand{view: &storageHostedView{configRepoId: configId, repoIds: []Id{configId, first}}}
	repos := newTestHostedRepos(t, newEvsTestStore(t), newEvsTestClock(), stand)
	repos.add(first)
	repos.wakeForTest()
	if len(stand.asked) != 1 || stand.settled != 0 || stand.caught != 0 {
		t.Fatalf("asked %d times, settled %d", len(stand.asked), stand.settled)
	}
	clock := repos.args.Clock.(*evsTestClock)
	clock.advance(24 * time.Hour)
	repos.wakeForTest()
	if len(stand.asked) != 1 {
		t.Fatal("asked again with nothing new")
	}
}

// A device that asks as the log has just gone, and the settings haven't, hears that nothing is there, and the log names no
// other source after that. The store at home stays up and says of a repo that it went. By then the settings are there too,
// so the question goes once more, and the device knows where the log is. With that known no repo that goes has it asked.
func TestStorageHostedReposAreAskedForOnceARepoGoes(t *testing.T) {
	configId, first, second, source := NewId(), NewId(), NewId(), NewId()
	clock := newEvsTestClock()
	stand := &testHostedStand{view: &storageHostedView{configRepoId: configId, repoIds: []Id{configId, first, second}, sources: []Id{source}}}
	repos := newTestHostedRepos(t, newEvsTestStore(t), clock, stand)
	requireAsked := func(when string, count int) {
		t.Helper()
		repos.wakeForTest()
		if len(stand.asked) != count {
			t.Fatalf("%s the hosted store was asked %d times, not %d", when, len(stand.asked), count)
		}
	}
	goes := func(repoId Id) {
		t.Helper()
		if !repos.left(t.Context(), repoId, &EvsError{
			Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED,
		}) {
			t.Fatal("the store at home wasn't heard")
		}
	}
	requireAsked("as the log went", 1)
	clock.advance(storageHostedReposAskInterval)
	requireAsked("with nothing heard since", 1)
	stand.there = map[Id]bool{configId: true, first: true}
	goes(first)
	requireAsked("after a repo went", 2)
	if !repos.hasLog() {
		t.Fatal("the log that went to the hosted store isn't known of")
	}
	clock.advance(storageHostedReposAskInterval)
	goes(second)
	requireAsked("with the log known there", 2)
}

// The same device, where the whole move ends within the minute that a question rests: by the log nothing comes from a device
// any more, as nothing did before the first question. It asks all the same, and goes over to the hosted store.
func TestStorageHostedReposAreAskedForOnceTheWholeStorageWent(t *testing.T) {
	configId, first, source := NewId(), NewId(), NewId()
	clock := newEvsTestClock()
	stand := &testHostedStand{view: &storageHostedView{configRepoId: configId, repoIds: []Id{configId, first}, sources: []Id{source}}}
	repos := newTestHostedRepos(t, newEvsTestStore(t), clock, stand)
	repos.wakeForTest()
	if !repos.left(t.Context(), first, &EvsError{
		Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED,
	}) {
		t.Fatal("the store at home wasn't heard")
	}
	stand.there = map[Id]bool{configId: true, first: true}
	stand.view = &storageHostedView{configRepoId: configId, repoIds: []Id{configId, first}}
	repos.wakeForTest()
	if len(stand.asked) != 1 {
		t.Fatalf("asked %d times within a minute", len(stand.asked))
	}
	clock.advance(storageHostedReposAskInterval)
	repos.wakeForTest()
	if len(stand.asked) != 2 || !repos.hasLog() || stand.settled != 1 {
		t.Fatalf("after the move the hosted store was asked %d times, its log known: %t, gone over %d times", len(stand.asked), repos.hasLog(), stand.settled)
	}
}

// A repo that comes to the list has its hints asked for where it is now, once.
func TestStorageHostedReposTellWhatCame(t *testing.T) {
	stand := &testHostedStand{view: &storageHostedView{configRepoId: NewId()}, there: map[Id]bool{}}
	repos := newTestHostedRepos(t, newEvsTestStore(t), newEvsTestClock(), stand)
	told := 0
	repos.args.Added = func() { told += 1 }
	repoId := NewId()
	repos.add(repoId)
	repos.add(repoId)
	if told != 1 {
		t.Fatalf("told %d times", told)
	}
}

// The device hears once each time that the log came to the hosted store, from the store at home or as the settings are found
// there, and nothing as it goes back or as the move is over.
func TestStorageHostedReposTellThatTheLogCame(t *testing.T) {
	configRepoId := NewId()
	view := &storageHostedView{configRepoId: configRepoId, repoIds: []Id{configRepoId}, sources: []Id{NewId()}}
	stand := &testHostedStand{view: view, there: map[Id]bool{configRepoId: true}}
	repos := newTestHostedRepos(t, newEvsTestStore(t), newEvsTestClock(), stand)
	told := 0
	repos.args.LogCame = func() { told += 1 }
	for range 2 {
		if !repos.heard(&StorageLogMovedError{}) {
			t.Fatal("the store at home wasn't heard")
		}
	}
	repos.setLog(false)
	if told != 1 {
		t.Fatalf("told %d times that the log came, not once", told)
	}
	repos.wakeForTest()
	repos.clear()
	if told != 2 || len(stand.asked) != 1 {
		t.Fatalf("told %d times after %d questions, not twice after one", told, len(stand.asked))
	}
}

// A second device's store goes over at once and under another log: nothing of it is looked up per repo, not by a list that
// was kept, nor by an answer that was on its way as the merge began, and its log stays its own.
func TestStorageHostedReposRestWhileAStoreIsMerged(t *testing.T) {
	repoId, configRepoId := NewId(), NewId()
	view := &storageHostedView{configRepoId: configRepoId, repoIds: []Id{configRepoId, repoId}, hosted: true}
	stand := &testHostedStand{view: view, there: map[Id]bool{repoId: true, configRepoId: true}}
	repos := newTestHostedRepos(t, newEvsTestStore(t), newEvsTestClock(), stand)
	merging := false
	repos.args.Merging = func() bool { return merging }
	ask := repos.args.Ask
	repos.args.Ask = func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
		merging = true
		return ask(ctx, configRepoId, repoIds)
	}
	repos.wakeForTest()
	merged := &StorageLogMovedError{}
	if len(stand.asked) != 1 || repos.heard(merged) || repos.left(t.Context(), repoId, merged) || repos.has(repoId) || repos.hasLog() {
		t.Fatalf("asked %d times, %t, log %t", len(stand.asked), repos.has(repoId), repos.hasLog())
	}
	merging = false
	if repos.any() || repos.hasLog() || stand.settled != 0 {
		t.Fatalf("the merge left %v, log %t, settled %d", repos.repoIds, repos.hasLog(), stand.settled)
	}
	// taken back, or done: the lookup goes on
	if !repos.heard(merged) || !repos.hasLog() {
		t.Fatal("without a merge the log's word doesn't count")
	}
}
