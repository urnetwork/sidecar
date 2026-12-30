//go:build !ios_extension && !sidecar_http && !js

package sidecar

// One check reads each log from the store once (record_sync_once.go), and callers that ask together share one read.

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
)

// Streams that count their listings, and fail them while fault is set.
type testCountedStreams struct {
	*testInlineStreams
	listed int
	fault  error
}

// Counts the listing, which fails while fault is set.
func (self *testCountedStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	self.listed++
	if self.fault != nil {
		return nil, self.fault
	}
	return self.testInlineStreams.Streams(ctx, repoId)
}

// A pinned reader of a log of two entries, on streams that count their listings, unbound.
func newTestCountedReader(t *testing.T) (*testRecordBodyWorld, *RecordReader, *SidecarRecord, *testCountedStreams) {
	t.Helper()
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	host, reader, _ := testPinSession(t, logId)
	t.Cleanup(host.Close)
	world.writerId = reader.sidecarId
	world.auth.writerId = world.writerId
	streams := &testCountedStreams{testInlineStreams: &testInlineStreams{world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)},
		slot: RecordSlot{SlotId: NewEvsSlotId()}}}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	for _, text := range []string{"first", "second"} {
		note, err := RecordSeal(env, testRecordNoteArgs(logId, text))
		if err != nil {
			t.Fatal(err)
		}
		streams.notes = append(streams.notes, note)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	return world, reader, record, streams
}

// One check reads a log from the store once. It reads again a log no sync ended, and once the check is over.
func TestRecordSyncOnce(t *testing.T) {
	world, reader, record, streams := newTestCountedReader(t)
	logId := world.auth.logId
	auth := RecordAuthView(world.auth)
	record.Bind(streams, func() RecordAuthView { return auth })

	step := func(name string, ctx context.Context, listed int, want error) {
		t.Helper()
		if err := reader.Sync(ctx, logId); !errors.Is(err, want) || err != nil && want == nil || streams.listed != listed {
			t.Fatalf("%s: listed %d times, not %d: %v", name, streams.listed, listed, err)
		}
	}
	away := errors.New("the store is away")
	check, end := withRecordSyncOnce(t.Context())
	streams.fault = away
	step("a sync that failed is no look", check, 1, away)
	streams.fault = nil
	step("the check's first look", check, 2, nil)
	step("its second", check, 2, nil)
	seen := false
	if err := reader.syncPinned(check, logId, func(log *recordReadLog, pins *recordPins) {
		seen = log.complete && len(log.ordered) == 2 && pins != nil
	}); err != nil || !seen || streams.listed != 2 {
		t.Fatalf("a view of the check read the log %t, listed %d times: %v", seen, streams.listed, err)
	}
	step("a sync outside the check", t.Context(), 3, nil)
	inner, endInner := withRecordSyncOnce(check)
	step("another check inside it", inner, 4, nil)
	endInner()
	log := reader.readLog(logId)
	func() {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		log.complete = false
	}()
	step("a log another sync left halfway", check, 5, nil)
	auth = &testRecordNoReads{RecordAuthView: world.auth}
	step("a right that ended during the check", check, 5, ErrRecordNotReader)
	auth = world.auth
	step("the right given back", check, 5, nil)
	step("a look that must see what this device wrote during the check", withoutRecordSyncOnce(check), 6, nil)
	step("the check's own after that", check, 6, nil)
	end()
	step("the check over", check, 7, nil)
}

// Each view of a template's grant and its guest is one check, over once both answered. A step of it that is a check of
// its own goes by it, and by another once it is over.
func TestTemplateGuestLooksOnce(t *testing.T) {
	target := ProgramTemplateCheckout{Template: "ci-gate"}
	looks := []*recordSyncOnce{}
	guest := &programTemplateGuest{target: target, guest: &testTemplateGuest{templateTestRunWork: &templateTestRunWork{}, target: target}}
	guest.recheck = func(ctx context.Context, _ Id) error {
		once := recordSyncOnceOf(ctx)
		step, end := withinRecordSyncOnce(ctx)
		end()
		if !once.stands() || recordSyncOnceOf(step) != once {
			t.Error("a step of a view read for itself")
		}
		looks = append(looks, once)
		return nil
	}
	for range 2 {
		if err := guest.current(t.Context(), Id{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(looks) != 2 || looks[0] == looks[1] || looks[0].stands() || looks[1].stands() {
		t.Fatalf("two views took %d checks", len(looks))
	}
	after, end := withinRecordSyncOnce(context.WithValue(t.Context(), recordSyncOnceKey{}, looks[0]))
	defer end()
	if once := recordSyncOnceOf(after); once == looks[0] || !once.stands() {
		t.Fatal("a check went by one that is over")
	}
}

// A view of the network in which nobody reads a log.
type testRecordNoReads struct{ RecordAuthView }

// Nobody.
func (self *testRecordNoReads) Reads(logId Id, sidecarId Id) bool { return false }

// Each look a Talk session takes at its installation is one such check, over when it answered.
func TestImportTalkLooksOnce(t *testing.T) {
	s, f := testImportLive(t, nil)
	rows, err := s.InstalledPacks(t.Context(), "")
	if err != nil || len(rows) != 1 || rows[0].Live == nil || rows[0].Live.TalkReview == nil {
		t.Fatal("missing offer", err)
	}
	host := &testImportLooks{importLiveFixture: f, looks: map[*recordSyncOnce]int{}}
	s.ImportHost = host
	request := ProgramImportTalk{Input: rows[0].Reference.Name, Session: rows[0].Live.TalkSession, Review: *rows[0].Live.TalkReview}
	for count := range 2 {
		if _, _, err := s.openedImportTalk(t.Context(), request); err != nil {
			t.Fatal(err)
		}
		if len(host.looks) != count+1 || host.looks[nil] != 0 {
			t.Fatalf("%d messages' looks were %v", count+1, host.looks)
		}
		for once, reads := range host.looks {
			if reads < 2 || !once.ended {
				t.Fatalf("a look read the installation %d times, over: %t", reads, once.ended)
			}
		}
	}
}

// A live import that counts its looks by the check each belongs to.
type testImportLooks struct {
	*importLiveFixture
	looks map[*recordSyncOnce]int
}

// Counts the look under its check, nil for none.
func (self *testImportLooks) importState(ctx context.Context, entry Id) (*programImportState, error) {
	self.looks[recordSyncOnceOf(ctx)]++
	return self.importLiveFixture.importState(ctx, entry)
}

// Streams that hold each listing, once told to, until it is let go.
type testHeldStreams struct {
	*testCountedStreams
	listing chan struct{}
	letGo   chan struct{}
}

// Tells of the listing and waits until it is let go, where the test holds them.
func (self *testHeldStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	if self.listing != nil {
		self.listing <- struct{}{}
		<-self.letGo
	}
	return self.testCountedStreams.Streams(ctx, repoId)
}

// A context that tells when a sync given it begins to wait for the one under way, which asks first whether it ended.
type testSyncWaitContext struct {
	context.Context
	waits chan struct{}
	once  sync.Once
}

// Tells of the first ask.
func (self *testSyncWaitContext) Err() error {
	self.once.Do(func() { self.waits <- struct{}{} })
	return self.Context.Err()
}

// What many callers ask for while one sync reads the log is read by one more sync, which began after all of them asked:
// a run of 500 helpers has each one's end list the person's threads, and read the vault for them one after another.
func TestRecordSyncsAskedTogetherReadTheLogOnce(t *testing.T) {
	const callerCount = 20
	world, reader, record, counted := newTestCountedReader(t)
	logId := world.auth.logId
	streams := &testHeldStreams{testCountedStreams: counted, listing: make(chan struct{}), letGo: make(chan struct{})}
	record.Bind(streams, func() RecordAuthView { return world.auth })
	synced := make(chan error, callerCount+1)
	go func() { synced <- reader.Sync(t.Context(), logId) }()
	<-streams.listing

	waits := make(chan struct{})
	for range callerCount {
		go func() { synced <- reader.Sync(&testSyncWaitContext{Context: t.Context(), waits: waits}, logId) }()
	}
	for range callerCount {
		<-waits
	}
	// the sync under way began before they asked, so it answers for none of them
	streams.letGo <- struct{}{}
	<-streams.listing
	streams.letGo <- struct{}{}
	for range callerCount + 1 {
		select {
		case err := <-synced:
			if err != nil {
				t.Fatal(err)
			}
		case <-streams.listing:
			t.Fatal("a caller read the log again that a sync had read whole since it asked")
		}
	}
	if counted.listed != 2 {
		t.Fatalf("%d callers listed the log's streams %d times, want 2", callerCount+1, counted.listed)
	}

	// one that asks after a sync ended reads for itself
	go func() { synced <- reader.Sync(t.Context(), logId) }()
	<-streams.listing
	streams.letGo <- struct{}{}
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
}

// A context that holds the sync given it as it begins to wait for the one under way, once it told so, until let go.
type testHeldSyncContext struct {
	context.Context
	waits chan struct{}
	letGo chan struct{}
	once  sync.Once
}

// Waits at its first question until the test lets it go.
func (self *testHeldSyncContext) Err() error {
	self.once.Do(func() {
		self.waits <- struct{}{}
		<-self.letGo
	})
	return self.Context.Err()
}

// A check that waited while another sync read the log has its first look in that one's answer: its later looks read
// nothing again, as after a look it took itself.
func TestRecordSyncOnceGoesByAnothersAnswer(t *testing.T) {
	world, reader, record, counted := newTestCountedReader(t)
	logId := world.auth.logId
	streams := &testHeldStreams{testCountedStreams: counted, listing: make(chan struct{}), letGo: make(chan struct{})}
	record.Bind(streams, func() RecordAuthView { return world.auth })
	synced, looked := make(chan error, 2), make(chan error, 1)
	go func() { synced <- reader.Sync(t.Context(), logId) }()
	<-streams.listing

	check, end := withRecordSyncOnce(t.Context())
	defer end()
	held := &testHeldSyncContext{Context: check, waits: make(chan struct{}), letGo: make(chan struct{})}
	go func() { looked <- reader.Sync(held, logId) }()
	<-held.waits
	streams.letGo <- struct{}{}
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	// begun after the check asked, and over before it goes on
	go func() { synced <- reader.Sync(t.Context(), logId) }()
	<-streams.listing
	streams.letGo <- struct{}{}
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	streams.listing = nil
	close(held.letGo)
	if err := <-looked; err != nil || counted.listed != 2 {
		t.Fatalf("the check's first look listed the log's streams, %d times by now: %v", counted.listed, err)
	}
	if err := reader.Sync(check, logId); err != nil || counted.listed != 2 {
		t.Fatalf("the check's second look listed the log's streams, %d times by now: %v", counted.listed, err)
	}
}

// A sync judges what it reads by the rights it finds as it begins. A caller that asks once those have changed reads for
// itself, though the sync from before ends whole while it waits.
func TestRecordSyncAskedAfterTheRightsChangedReadsForItself(t *testing.T) {
	world, reader, record, streams := newTestCountedReader(t)
	logId := world.auth.logId
	asks, answers := make(chan struct{}), make(chan struct{})
	var once sync.Once
	record.Bind(streams, func() RecordAuthView {
		once.Do(func() {
			asks <- struct{}{}
			<-answers
		})
		return world.auth
	})
	synced := make(chan error, 2)
	go func() { synced <- reader.Sync(t.Context(), logId) }()
	<-asks
	changed := *world.auth
	record.Bind(streams, func() RecordAuthView { return &changed })
	waits := make(chan struct{})
	go func() { synced <- reader.Sync(&testSyncWaitContext{Context: t.Context(), waits: waits}, logId) }()
	<-waits
	close(answers)
	for range 2 {
		if err := <-synced; err != nil {
			t.Fatal(err)
		}
	}
	if streams.listed != 2 {
		t.Fatalf("the log's streams were listed %d times, want once by the rights before and once by those after", streams.listed)
	}
}
