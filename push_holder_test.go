//go:build !ios_extension && !js

// A holder lane (push_holder.go): its own seq beside the resident's on the shared versions, the topics a holder serves
// alone, a durable team never lowered and no alarm, a clock's fall in a reset adopted, and never GET
// /sidecar/sync/versions, a gap or an abandoned run reopening its stream instead.

package sidecar

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A feed whose versions route never answers, the events it raises, and a lane on it.
func newTestPushHolderLane(t testing.TB) (*pushFeed, *PushHolderLane, chan SidecarEvent) {
	t.Helper()
	feed, events := newTestPushHolderFeed(t, newTestPushStore())
	return feed, newPushHolderLane(feed, NewId()), events
}

func newTestPushHolderFeed(t testing.TB, store SidecarStore) (*pushFeed, chan SidecarEvent) {
	t.Helper()
	events := make(chan SidecarEvent, 16)
	feed, err := newPushFeed(t.Context(), DefaultPushClientSettings(), store, newTestEnvelopeClock(), NewNoopLogger(), func(event SidecarEvent) {
		events <- event
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(feed.close)
	return feed, events
}

// The asks the feed has queued for versions: none may come from a lane.
func testPushAskCount(feed *pushFeed) uint64 {
	asks, _ := feed.asks.Get()
	return asks.askCount
}

// Each notice subscribers of topic hear, on a channel.
func testPushHolderNotices(t *testing.T, feed *pushFeed, topic string) chan PushNotice {
	t.Helper()
	notices := make(chan PushNotice, 64)
	remove, err := feed.subscribe(topic, func(notice PushNotice) { notices <- notice })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	return notices
}

// No notice is queued: every one a lane gives is given before its Apply returns.
func testPushHolderNoNotice(t *testing.T, notices chan PushNotice) {
	t.Helper()
	select {
	case notice := <-notices:
		t.Fatalf("a notice %+v", notice)
	default:
	}
}

func TestPushHolderLaneNeverLowersTeam(t *testing.T) {
	feed, lane, events := newTestPushHolderLane(t)
	repo := PushTopicEvs(NewId())
	team := testPushHolderNotices(t, feed, PushTopicTeam)
	if lane.ApplyResetPart(testPushPart(1, true, PushTopicTeam, 10)) {
		t.Fatal("a complete reset reopened the stream")
	}
	if notice := testPushAwait(t, team, "team's rise"); notice.Version != 10 || !notice.Resync {
		t.Fatalf("team's rise %+v", notice)
	}
	asksBefore := testPushAskCount(feed)

	// a holder that restarted, or one that lies: its reset shows team at 5 and the repo at 3, the repo rises, team
	// stays and its subscribers fetch it, whose owner judges the fall against its pin
	if lane.ApplyResetPart(testPushPart(7, true, PushTopicTeam, 5, repo, 3)) {
		t.Fatal("a complete reset reopened the stream")
	}
	if version := feed.version(PushTopicTeam); version != 10 {
		t.Fatalf("team %d after the holder's lower reset", version)
	}
	if version := feed.version(repo); version != 3 {
		t.Fatalf("repo %d after the holder's reset", version)
	}
	if notice := testPushAwait(t, team, "team's fetch"); notice.Version != 10 || !notice.Resync {
		t.Fatalf("team's fetch %+v", notice)
	}
	// a team hint lower still is ignored, as every hint at or below what is held is, and a higher one raises it
	if lane.ApplyHint(&protocol.PushHint{Seq: 1, Topic: PushTopicTeam, Version: 4, Kind: uint32(protocol.MessageType_MEMBERSHIP_CHANGED)}) {
		t.Fatal("the first hint after a reset reopened")
	}
	testPushHolderNoNotice(t, team)
	if lane.ApplyHint(&protocol.PushHint{Seq: 2, Topic: PushTopicTeam, Version: 11, Kind: uint32(protocol.MessageType_MEMBERSHIP_CHANGED)}) {
		t.Fatal("the next hint reopened")
	}
	if notice := testPushAwait(t, team, "team's hint"); notice.Version != 11 || notice.Resync || notice.Kind != uint32(protocol.MessageType_MEMBERSHIP_CHANGED) {
		t.Fatalf("team's hint %+v", notice)
	}
	if !feed.consistent() {
		t.Fatal("a lane's fall held a topic in alarm")
	}
	select {
	case event := <-events:
		t.Fatalf("a lane raised %+v", event)
	default:
	}
	if asks := testPushAskCount(feed); asks != asksBefore {
		t.Fatalf("a lane asked for versions: %d asks, %d before", asks, asksBefore)
	}
	// the floor is kept with the client's versions, so a restart never forgets it
	kept, err := loadPushVersions(feed.store)
	if err != nil || kept[PushTopicTeam] != 11 || kept[repo] != 3 {
		t.Fatalf("kept %v, %v", kept, err)
	}
}

type testPushBlockedStore struct {
	*testPushStore
	writerCount atomic.Int32
	started     chan struct{}
	release     chan struct{}
}

func newTestPushBlockedStore() *testPushBlockedStore {
	return &testPushBlockedStore{
		testPushStore: newTestPushStore(),
		started:       make(chan struct{}),
		release:       make(chan struct{}),
	}
}

func (self *testPushBlockedStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.testPushStore.Create(name)
	if err != nil || self.writerCount.Add(1) != 1 {
		return writer, err
	}
	return &testPushBlockedWriter{SidecarStoreWriter: writer, started: self.started, release: self.release}, nil
}

type testPushBlockedWriter struct {
	SidecarStoreWriter
	started chan struct{}
	release chan struct{}
}

func (self *testPushBlockedWriter) Commit() error {
	close(self.started)
	<-self.release
	return self.SidecarStoreWriter.Commit()
}

func TestPushHolderLaneKeepsTheLatestTeamVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newTestPushBlockedStore()
		feed, _ := newTestPushHolderFeed(t, store)
		lane := newPushHolderLane(feed, NewId())
		hintDone := make(chan struct{})
		go func() {
			defer close(hintDone)
			lane.ApplyHint(testPushHint(1, PushTopicTeam, 10))
		}()
		<-store.started

		verified := make(chan struct{})
		go func() {
			defer close(verified)
			feed.reconcile(PushTopicTeam, 11)
		}()
		synctest.Wait()
		close(store.release)
		<-hintDone
		<-verified

		kept, err := loadPushVersions(store)
		if err != nil || kept[PushTopicTeam] != 11 {
			t.Fatalf("team after concurrent updates: %v, %v", kept, err)
		}
	})
}

func TestPushHolderLaneDrainsWritesBeforeTheNextGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newTestPushBlockedStore()
		feed, _ := newTestPushHolderFeed(t, store)
		lane := newPushHolderLane(feed, NewId())
		hintDone := make(chan struct{})
		go func() {
			defer close(hintDone)
			lane.ApplyHint(testPushHint(1, PushTopicTeam, 10))
		}()
		<-store.started

		closed := make(chan struct{})
		go func() {
			defer close(closed)
			feed.close()
		}()
		synctest.Wait()
		select {
		case <-closed:
			t.Error("the feed closed with a version write in progress")
		default:
		}
		close(store.release)
		<-hintDone
		<-closed

		reopened, _ := newTestPushHolderFeed(t, store)
		if version := reopened.version(PushTopicTeam); version != 10 {
			t.Fatalf("team in next generation: %d, want 10", version)
		}
		newPushHolderLane(reopened, lane.HolderId()).ApplyHint(testPushHint(1, PushTopicTeam, 12))
		lane.ApplyHint(testPushHint(2, PushTopicTeam, 11))
		feed.reconcile(PushTopicTeam, 11)
		kept, err := loadPushVersions(store)
		if err != nil || kept[PushTopicTeam] != 12 {
			t.Fatalf("team after input to the closed generation: %v, %v", kept, err)
		}
	})
}

// A group's generations are durable too: a reset that shows one lower keeps it.
func TestPushHolderLaneNeverLowersAGroup(t *testing.T) {
	feed, lane, _ := newTestPushHolderLane(t)
	group := PushTopicGkmGroup(NewId())
	lane.ApplyResetPart(testPushPart(1, true, group, 1<<24+3))
	lane.Restart()
	lane.ApplyResetPart(testPushPart(2, true, group, 1<<24+1))
	if version := feed.version(group); version != 1<<24+3 {
		t.Fatalf("the group %d after a lower reset", version)
	}
	if !feed.consistent() {
		t.Fatal("a lane's fall held a group in alarm")
	}
}

// A clock's fall in a holder's complete reset is a gap: adopted, its subscribers told to fetch. A hint below it is not.
func TestPushHolderLaneAdoptsAClocksFallInAReset(t *testing.T) {
	feed, lane, _ := newTestPushHolderLane(t)
	repo := PushTopicEvs(NewId())
	notices := testPushHolderNotices(t, feed, PushTopicEvsPrefix)
	lane.ApplyResetPart(testPushPart(1, true))
	lane.ApplyHint(&protocol.PushHint{Seq: 1, Topic: repo, Version: 9})
	testPushAwait(t, notices, "the repo's hint")
	lane.ApplyHint(&protocol.PushHint{Seq: 2, Topic: repo, Version: 4})
	if version := feed.version(repo); version != 9 {
		t.Fatalf("a lower hint moved the repo to %d", version)
	}
	testPushHolderNoNotice(t, notices)

	lane.Restart()
	lane.ApplyResetPart(testPushPart(2, true, repo, 3, PushTopicGkm, 5))
	if version := feed.version(repo); version != 3 {
		t.Fatalf("the repo %d after a reset that showed it lower", version)
	}
	if notice := testPushAwait(t, notices, "the repo's fetch"); notice.Topic != repo || notice.Version != 3 || !notice.Resync {
		t.Fatalf("the repo's fetch %+v", notice)
	}
	if version := feed.version(PushTopicGkm); version != 5 {
		t.Fatalf("gkm %d", version)
	}
}

// A holder moves the topics it serves alone: a reset or hint naming api's core, dns, sock, mail, tls, compute or
// support moves nothing, and tells no one.
func TestPushHolderLaneMovesOnlyAHoldersTopics(t *testing.T) {
	feed, lane, _ := newTestPushHolderLane(t)
	foreign := []string{PushTopicCore, PushTopicDns, PushTopicSock, PushTopicMail, PushTopicTls, PushTopicCompute, PushTopicSupport}
	noticed := map[string]chan PushNotice{}
	part := testPushPart(1, true)
	for _, topic := range foreign {
		noticed[topic] = testPushHolderNotices(t, feed, topic)
		part.Versions = append(part.Versions, &protocol.TopicVersion{Topic: topic, Version: 50})
	}
	repo, group := PushTopicEvs(NewId()), PushTopicGkmGroup(NewId())
	for _, topic := range []string{repo, group, PushTopicGkm, PushTopicTeam, "evs:not-an-id"} {
		part.Versions = append(part.Versions, &protocol.TopicVersion{Topic: topic, Version: 7})
	}
	lane.ApplyResetPart(part)
	for seq, topic := range foreign {
		lane.ApplyHint(&protocol.PushHint{Seq: uint64(seq + 1), Topic: topic, Version: 60})
	}
	for _, topic := range foreign {
		if version := feed.version(topic); version != 0 {
			t.Errorf("a holder moved %s to %d", topic, version)
		}
		testPushHolderNoNotice(t, noticed[topic])
	}
	for _, topic := range []string{repo, group, PushTopicGkm, PushTopicTeam} {
		if version := feed.version(topic); version != 7 {
			t.Errorf("%s at %d, want 7", topic, version)
		}
	}
	if version := feed.version("evs:not-an-id"); version != 0 {
		t.Errorf("an id that does not parse moved to %d", version)
	}
}

func TestPushHolderLaneGapReopensNotVersions(t *testing.T) {
	feed, lane, _ := newTestPushHolderLane(t)
	repo := PushTopicEvs(NewId())
	// the resident's own seq stands apart: its hint 40 sets its baseline
	feed.applyHint(testPushHint(40, PushTopicSock, 2))
	asksBefore := testPushAskCount(feed)

	lane.Restart()
	if lane.ApplyResetPart(testPushPart(3, false, repo, 1)) {
		t.Fatal("a partial part reopened")
	}
	if version := feed.version(repo); version != 0 {
		t.Fatalf("a partial reset applied %d", version)
	}
	lane.ApplyResetPart(testPushPart(3, true))
	if version := feed.version(repo); version != 1 {
		t.Fatalf("the complete run applied %d", version)
	}
	for seq := uint64(1); seq <= 3; seq += 1 {
		if lane.ApplyHint(&protocol.PushHint{Seq: seq, Topic: repo, Version: 1 + seq}) {
			t.Fatalf("hint %d in order reopened", seq)
		}
	}
	// the gap reopens, its rise still applied
	if !lane.ApplyHint(&protocol.PushHint{Seq: 5, Topic: repo, Version: 9}) {
		t.Fatal("a seq gap did not reopen")
	}
	if version := feed.version(repo); version != 9 {
		t.Fatalf("the gap's rise not applied: %d", version)
	}
	// a repeated seq is a gap too
	lane.Restart()
	lane.ApplyResetPart(testPushPart(4, true))
	lane.ApplyHint(&protocol.PushHint{Seq: 6, Topic: repo, Version: 10})
	if !lane.ApplyHint(&protocol.PushHint{Seq: 6, Topic: repo, Version: 11}) {
		t.Fatal("a repeated seq did not reopen")
	}
	// another epoch inside a run reopens, applying nothing of either
	lane.Restart()
	lane.ApplyResetPart(testPushPart(5, false, repo, 20))
	if !lane.ApplyResetPart(testPushPart(6, true)) {
		t.Fatal("another epoch inside a run did not reopen")
	}
	if version := feed.version(repo); version != 11 {
		t.Fatalf("an abandoned run applied %d", version)
	}
	// a hint inside a run reopens
	lane.Restart()
	lane.ApplyResetPart(testPushPart(7, false))
	if !lane.ApplyHint(&protocol.PushHint{Seq: 1, Topic: repo, Version: 12}) {
		t.Fatal("a hint inside a run did not reopen")
	}
	// a run past MaxTopicCount reopens
	lane.Restart()
	settings := *feed.settings
	settings.MaxTopicCount = 2
	feed.stateLock.Lock()
	feed.machine.settings = &settings
	feed.stateLock.Unlock()
	if !lane.ApplyResetPart(testPushPart(8, false, PushTopicEvs(NewId()), 1, PushTopicEvs(NewId()), 1, PushTopicEvs(NewId()), 1)) {
		t.Fatal("a run past MaxTopicCount did not reopen")
	}
	// the resident's next hint 41 is no gap: the lane's seq is its own
	feed.applyHint(testPushHint(41, PushTopicSock, 3))
	if asks := testPushAskCount(feed); asks != asksBefore {
		t.Fatalf("versions asked: %d asks, %d before", asks, asksBefore)
	}
}

// A lane's inputs are not the machine's: a versions page begun before a holder's hint is not late for it.
func TestPushHolderLaneMakesNoPageLate(t *testing.T) {
	machine := testPushMachine()
	lane := &pushHolderLaneState{}
	repo := PushTopicEvs(NewId())
	inputCount := machine.inputCount
	machine.holderResetPart(lane, testPushPart(1, true, repo, 2))
	machine.holderHint(lane, &protocol.PushHint{Seq: 1, Topic: repo, Version: 3})
	if machine.inputCount != inputCount {
		t.Fatalf("a lane counted %d inputs", machine.inputCount-inputCount)
	}
	// a timely page judges team, which no holder lane touched, and keeps what the page omits
	machine.topicVersions[PushTopicTeam] = 9
	action := machine.reset(map[string]uint64{PushTopicTeam: 8}, inputCount)
	if len(action.alarms) != 1 || machine.topicVersions[repo] != 3 {
		t.Fatalf("the page's alarms %+v, the repo %d", action.alarms, machine.topicVersions[repo])
	}
}

func TestPushHolderLaneNotifiesSubscribers(t *testing.T) {
	feed, lane, _ := newTestPushHolderLane(t)
	repo := PushTopicEvs(NewId())
	notices := testPushHolderNotices(t, feed, PushTopicEvsPrefix)
	lane.ApplyResetPart(testPushPart(1, true, repo, 2))
	if notice := testPushAwait(t, notices, "reset notice"); notice.Topic != repo || notice.Version != 2 || !notice.Resync {
		t.Fatalf("reset notice %+v", notice)
	}
	lane.ApplyHint(&protocol.PushHint{Seq: 1, Topic: repo, Version: 3, Kind: 9, Hint: []byte{7}})
	if notice := testPushAwait(t, notices, "hint notice"); notice.Version != 3 || notice.Kind != 9 || string(notice.Hint) != "\x07" || notice.Resync {
		t.Fatalf("hint notice %+v", notice)
	}
	// a version at or below the one held tells no one, and a reset that shows what is held tells no one either
	lane.ApplyHint(&protocol.PushHint{Seq: 2, Topic: repo, Version: 3})
	lane.Restart()
	lane.ApplyResetPart(testPushPart(2, true, repo, 3))
	testPushHolderNoNotice(t, notices)
}

// For the external tests (storage_hints_test.go, storage_hints_net_test.go): a lane on a feed whose versions route
// never answers, with the feed's Subscribe, its version of a topic and the versions refetches asked of it.
type PushHolderTestLane struct {
	Lane *PushHolderLane
	feed *pushFeed
}

// Closed at t's cleanup.
func NewPushHolderTestLane(t testing.TB) *PushHolderTestLane {
	t.Helper()
	feed, lane, _ := newTestPushHolderLane(t)
	return &PushHolderTestLane{Lane: lane, feed: feed}
}

// Subprotocol.Subscribe's shape, on the feed.
func (self *PushHolderTestLane) Subscribe(topic string, callback PushNoticeFunction) (remove func(), err error) {
	return self.feed.subscribe(topic, callback)
}

// The version applied for topic, 0 when none.
func (self *PushHolderTestLane) Version(topic string) uint64 {
	return self.feed.version(topic)
}

// The versions refetches asked of the feed.
func (self *PushHolderTestLane) RefetchAskCount() uint64 {
	return testPushAskCount(self.feed)
}

// A device that went over to another store, its own new island once the network's store left it or one it joined, counted
// team by the other log, whose position stands above every entry of this one for a while. Once its follower read this log
// to its end at the holder the position falls there and is kept so, and the next entry's hint has the follower read it:
// it waited for its hourly follow (HOME-6, whose island never showed the person the store indexer they had named).
func TestPushHolderTeamFallsToTheLogOfTheStoreInUse(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	tip := world.net.n
	feed, _ := newTestPushHolderFeed(t, newTestPushStore())
	if newPushHolderLane(feed, NewId()).ApplyResetPart(testPushPart(1, true, PushTopicTeam, int(tip)+20)) {
		t.Fatal("the other store's reset reopened its stream")
	}
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Projection = &testConfigHolderProjection{reader: world.projection}
		args.holderCovered = func(version uint64) bool { return feed.lowerTo(PushTopicTeam, version) }
	})
	remove, err := feed.subscribe(PushTopicTeam, client.ReceiveNotice)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	world.caughtUp(client)
	lane := newPushHolderLane(feed, NewId())
	if lane.ApplyResetPart(testPushPart(7, true, PushTopicTeam, int(tip))) {
		t.Fatal("the store's reset reopened its stream")
	}
	testConfigRollbackFollow(t, client, nil)
	if version := feed.version(PushTopicTeam); version != tip {
		t.Fatalf("team %d once the log was read to its end at %d", version, tip)
	}
	if kept, err := loadPushVersions(feed.store); err != nil || kept[PushTopicTeam] != tip {
		t.Fatalf("kept %v, %v", kept, err)
	}

	world.net.admitMember(world.net.owner, testConfigId("d"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	if lane.ApplyHint(testPushHint(1, PushTopicTeam, world.net.n)) {
		t.Fatal("the next entry's hint reopened the stream")
	}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	// asks for no follow of its own
	if _, err := client.WaitPast(ctx, tip); err != nil {
		t.Fatalf("the next entry was not read at its hint: %v", err)
	}
	if version := feed.version(PushTopicTeam); version != world.net.n {
		t.Fatalf("team %d after the hint of %d", version, world.net.n)
	}
}

// The position stays where the log's end says nothing of it: where api serves the log, which judges its own falls, and
// where a hint of this log names an entry that the holder does not serve yet.
func TestPushHolderTeamStaysAboveALogThatMayGoOn(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	tip := world.net.n
	for _, c := range []struct {
		byHolder bool
		hinted   bool
	}{{}, {byHolder: true, hinted: true}} {
		feed, _ := newTestPushHolderFeed(t, newTestPushStore())
		client := world.clientWith(nil, func(args *ConfigClientArgs) {
			args.Store = nil
			if c.byHolder {
				args.Projection = &testConfigHolderProjection{reader: world.projection}
			}
			args.holderCovered = func(version uint64) bool { return feed.lowerTo(PushTopicTeam, version) }
		})
		if c.hinted {
			client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: tip + 3})
		}
		// past the client's own first follow, which may have ended before that hint
		testConfigRollbackFollow(t, client, nil)
		if newPushHolderLane(feed, NewId()).ApplyResetPart(testPushPart(1, true, PushTopicTeam, int(tip)+3)) {
			t.Fatal("a complete reset reopened the stream")
		}
		testConfigRollbackFollow(t, client, nil)
		if version := feed.version(PushTopicTeam); version != tip+3 || client.Pin().GetVersion() != tip {
			t.Errorf("%+v: team %d, the log read to %d", c, version, client.Pin().GetVersion())
		}
	}
}
