//go:build !js

// A holder lane (push_holder.go): rises alone on the shared versions, its own seq, a durable team never lowered and
// no alarm, and never GET /sidecar/sync/versions, a gap or an abandoned run reopening its stream instead.

package sidecar

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A feed whose versions route counts its calls past the start refetch and never answers, and a lane on it.
func newTestPushHolderLane(t *testing.T) (*pushFeed, *PushHolderLane, *atomic.Int64, chan SidecarEvent) {
	t.Helper()
	events := make(chan SidecarEvent, 16)
	calls := &atomic.Int64{}
	feed, err := newPushFeed(t.Context(), DefaultPushClientSettings(), newTestPushStore(), newTestEnvelopeClock(), NewNoopLogger(), func(event SidecarEvent) {
		events <- event
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		calls.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(feed.close)
	return feed, newPushHolderLane(feed, NewId()), calls, events
}

// The asks the feed has queued for versions: none may come from a lane.
func testPushAskCount(feed *pushFeed) uint64 {
	asks, _ := feed.asks.Get()
	return asks.askCount
}

func TestPushHolderLaneNeverLowersTeam(t *testing.T) {
	feed, lane, _, events := newTestPushHolderLane(t)
	repo := PushTopicEvs(NewId())
	// the resident's reset holds team at 10
	feed.applyResetPart(testPushPart(1, true, PushTopicTeam, 10))
	asksBefore := testPushAskCount(feed)

	// the holder's reset shows team at 5 and the repo at 3: the repo rises, team stays
	if lane.ApplyResetPart(testPushPart(7, true, PushTopicTeam, 5, repo, 3)) {
		t.Fatal("a complete reset reopened the stream")
	}
	if version := feed.version(PushTopicTeam); version != 10 {
		t.Fatalf("team %d after the holder's lower reset", version)
	}
	if version := feed.version(repo); version != 3 {
		t.Fatalf("repo %d after the holder's reset", version)
	}
	// a team hint lower still, then a higher one
	if lane.ApplyHint(&protocol.PushHint{Seq: 1, Topic: PushTopicTeam, Version: 4}) {
		t.Fatal("the first hint after a reset reopened")
	}
	if version := feed.version(PushTopicTeam); version != 10 {
		t.Fatalf("team %d after a lower hint", version)
	}
	lane.ApplyHint(&protocol.PushHint{Seq: 2, Topic: PushTopicTeam, Version: 11})
	if version := feed.version(PushTopicTeam); version != 11 {
		t.Fatalf("team %d after a higher hint", version)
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
}

func TestPushHolderLaneGapReopensNotVersions(t *testing.T) {
	feed, lane, _, _ := newTestPushHolderLane(t)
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
	// another epoch inside a run reopens
	lane.Restart()
	lane.ApplyResetPart(testPushPart(4, false, repo, 10))
	if !lane.ApplyResetPart(testPushPart(5, true)) {
		t.Fatal("another epoch inside a run did not reopen")
	}
	// a hint inside a run reopens
	lane.Restart()
	lane.ApplyResetPart(testPushPart(6, false))
	if !lane.ApplyHint(&protocol.PushHint{Seq: 1, Topic: repo, Version: 12}) {
		t.Fatal("a hint inside a run did not reopen")
	}
	// the resident's next hint 41 is no gap: the lane's seq is its own
	feed.applyHint(testPushHint(41, PushTopicSock, 3))
	if asks := testPushAskCount(feed); asks != asksBefore {
		t.Fatalf("versions asked: %d asks, %d before", asks, asksBefore)
	}
}

func TestPushHolderLaneNotifiesSubscribers(t *testing.T) {
	feed, lane, _, _ := newTestPushHolderLane(t)
	repo := PushTopicEvs(NewId())
	notices := make(chan PushNotice, 8)
	remove, err := feed.subscribe(PushTopicEvsPrefix, func(notice PushNotice) { notices <- notice })
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	lane.ApplyResetPart(testPushPart(1, true, repo, 2))
	if notice := testPushAwait(t, notices, "reset notice"); notice.Topic != repo || notice.Version != 2 || !notice.Resync {
		t.Fatalf("reset notice %+v", notice)
	}
	lane.ApplyHint(&protocol.PushHint{Seq: 1, Topic: repo, Version: 3, Kind: 9, Hint: []byte{7}})
	if notice := testPushAwait(t, notices, "hint notice"); notice.Version != 3 || notice.Kind != 9 || string(notice.Hint) != "\x07" {
		t.Fatalf("hint notice %+v", notice)
	}
	// a version at or below the one held tells no one
	lane.ApplyHint(&protocol.PushHint{Seq: 2, Topic: repo, Version: 3})
	select {
	case notice := <-notices:
		t.Fatalf("a stale hint noticed %+v", notice)
	default:
	}
}

// For storage_hints_net_test.go: a lane on a feed whose versions route never answers, and the feed's version of a
// topic.
func NewTestPushHolderLane(t *testing.T) (*PushHolderLane, func(topic string) uint64) {
	feed, lane, _, _ := newTestPushHolderLane(t)
	return lane, feed.version
}
