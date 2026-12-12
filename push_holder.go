//go:build !ios_extension

// A holder lane of the push feed (§6.8's Local stores, §9.9's hints stream; D-PROTO-24): a Community device takes
// its store's hints from the holder over evs/store's kind 2 stream (storage_hints.go's dialer), not from api, and
// each holder's stream feeds the client's one machine (push_state.go) through a lane of its own:
//
//	seq       the lane's own: a stream numbers its hints after its reset, apart from the resident's, and a hint that is
//	          not the last plus one, or one inside an open run, answers reopen
//	topics    the ones a holder serves alone, evs:<repo_id>, gkm, gkm:<group_id> and team; a holder's frame naming
//	          any other, api's core or dns say, moves nothing
//	versions  shared with the resident's and the poll's, so a subscriber hears each topic once, from whichever
//	          source raised it first; a rise applies, a hint at or below what is held is ignored, a clock's fall in a
//	          complete reset is adopted as a gap, and a durable topic, team among them, is never lowered: a reset that
//	          shows one lower tells its subscribers to fetch it, and its owner judges the holder's state against its
//	          pins (I-16), since no versions page covers a holder's topic and the lane raises no alarm
//	resync    a lane never calls GET /sidecar/sync/versions: its gap or its abandoned run answers reopen, and its
//	          dialer closes the stream and opens another, whose reset carries what moved (a holder that must reset
//	          closes the stream, STORAGE-814.md section 7's reading)
//
// The lane's state is the feed's, under its lock; its subscribers' callbacks run on the caller's goroutine, the
// dialer's, and must not block. Safe for concurrent use, though one dialer feeds one lane in order.

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol"
)

// See the file header.
type PushHolderLane struct {
	feed     *pushFeed
	holderId Id
	// under feed.stateLock
	state pushHolderLaneState
}

// A lane on feed for holderId's stream.
func newPushHolderLane(feed *pushFeed, holderId Id) *PushHolderLane {
	return &PushHolderLane{feed: feed, holderId: holderId}
}

// The holder whose stream feeds the lane.
func (self *PushHolderLane) HolderId() Id {
	return self.holderId
}

// A stream to the holder opened, or the last was lost: the lane's run and seq start over, its next reset setting
// them.
func (self *PushHolderLane) Restart() {
	self.feed.stateLock.Lock()
	defer self.feed.stateLock.Unlock()
	self.state.restart()
}

// One PushReset part from the holder. Whether its stream is to be reopened.
func (self *PushHolderLane) ApplyResetPart(part *protocol.PushReset) (reopen bool) {
	return self.feed.apply(func(machine *pushMachine) *pushAction {
		return machine.holderResetPart(&self.state, part)
	}).reopenHolder
}

// One PushHint from the holder. Whether its stream is to be reopened.
func (self *PushHolderLane) ApplyHint(hint *protocol.PushHint) (reopen bool) {
	return self.feed.apply(func(machine *pushMachine) *pushAction {
		return machine.holderHint(&self.state, hint)
	}).reopenHolder
}
