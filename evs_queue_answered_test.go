//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// evs's refusal of a push with code, as evs first answers one: not marked recorded, which only a later retry's answer is.
func evsQueueTestRefusal(code protocol.EvsRefusalCode) *evsTestRefusal {
	status, _ := EvsRefusalStatus(code)
	return &evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: code}}
}

// evs's answer to an attempt that a fence of its ref's head ended, none of it applied.
func evsQueueTestFenced() *evsTestRefusal {
	refusal := evsQueueTestRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	refusal.reply.Outcome = protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN
	return refusal
}

// Requires that nothing waits in the queue.
func (self *evsQueueTestWriter) requireNoneWaits(t *testing.T, what string) {
	t.Helper()
	if status, err := self.test.client.QueueStatus(); err != nil || status.Count != 0 {
		t.Fatalf("%s: the queue's status %+v, %v", what, status, err)
	}
}

// Calls after once the next push that evs answers with status is answered.
func (self *evsQueueTestWriter) afterAnswer(status int, after func()) {
	transport, done := self.holder.next, false
	self.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		response, err := transport.RoundTrip(request)
		if !done && err == nil && response.StatusCode == status && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
			done = true
			after()
		}
		return response, err
	})
}

// A save's first send gets no answer, and evs refuses the same push as it is sent again, a mapper having moved the ref to
// another path epoch between the two. That refusal ends both sends (I-EVS-3), so the save goes again at once under a new
// push id. It went to the queue as a push that lost its answer, and waited 25 minutes for a history that never shows it.
func TestEvsQueueSavesAgainWhatEvsRefusedAfterALostAnswer(t *testing.T) {
	for _, test := range []struct {
		name string
		// what the second send meets, nil for the cut-over itself
		refusal *evsTestRefusal
	}{
		{name: "path epoch"},
		{name: "closed gate", refusal: evsQueueTestRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED)},
		{name: "stale segment", refusal: evsQueueTestRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE)},
		{name: "a directory made meanwhile", refusal: evsQueueTestOvertakenRefusal()},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			writer.gkm.newest, writer.world.generation = 2, 2
			writer.commit(t, "seed.txt", []byte("seed"))
			before := len(writer.server.postedPushIds(t))
			writer.refuseNext(evsQueueTestFenced())
			if test.refusal == nil {
				writer.cutOverAtPushes(2)
			} else {
				writer.refuseNext(test.refusal)
			}
			result, err := writer.writeWith(t, "note.txt", []byte("the last version"), nil)
			if err != nil || result.Queued != nil {
				t.Fatalf("the save did not land: %+v, %v", result, err)
			}
			pushIds := writer.server.postedPushIds(t)[before:]
			if len(pushIds) != 3 || pushIds[0] != pushIds[1] || pushIds[1] == pushIds[2] || result.PushId != pushIds[2] {
				t.Fatalf("the save went as pushes %v and landed as %s", pushIds, result.PushId)
			}
			writer.requireNoneWaits(t, "a save that landed")
			writer.requireRead(t, "note.txt", []byte("the last version"))
		})
	}
}

// evs refuses a save's push, and the holder goes away before the save is built again. The refused push has no outcome left
// to wait for: the first round with the holder back writes the save once, whether the save or a round met the refusal.
func TestEvsQueueKeepsNoRefusedPushOpenWhereItsRebuildFails(t *testing.T) {
	for _, delivered := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		writer.commit(t, "seed.txt", []byte("seed"))
		refuse := func() {
			writer.refuseNext(evsQueueTestRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE))
			writer.afterAnswer(http.StatusConflict, writer.holder.goAway)
		}
		var queueId Id
		if delivered {
			writer.holder.goAway()
			queueId = writer.queue(t, "note.txt", []byte("the last version"), 1, nil)
			writer.holder.comeBack()
			refuse()
			if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, ErrEvsHolderOffline) {
				t.Fatalf("the round whose holder left: %v", err)
			}
		} else {
			refuse()
			queueId = writer.queue(t, "note.txt", []byte("the last version"), 1, nil)
		}
		writer.requireStillWaits(t, queueId)
		writer.restart(t)
		writer.holder.comeBack()
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("delivered %t: the first round with the holder back: %v", delivered, err)
		}
		writer.requireCommittedOnceInOrder(t, queueId)
		writer.requireRead(t, "note.txt", []byte("the last version"))
	}
}

// A store too busy for each send of a save says that it applied nothing. The save waits in the queue, and the first round
// after the store has time writes it, rather than the one after its first push can no longer land.
func TestEvsQueueDeliversWhatABusyStoreAppliedNothingOf(t *testing.T) {
	for _, code := range []protocol.EvsRefusalCode{
		protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY,
	} {
		writer := newEvsQueueTestWriter(t)
		writer.commit(t, "seed.txt", []byte("seed"))
		writer.test.client.settings.PushRetryCount = 1
		writer.refuseNext(evsQueueTestRefusal(code), evsQueueTestRefusal(code))
		queueId := writer.queue(t, "note.txt", []byte("the last version"), 1, nil)
		writer.requireStillWaits(t, queueId)
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("%s: the round after the store was busy: %v", code, err)
		}
		writer.requireCommittedOnceInOrder(t, queueId)
	}
}

// One send of a save has no answer and the next says that nothing was applied, which speaks for itself alone: the push may
// have landed, so it stays open and no other one goes.
func TestEvsQueueKeepsAPushOpenThatOnlyItsLastSendAnswered(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	writer.test.client.settings.PushRetryCount = 1
	writer.refuseNext(evsQueueTestFenced(), evsQueueTestRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE))
	queueId := writer.queue(t, "note.txt", []byte("the last version"), 1, nil)
	posted := writer.postedStatementCount()
	if record := writer.waitingRecord(t, queueId); len(record.Attempts) != 1 {
		t.Fatalf("a push that may have landed is kept as %d attempts", len(record.Attempts))
	}
	if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueuePending) || writer.postedStatementCount() != posted {
		t.Fatalf("a round with that push open: %v, %d more sends", err, writer.postedStatementCount()-posted)
	}
}

// A push that never reached the holder goes again as it was signed, and evs refuses it for what changed meanwhile: a
// cut-over to another path epoch, or its statement's own time. The same round plans the save afresh and writes it.
func TestEvsQueuePlansARefusedReplayAgainInItsRound(t *testing.T) {
	for _, stale := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		writer.gkm.newest, writer.world.generation = 2, 2
		writer.commit(t, "seed.txt", []byte("seed"))
		transport, unreached := writer.holder.next, 1
		writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			if 0 < unreached && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
				unreached -= 1
				request.Body.Close()
				return nil, &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline}
			}
			return transport.RoundTrip(request)
		})
		queueId := writer.queue(t, "note.txt", []byte("the last version"), 1, nil)
		before := len(writer.server.postedPushIds(t))
		if stale {
			writer.refuseNext(evsQueueTestRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE))
		} else {
			writer.cutOverAtPushes(2)
		}
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("stale %t: the round that sends the push again: %v", stale, err)
		}
		if pushIds := writer.server.postedPushIds(t)[before:]; len(pushIds) != 2 || pushIds[0] == pushIds[1] {
			t.Fatalf("stale %t: the save went as pushes %v", stale, pushIds)
		}
		writer.requireCommittedOnceInOrder(t, queueId)
		writer.requireRead(t, "note.txt", []byte("the last version"))
	}
}

// Only evs's refusal of the push itself ends the sends before it: not an answer that refuses nothing, one that names no
// push or another, one with a code this release does not know, nor what evs says of a repo between two stores.
func TestEvsRefusalEndsSends(t *testing.T) {
	pushId, other := NewEvsPushId(), NewEvsPushId()
	refusal := func(code protocol.EvsRefusalCode, change func(refusal *EvsError)) error {
		status, _ := EvsRefusalStatus(code)
		err := &EvsError{Status: status, Code: code, PushId: &pushId}
		if change != nil {
			change(err)
		}
		return err
	}
	epoch := protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH
	for _, test := range []struct {
		name string
		err  error
		ends bool
	}{
		{name: "settled by the head", err: refusal(epoch, nil), ends: true},
		{name: "recorded in the head", err: refusal(protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, nil), ends: true},
		{name: "no push named", err: refusal(epoch, func(refusal *EvsError) { refusal.PushId = nil })},
		{name: "another push", err: refusal(epoch, func(refusal *EvsError) { refusal.PushId = &other })},
		{name: "unknown outcome", err: refusal(protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, func(refusal *EvsError) { refusal.OutcomeUnknown = true })},
		{name: "busy", err: refusal(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY, nil)},
		{name: "parts missing", err: refusal(protocol.EvsRefusalCode_EVS_REFUSAL_PARTS_MISSING, nil)},
		{name: "moving", err: refusal(protocol.EvsRefusalCode_EVS_REFUSAL_MOVING, nil)},
		{name: "moved", err: refusal(protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, nil)},
		{name: "arriving", err: refusal(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, nil)},
		{name: "a later release's code", err: refusal(127, nil)},
		{name: "no answer", err: errEvsQueueTestLost},
		{name: "an earlier send open", err: &evsUnsettledPushError{cause: refusal(epoch, nil)}},
	} {
		if ends := evsRefusalEndsSends(test.err, pushId); ends != test.ends {
			t.Errorf("%s: ends the earlier sends: %t", test.name, ends)
		}
	}
}

// What the log says of a push with no answer names evs's code and never the holder.
func TestEvsQueueLostReasonNamesNoHolder(t *testing.T) {
	away := &EvsHolderOfflineError{HolderId: evsTestId("holder"), Holder: "desk", Err: ErrStorageHolderOffline, Unanswered: true}
	unknown := &EvsError{Status: http.StatusServiceUnavailable, Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, OutcomeUnknown: true}
	for _, test := range []struct {
		err  error
		want string
	}{
		{err: &evsUnsettledPushError{cause: away}, want: "the holder is away"},
		{err: &evsUnsettledPushError{cause: unknown}, want: "evs refused: 503 EVS_REFUSAL_UNAVAILABLE (outcome unknown)"},
		{err: &evsUnsettledPushError{cause: errors.New("dial desk.example")}, want: "no answer"},
	} {
		if reason := evsQueueLostReason(test.err); reason != test.want || bytes.Contains([]byte(reason), []byte("desk")) {
			t.Errorf("%v is logged as %q", test.err, reason)
		}
	}
}
