//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A push git was told ok for while the store's device was away, and the store that takes it no more once it is back.

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Pushes accepted while the store's device was away meet a full or a busy store as it comes back. Each try says so, with
// no attempt left that the history would be asked of for its statement's whole bound, so that the write queue lets what
// makes room past it; the mount's own queue asks no sooner than that queue does, a ref behind the first asks for no try,
// and at the first try with room all of them land.
func TestEvsLocalReceivePushMadeAwayWaitsForRoom(t *testing.T) {
	ctx := t.Context()
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
		next: &evsTestTransport{handler: publisher.writer.server}, holderId: evsTestId("full holder"), genesis: [32]byte{1},
	}}
	writer.hold(t)
	client, git := writer.test.client, receiver.mount.receiver
	client.settings.PushRetryCount = 0
	names := []string{"main", string(EvsOwnedRefName(client.args.Identity().SidecarId, "behind"))}
	refIds := []Id{publisher.ref(names[0]).refId, publisher.ref(names[1]).refId}
	writer.holder.goAway()
	dir := receiver.clone()
	for _, name := range names {
		receiver.commit(dir, map[string]string{"a.txt": name + "\n"})
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+name); !ok {
			t.Fatalf("the push of %s away from the holder: %s", name, out)
		}
	}
	writer.holder.comeBack()
	refuse := func(refusal *evsTestRefusal) {
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		writer.server.pushRefusals = []*evsTestRefusal{refusal}
	}
	full := func(limitKey string) *evsTestRefusal {
		return &evsTestRefusal{status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, Quota: &protocol.EvsQuotaRefusal{LimitKey: limitKey, Limit: 73, Used: 80},
		}}
	}
	for _, refusal := range []*evsTestRefusal{
		{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}},
		full(QuotaLimitKeyStoreDisk), full(QuotaLimitKeyStoreCap),
	} {
		refuse(refusal)
		if err := client.DeliverQueue(ctx); !IsEvsRefusal(err, refusal.reply.GetCode()) {
			t.Fatalf("a round refused with %s: %v", refusal.reply.GetCode(), err)
		}
		if journal, err := git.engine.state.journal(refIds[0]); err != nil || len(journal.Attempts) != 0 {
			t.Fatalf("after %s the journal holds %+v, %v", refusal.reply.GetCode(), journal, err)
		}
	}

	queue := client.writeQueue()
	select {
	case <-queue.wake:
	default:
	}
	refuse(full(QuotaLimitKeyStoreDisk))
	posted := publisher.posted()
	for _, refId := range refIds {
		git.queue(refId, 0)
	}
	git.queueRound(ctx)
	if sent := publisher.posted() - posted; sent != 1 {
		t.Errorf("a round of the mount's queue sent %d pushes", sent)
	}
	if due, next := git.dueQueue(); len(due) != 0 || next.Before(writer.test.clock.Now().Add(client.settings.QueueRetryInterval)) {
		t.Errorf("%d refs are due now, and the next in %s", len(due), next.Sub(writer.test.clock.Now()))
	}
	select {
	case <-queue.wake:
		t.Error("a ref behind the push that waits for room asks for another try of it")
	default:
	}

	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatalf("a round with room: %v", err)
	}
	for _, name := range names {
		if version := receiver.headVersion(name); version != 1 {
			t.Errorf("%s is at version %d once there is room", name, version)
		}
	}
	if statuses, err := git.JournalStatus(); err != nil || len(statuses) != 0 {
		t.Errorf("the journal %+v, %v", statuses, err)
	}
}
