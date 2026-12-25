//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// An owned ref's queue at a limit (DESIGN-DETAILS 8.2.8's queue row): a limit of the network's plan holds it, in words
// `ur evs status` shows, where it used to seal and send the same push again every QueueInterval for as long as the limit
// stood, shown nowhere; want of room where the repo is kept holds nothing, and the push lands by itself once there is
// room.

package sidecar

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One owned ref whose first commit waits in its queue, and evs's next answer to a push.
type evsTestQueuedRef struct {
	publisher *evsTestPublisher
	receiver  *evsTestReceiver
	name      string
	refId     Id
}

// The ref pushed and queued, with nothing sent to evs yet.
func newEvsTestQueuedRef(t *testing.T) *evsTestQueuedRef {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	name := string(EvsOwnedRefName(publisher.writer.test.client.args.Identity().SidecarId, "limited"))
	dir := receiver.clone()
	receiver.commit(dir, map[string]string{"a.txt": "at a limit\n"})
	if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+name); !ok {
		t.Fatalf("the push: %s", out)
	}
	return &evsTestQueuedRef{publisher: publisher, receiver: receiver, name: name, refId: publisher.ref(name).refId}
}

// Has evs refuse the next push with refusal.
func (self *evsTestQueuedRef) refuseNext(refusal *evsTestRefusal) {
	server := self.publisher.writer.server
	server.stateLock.Lock()
	defer server.stateLock.Unlock()
	server.pushRefusals = []*evsTestRefusal{refusal}
}

// A push refused at the plan's limit, or for a payment, is held with its reason and not sent again by itself. ur's
// retry sends it once the limit is lifted.
func TestEvsLocalReceiveQueueHeldAtThePlansLimit(t *testing.T) {
	ctx := context.Background()
	for _, refusal := range []*evsTestRefusal{
		{status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, Quota: &protocol.EvsQuotaRefusal{LimitKey: "storage_bytes", Limit: 73, Used: 80},
		}},
		{status: http.StatusPaymentRequired, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT}},
	} {
		code := strings.TrimPrefix(refusal.reply.GetCode().String(), "EVS_REFUSAL_")
		queued := newEvsTestQueuedRef(t)
		queued.refuseNext(refusal)
		receiver := queued.receiver.mount.receiver
		if err := receiver.publishQueued(ctx, queued.refId); err != nil {
			t.Errorf("%s: the queue answered %v, not a hold", code, err)
			continue
		}
		statuses, err := receiver.JournalStatus()
		if err != nil || len(statuses) != 1 || !strings.HasPrefix(statuses[0].HoldCode, code) {
			t.Errorf("%s: the hold %+v, %v", code, statuses, err)
			continue
		}
		posted := queued.publisher.posted()
		if err := receiver.publishQueued(ctx, queued.refId); err != nil || queued.publisher.posted() != posted {
			t.Errorf("%s: a held queue sent %d pushes: %v", code, queued.publisher.posted()-posted, err)
		}
		if released, err := receiver.Retry(ctx, nil); err != nil || len(released) != 1 {
			t.Errorf("%s: retry released %q %v", code, released, err)
		}
		if err := receiver.publishQueued(ctx, queued.refId); err != nil || queued.receiver.headVersion(queued.name) != 1 {
			t.Errorf("%s: the retried push reached version %d: %v", code, queued.receiver.headVersion(queued.name), err)
		}
	}
}

// A push refused because the store's disk or the cluster is full is no hold: the queue sends it again by itself after
// its interval, and it lands once there is room.
func TestEvsLocalReceiveQueueWaitsForRoom(t *testing.T) {
	ctx := context.Background()
	for _, refusal := range []*evsTestRefusal{
		{status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, Quota: &protocol.EvsQuotaRefusal{LimitKey: QuotaLimitKeyStoreDisk, Limit: 73, Used: 80},
		}},
		{status: http.StatusInsufficientStorage, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL}},
	} {
		code := refusal.reply.GetCode()
		queued := newEvsTestQueuedRef(t)
		queued.refuseNext(refusal)
		receiver := queued.receiver.mount.receiver
		// the queue's round takes the push off once it is due
		queued.publisher.writer.test.clock.advance(receiver.settings.QueueFirstDelay)
		if due, _ := receiver.dueQueue(); !slices.Equal(due, []Id{queued.refId}) {
			t.Errorf("%s: the refs due after the first delay are %v", code, due)
		}
		asked := receiver.clock.Now()
		if err := receiver.publishQueued(ctx, queued.refId); err != nil {
			t.Errorf("%s: the queue answered %v", code, err)
			continue
		}
		if statuses, err := receiver.JournalStatus(); err != nil || len(statuses) != 1 || statuses[0].HoldCode != "" {
			t.Errorf("%s: the journal %+v, %v", code, statuses, err)
		}
		// asked again by itself, and not at once
		if due, next := receiver.dueQueue(); len(due) != 0 || next.Sub(asked) < receiver.client.settings.QueueRetryInterval-time.Second {
			t.Errorf("%s: %d refs due now, the next in %s", code, len(due), next.Sub(asked))
		}
		if err := receiver.publishQueued(ctx, queued.refId); err != nil || queued.receiver.headVersion(queued.name) != 1 {
			t.Errorf("%s: the push with room reached version %d: %v", code, queued.receiver.headVersion(queued.name), err)
		}
	}
}

// A push to a repo that was deleted waits QueueRetryInterval from one try to the next, whether this device's state says
// so, when nothing is built or sent, or evs alone while the state trails. The repo restored, the push goes by itself.
func TestEvsLocalReceiveQueueWaitsForADeletedRepo(t *testing.T) {
	ctx := context.Background()
	for _, stateSaysSo := range []bool{true, false} {
		queued := newEvsTestQueuedRef(t)
		receiver, clock := queued.receiver.mount.receiver, queued.publisher.writer.test.clock
		repo, posted := queued.publisher.writer.world.config.repo, queued.publisher.posted()
		if stateSaysSo {
			repo.Deletion = &protocol.AclRepoDeletionRow{DeletionId: evsTestId("deletion").Bytes(), DeletedAt: 3}
		} else {
			queued.refuseNext(&evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED}})
		}
		clock.advance(receiver.settings.QueueFirstDelay)
		receiver.queueRound(ctx)
		if due, next := receiver.dueQueue(); len(due) != 0 || next.Before(clock.Now().Add(receiver.settings.QueueRetryInterval)) {
			t.Errorf("state %t: %d refs due now, the next in %s", stateSaysSo, len(due), next.Sub(clock.Now()))
		}
		if stateSaysSo && queued.publisher.posted() != posted {
			t.Error("a push to a repo known to be deleted was sent")
		}
		if statuses, err := receiver.JournalStatus(); err != nil || len(statuses) != 1 || statuses[0].HoldCode != "" {
			t.Errorf("state %t: the journal %+v, %v", stateSaysSo, statuses, err)
		}
		repo.Deletion = nil
		clock.advance(receiver.settings.QueueRetryInterval)
		receiver.queueRound(ctx)
		if version := queued.receiver.headVersion(queued.name); version != 1 {
			t.Errorf("state %t: the push after the restore reached version %d", stateSaysSo, version)
		}
	}
}

// A push to a shredded repo is held with its reason and not sent again.
func TestEvsLocalReceiveQueueHeldForAShreddedRepo(t *testing.T) {
	ctx := context.Background()
	queued := newEvsTestQueuedRef(t)
	queued.refuseNext(&evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING}})
	receiver := queued.receiver.mount.receiver
	if err := receiver.publishQueued(ctx, queued.refId); err != nil {
		t.Fatalf("the queue answered %v, not a hold", err)
	}
	if statuses, err := receiver.JournalStatus(); err != nil || len(statuses) != 1 || statuses[0].HoldCode != "SHREDDING" {
		t.Fatalf("the hold %+v, %v", statuses, err)
	}
	posted := queued.publisher.posted()
	if err := receiver.publishQueued(ctx, queued.refId); err != nil || queued.publisher.posted() != posted {
		t.Fatalf("a held queue sent %d pushes: %v", queued.publisher.posted()-posted, err)
	}
}
