//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The write queue at a holder with no room, its store at its cap or its disk full: what waits stays, uncounted and
// with its content, however many rounds the holder refuses, shown as waiting on the device that made it, and lands once
// when there is room.

package sidecar

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The two answers of a holder with no room: a push's own refusal, recorded, and an upload's, which refuses nothing.
var evsQueueTestFullRefusals = map[string]*evsTestRefusal{
	"recorded": {status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{
		Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, Recorded: true,
		Quota: &protocol.EvsQuotaRefusal{LimitKey: QuotaLimitKeyStoreDisk, Limit: 1 << 30},
	}},
	"not recorded": {status: http.StatusTooManyRequests, reply: &protocol.EvsRefusalReply{
		Code:  protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED,
		Quota: &protocol.EvsQuotaRefusal{LimitKey: QuotaLimitKeyStoreCap, Limit: 1 << 30, Used: 1 << 30},
	}},
}

// A saved file and one saved after it, through more refusals than QueueFailureCount and a restart.
func TestEvsQueueKeepsAChangeWhileTheHolderIsFull(t *testing.T) {
	for name, refusal := range evsQueueTestFullRefusals {
		t.Run(name, func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			writer.test.client.settings.QueueFailureCount = 2
			writer.commit(t, "out/seed.txt", []byte("seed"))
			writer.holder.goAway()
			firstId := writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
			nextId := writer.queue(t, "out/b.txt", []byte("b"), 2, nil)
			writer.holder.comeBack()
			refuse := func(count int) {
				writer.server.stateLock.Lock()
				defer writer.server.stateLock.Unlock()
				writer.server.pushRefusals = nil
				for range count {
					writer.server.pushRefusals = append(writer.server.pushRefusals,
						&evsTestRefusal{status: refusal.status, reply: proto.Clone(refusal.reply).(*protocol.EvsRefusalReply)})
				}
			}
			for round := range 5 {
				refuse(writer.test.client.settings.PushRetryCount + 1)
				if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
					t.Fatalf("round %d delivered to a full holder", round)
				}
				for _, id := range []Id{firstId, nextId} {
					if entry := writer.entry(t, id); entry.State != EvsQueueWaiting {
						t.Fatalf("round %d: %+v", round, entry)
					}
				}
				if round == 2 {
					writer.restart(t)
					writer.test.client.settings.QueueFailureCount = 2
				}
			}
			// what the person sees on this device, which holds no store itself
			status, err := writer.test.client.QueueStatus()
			if err != nil || status.Count != 2 || status.Refused != 0 || status.Text != "2 changes waiting for desk" {
				t.Fatalf("the status: %+v, %v", status, err)
			}
			state := &SidecarStorageState{}
			if writer.test.client.fillQueueStatus(state); state.Queued != 2 {
				t.Fatalf("the storage status: %+v", state)
			}
			refuse(0)
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommittedOnceInOrder(t, firstId, nextId)
			writer.requireRead(t, "out/a.txt", []byte("a"))
			writer.requireRead(t, "out/b.txt", []byte("b"))
		})
	}
}

// A deposit: refused for good, each round seals another request; refused for nothing, the same one goes again. It
// lands once.
func TestEvsQueueKeepsADepositWhileTheHolderIsFull(t *testing.T) {
	for name, refusal := range evsQueueTestFullRefusals {
		t.Run(name, func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			writer.test.client.settings.QueueFailureCount = 2
			repoId := writer.world.repoId
			key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			writer.test.client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
				RepoId: repoId, GroupId: evsTestId("full deposit group"), Generation: 1,
				Commitment: evsTestBytes("full deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
				NotAfter: writer.test.clock.Now().Add(24 * time.Hour),
			}}
			full, accepted := true, 0
			refused := map[string]bool{}
			writer.holder.next = &evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodPut {
					writer.server.serveSegment(response, request)
					return
				}
				message := &protocol.EvsPushRequest{}
				body, err := io.ReadAll(request.Body)
				if err != nil || proto.Unmarshal(body, message) != nil {
					t.Errorf("deposit request: %v", err)
					return
				}
				statement, err := ParseEvsStatementFormat2(message.GetStatement())
				if err != nil {
					t.Error(err)
					return
				}
				pushId := statement.Push.GetPushId()
				if full {
					reply := proto.Clone(refusal.reply).(*protocol.EvsRefusalReply)
					reply.PushId = pushId
					if reply.GetRecorded() && refused[string(pushId)] {
						t.Error("a push refused for good was sent again")
					}
					refused[string(pushId)] = true
					evsTestRefuse(response, &evsTestRefusal{status: refusal.status, reply: reply})
					return
				}
				if refusal.reply.GetRecorded() == refused[string(pushId)] {
					t.Errorf("the request that landed was refused before: %v", refused[string(pushId)])
				}
				accepted++
				encoded, err := proto.Marshal(&protocol.EvsPushReply{Version: 1, DepositHead: &protocol.EvsDepositHead{
					Version: 1, Chain: evsTestBytes("accepted deposit head", 32),
				}})
				if err != nil {
					t.Error(err)
					return
				}
				response.Write(encoded)
			})}
			writer.holder.goAway()
			content := []byte("a deposit for a full holder")
			result, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(content), Size: int64(len(content))})
			if err != nil || result == nil || result.Queued == nil {
				t.Fatalf("the deposit was not queued: %+v, %v", result, err)
			}
			writer.holder.comeBack()
			for round := range 5 {
				if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
					t.Fatalf("round %d delivered to a full holder", round)
				}
				if entry := writer.entry(t, result.Queued.QueueId); entry.State != EvsQueueWaiting {
					t.Fatalf("round %d: %+v", round, entry)
				}
			}
			full = false
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommitted(t, result.Queued.QueueId)
			if accepted != 1 {
				t.Fatalf("%d deposits landed", accepted)
			}
		})
	}
}
