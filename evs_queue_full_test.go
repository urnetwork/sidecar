//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The write queue at a holder with no room, its store at its cap or its disk full: what waits stays, uncounted and
// with its content, however many rounds the holder refuses, and lands once when there is room. Meanwhile the device that
// made it shows it waiting and the holder full, and its mail receiver has senders come again; a holder that is away, or
// an answer lost, says nothing of room. A removal behind what waits goes ahead where it touches no path a change before it
// names, since a full store takes removals (evs_queue_deliver.go's full row; §11.13.1's refusal row).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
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

// The next pushes the holder refuses with refusal, each round's retries among them; none with rounds 0.
func (self *evsQueueTestWriter) refuseFull(refusal *evsTestRefusal, rounds int) {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.pushRefusals = nil
	for range rounds {
		self.server.pushRefusals = append(self.server.pushRefusals,
			&evsTestRefusal{status: refusal.status, reply: proto.Clone(refusal.reply).(*protocol.EvsRefusalReply)})
	}
}

// This device's Sidecar as the composition wires it to the client (setMemberEvsHooks), in a network whose store the
// holder keeps; attach wires the client that a restart made.
func (self *evsQueueTestWriter) statusDevice(t *testing.T) (device *Sidecar, attach func()) {
	t.Helper()
	device = newTestStorageStatusSidecar(t, &testStorageClock{now: time.Unix(1_800_000_000, 0)})
	device.storage.limits.holderSource = func() (*Id, string, bool) {
		holderId := self.holder.holderId
		return &holderId, "desk", true
	}
	remove := func() {}
	attach = func() {
		remove()
		client := self.test.client
		client.args.QueueChanged = device.StorageChanged
		remove = device.RegisterStorageStatusSource("queue", client.fillQueueStatus)
	}
	attach()
	return device, attach
}

// What a person sees on device, which doesn't hold the store: count changes waiting for desk, and whether desk is full.
func requireEvsQueueTestStatus(t *testing.T, what string, device *Sidecar, count int, full bool) {
	t.Helper()
	state := device.StorageStatus()
	if state.Mode != string(StorageModeNetwork) || state.HolderThis || state.Holder != "desk" || state.Queued != count || state.Full != full {
		t.Fatalf("%s: %+v", what, state)
	}
}

// A saved file and one saved after it, through more refusals than QueueFailureCount and a restart.
func TestEvsQueueKeepsAChangeWhileTheHolderIsFull(t *testing.T) {
	for name, refusal := range evsQueueTestFullRefusals {
		t.Log(name)
		writer := newEvsQueueTestWriter(t)
		writer.test.client.settings.QueueFailureCount = 2
		writer.commit(t, "out/seed.txt", []byte("seed"))
		writer.holder.goAway()
		firstId := writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
		nextId := writer.queue(t, "out/b.txt", []byte("b"), 2, nil)
		writer.holder.comeBack()
		for round := range 5 {
			writer.refuseFull(refusal, writer.test.client.settings.PushRetryCount+1)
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
		state := &SidecarStorageState{HolderId: &writer.holder.holderId}
		if writer.test.client.fillQueueStatus(state); state.Queued != 2 || !state.Full {
			t.Fatalf("the storage status: %+v", state)
		}
		writer.refuseFull(refusal, 0)
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(err)
		}
		writer.requireCommittedOnceInOrder(t, firstId, nextId)
		writer.requireRead(t, "out/a.txt", []byte("a"))
		writer.requireRead(t, "out/b.txt", []byte("b"))
	}
}

// A deposit: refused for good, each round seals another request; refused for nothing, the same one goes again. It
// lands once.
func TestEvsQueueKeepsADepositWhileTheHolderIsFull(t *testing.T) {
	for name, refusal := range evsQueueTestFullRefusals {
		t.Log(name)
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
			state := &SidecarStorageState{HolderId: &writer.holder.holderId}
			if writer.test.client.fillQueueStatus(state); state.Queued != 1 || !state.Full {
				t.Fatalf("round %d, the storage status: %+v", round, state)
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
	}
}

// One saved file on the device that made it: waiting while desk is away; waiting with desk full once desk says so, its
// mail receiver answering 452; not full after a restart until desk says it again; and with room, neither, mail taken.
func TestEvsQueueShowsAFullHolderOnTheDeviceItRefuses(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	refusal := evsQueueTestFullRefusals["recorded"]
	device, attach := writer.statusDevice(t)
	events := recordStorageEvents(device)
	mail := newMailSessionTestWorld(t, func(args *MailSessionArgs) { args.StoreFull = device.mailStoreFull })
	ingress, message := testMailSessionIngress(t), testMailSessionMessage("room-again")
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
	if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
		t.Fatal("a round delivered to a holder that is away")
	}
	requireEvsQueueTestStatus(t, "the holder away", device, 1, false)

	writer.holder.comeBack()
	refused := func(what string) {
		t.Helper()
		writer.refuseFull(refusal, writer.test.client.settings.PushRetryCount+1)
		if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
			t.Fatalf("%s: a round delivered to a full holder", what)
		}
		requireEvsQueueTestStatus(t, what, device, 1, true)
	}
	refused("the holder full")
	if list := events.list(); len(list) == 0 || !list[len(list)-1].Full || list[len(list)-1].Queued != 1 {
		t.Fatalf("the events of a full holder: %+v", list)
	}
	early := mail.open(ingress)
	early.envelope()
	if reply := early.expect("RCPT TO:<"+testMailSessionAlice+">", 452); !strings.HasPrefix(reply, "4.2.2 ") {
		t.Fatalf("with the holder full, RCPT answered %q", reply)
	}

	writer.restart(t)
	attach()
	requireEvsQueueTestStatus(t, "after a restart", device, 1, false)
	refused("the holder still full")

	writer.refuseFull(refusal, 0)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, queueId)
	requireEvsQueueTestStatus(t, "room again", device, 0, false)
	if list := events.list(); list[len(list)-1].Full {
		t.Fatalf("the events once there is room: %+v", list)
	}
	again := mail.open(ingress)
	again.envelope(testMailSessionAlice)
	codes, replies := again.data(message)
	if code, reply := <-codes, <-replies; code != 250 {
		t.Fatalf("with room again, DATA answered %d %s", code, reply)
	}
	if deposits := mail.takenDeposits(); len(deposits) != 1 || !bytes.Equal(deposits[0].message, message) {
		t.Fatalf("%d messages taken", len(deposits))
	}
}

// Only the holder's own word for want of room counts: not its absence, a lost or unknown answer, a timeout, another
// limit, or the refusal of a revocation that goes first. It is told of that holder alone, where another device holds
// the store and a change waits.
func TestEvsQueueTakesOnlyTheHoldersWordForFull(t *testing.T) {
	refusalOf := func(limitKey string, unknown bool) *EvsError {
		return &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT,
			OutcomeUnknown: unknown, Quota: &protocol.EvsQuotaRefusal{LimitKey: limitKey}}
	}
	for _, test := range []struct {
		name string
		err  error
		full bool
	}{
		{name: "the cap", err: refusalOf(QuotaLimitKeyStoreCap, false), full: true},
		{name: "the disk", err: fmt.Errorf("a write: %w", refusalOf(QuotaLimitKeyStoreDisk, false)), full: true},
		{name: "a record's", err: recordEvsRefusal(refusalOf(QuotaLimitKeyStoreCap, false)), full: true},
		{name: "another limit", err: refusalOf("another_limit", false), full: false},
		{name: "a record's, another limit", err: recordEvsRefusal(refusalOf("another_limit", false)), full: false},
		{name: "no limit named", err: &EvsError{Status: http.StatusTooManyRequests, Code: protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED}, full: false},
		{name: "its outcome unknown", err: refusalOf(QuotaLimitKeyStoreCap, true), full: false},
		{name: "an earlier send unsettled", err: &evsUnsettledPushError{cause: refusalOf(QuotaLimitKeyStoreCap, false)}, full: false},
		{name: "away", err: &EvsHolderOfflineError{HolderId: evsTestId("holder"), Holder: "desk", Err: ErrStorageHolderOffline}, full: false},
		{name: "a timeout", err: context.DeadlineExceeded, full: false},
	} {
		if full := evsQueueHolderFullOf(test.err); full != test.full {
			t.Errorf("%s reads full %t", test.name, full)
		}
	}

	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	device, _ := writer.statusDevice(t)
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
	writer.holder.comeBack()
	client.args.QueueFirst = func(ctx context.Context) error { return refusalOf(QuotaLimitKeyStoreCap, false) }
	if err := client.DeliverQueue(t.Context()); err == nil {
		t.Fatal("a change went ahead of a revocation")
	}
	requireEvsQueueTestStatus(t, "a revocation refused", device, 1, false)
	client.args.QueueFirst = nil
	writer.holder.dropAfterApplying(1)
	if err := client.DeliverQueue(t.Context()); err == nil {
		t.Fatal("a lost answer delivered a change")
	}
	requireEvsQueueTestStatus(t, "a lost answer", device, 1, false)

	queue, holderId, otherId := client.writeQueue(), writer.holder.holderId, evsTestId("another holder")
	queue.noteFullHolder(&holderId)
	requireEvsQueueTestStatus(t, "the holder full", device, 1, true)
	for name, state := range map[string]*SidecarStorageState{
		"this device holds the store": {HolderId: &holderId, HolderThis: true},
		"another device holds it":     {HolderId: &otherId},
		"the hosted store":            {},
	} {
		if client.fillQueueStatus(state); state.Full || state.Queued != 1 {
			t.Errorf("%s: %+v", name, state)
		}
	}
	queue.clearFullUnlessWaiting()
	requireEvsQueueTestStatus(t, "a change still waits", device, 1, true)
	queue.noteFullHolder(nil)
	requireEvsQueueTestStatus(t, "a change got through", device, 1, false)
}

// The delivery loop asks a full holder again by itself, first at the interval any waiting change has, then twice as long
// each time and never past the longest pause: with room again the change lands and nothing says full.
func TestEvsQueueAsksAFullHolderAgainAtItsInterval(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
	writer.holder.comeBack()
	// more rounds than the wakes of one queued change
	writer.refuseFull(evsQueueTestFullRefusals["recorded"], 4)
	status := func() *SidecarStorageState {
		state := &SidecarStorageState{HolderId: &writer.holder.holderId}
		client.fillQueueStatus(state)
		return state
	}
	var full atomic.Bool
	changed := make(chan struct{}, 1)
	client.args.QueueChanged = func() {
		if status().Full {
			full.Store(true)
		}
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	waited := len(writer.test.clock.waited())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runEvsQueueDelivery(ctx, client)
	}()
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.After(testScaled(30 * time.Second))
	for status().Queued != 0 {
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("the change still waits: %+v", status())
		}
	}
	writer.requireCommitted(t, queueId)
	if !full.Load() || status().Full {
		t.Fatalf("full was shown %t, and is now %t", full.Load(), status().Full)
	}
	waits, interval := writer.test.clock.waited()[waited:], client.settings.QueueRetryInterval
	if !slices.Contains(waits, interval) {
		t.Fatalf("the rounds waited %v, the first not %s", waits, interval)
	}
	// the look at the holder's room beside each wait has the interval too
	longer := slices.DeleteFunc(slices.Clone(waits), func(wait time.Duration) bool { return wait == interval })
	if want := []time.Duration{2 * interval, 4 * interval, 8 * interval}; !slices.Equal(longer, want) || client.settings.QueueRetryMaxInterval < slices.Max(longer) {
		t.Fatalf("the rounds waited %v, not %s and then %v", waits, interval, want)
	}
}

// A record's batch hears the refusal as its own seam's error. It waits as a file does, and shows the holder full.
func TestEvsQueueShowsAFullHolderThatRefusesARecord(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	device, _ := writer.statusDevice(t)
	record := queuedRecordDepositor(t, writer, testRecordStore(t))
	captureQueuedRecordPosts(t, writer)
	taken := writer.holder.next
	refusal := evsQueueTestFullRefusals["recorded"]
	full := true
	writer.holder.next = &evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if !full || request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
			taken.(*evsTestTransport).handler.ServeHTTP(response, request)
			return
		}
		push := &protocol.EvsPushRequest{}
		body, err := io.ReadAll(request.Body)
		if err != nil || proto.Unmarshal(body, push) != nil {
			t.Errorf("a push: %v", err)
			return
		}
		statement, err := ParseEvsStatementFormat2(push.GetStatement())
		if err != nil {
			t.Error(err)
			return
		}
		reply := proto.Clone(refusal.reply).(*protocol.EvsRefusalReply)
		reply.PushId = statement.Push.GetPushId()
		evsTestRefuse(response, &evsTestRefusal{status: refusal.status, reply: reply})
	})}
	note := queueRecordNote(t, record, "for a full holder")
	if err := record.Flush(t.Context()); err == nil {
		t.Fatal("a full holder took a record")
	}
	queueId := record.writer.currentPlan(note.LogId).Order.QueueId
	for round := range 3 {
		if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
			t.Fatalf("round %d delivered to a full holder", round)
		}
		requireEvsQueueTestStatus(t, fmt.Sprintf("round %d", round), device, 1, true)
	}
	full = false
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, queueId)
	requireEvsQueueTestStatus(t, "room again", device, 0, false)
}

// Refuses the next count pushes as a held store does at limitKey.
func (self *evsQueueTestWriter) refuseForRoom(limitKey string, count int) {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	for range count {
		self.server.pushRefusals = append(self.server.pushRefusals, &evsTestRefusal{
			status: http.StatusForbidden,
			reply: &protocol.EvsRefusalReply{
				Code:  protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT,
				Quota: &protocol.EvsQuotaRefusal{LimitKey: limitKey, Limit: 10, Used: 10},
			},
		})
	}
}

// At the cap and within the disk's reserve alike, a change made while the holder was away waits past
// QueueFailureCount refusals and a restart, and lands once, with what follows it, when there is room.
func TestEvsQueueWaitsOutAFullStore(t *testing.T) {
	for _, limitKey := range []string{"store_cap", "store_disk"} {
		writer := newEvsQueueTestWriter(t)
		writer.test.client.settings.QueueFailureCount = 2
		writer.commit(t, "full/seed.txt", []byte("seed"))
		writer.holder.goAway()
		firstId := writer.queue(t, "full/a.txt", []byte("made while away"), 1, nil)
		secondId := writer.queue(t, "full/b.txt", []byte("made after it"), 2, nil)
		writer.holder.comeBack()
		for round := range 4 {
			writer.refuseForRoom(limitKey, 1)
			if err := writer.test.client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
				t.Fatalf("%s, round %d: %v", limitKey, round, err)
			}
			if round == 1 {
				writer.restart(t)
				writer.test.client.settings.QueueFailureCount = 2
			}
		}
		waiting, err := writer.test.client.QueueWaiting(true)
		if err != nil || len(waiting) != 2 || waiting[0].QueueId != firstId || waiting[1].QueueId != secondId {
			t.Fatalf("%s: the changes kept while the store is full: %+v, %v", limitKey, waiting, err)
		}
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("%s: once there is room: %v", limitKey, err)
		}
		writer.requireCommittedOnceInOrder(t, firstId, secondId)
		writer.requireRead(t, "full/a.txt", []byte("made while away"))
		writer.requireRead(t, "full/b.txt", []byte("made after it"))
	}
}

// Another refusal under the same code, a plan's quota, is of no room either, which passes: the change stays past
// QueueFailureCount rounds, with nothing told as refused, and lands once the plan takes it (owner decision 1458).
func TestEvsQueueKeepsAChangeRefusedByAPlansQuota(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.QueueFailureCount = 2
	writer.commit(t, "full/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "full/a.txt", []byte("a"), 1, nil)
	writer.holder.comeBack()
	for round := range client.settings.QueueFailureCount + 2 {
		writer.refuseForRoom("evs_file_size", 1)
		if err := client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
			t.Fatalf("round %d: %v", round, err)
		}
		if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
			t.Fatalf("round %d, a change past another limit: %+v", round, entry)
		}
	}
	if status, err := client.QueueStatus(); err != nil || status.Refused != 0 || status.Count != 1 || status.Waits != EvsQueueWaitsFull {
		t.Fatalf("the status: %+v, %v", status, err)
	}
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
	writer.requireRead(t, "full/a.txt", []byte("a"))
}

// The person frees room from the device whose own change waits for it: the removal of another path lands first, the
// removal of the waiting change's path stays behind it, and the change lands after.
func TestEvsQueueRemovalGoesPastAChangeWaitingForRoom(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "full/old.txt", []byte("large and old"))
	writer.holder.goAway()
	waitingId := writer.queue(t, "full/new.txt", []byte("waits for room"), 1, nil)
	removalId := writer.queue(t, "full/old.txt", nil, 2, nil)
	ownRemovalId := writer.queue(t, "full/new.txt", nil, 3, nil)
	writer.holder.comeBack()
	writer.refuseForRoom("store_cap", 1)
	if err := client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
		t.Fatalf("the round at the cap: %v", err)
	}
	writer.requireCommitted(t, removalId)
	if _, _, err := writer.read(t, "full/old.txt"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("the removed path: %v", err)
	}
	waiting, err := client.QueueWaiting(true)
	if err != nil || len(waiting) != 2 || waiting[0].QueueId != waitingId || waiting[1].QueueId != ownRemovalId {
		t.Fatalf("what waits for room: %+v, %v", waiting, err)
	}
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, removalId, waitingId, ownRemovalId)
}

// The same where the store moved whole to another holder while both waited: the removal still goes ahead there.
func TestEvsQueueRemovalGoesPastInAStoreThatMovedWhole(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "full/old.txt", []byte("large and old"))
	writer.holder.goAway()
	waitingId := writer.queue(t, "full/new.txt", []byte("waits for room"), 1, nil)
	removalId := writer.queue(t, "full/old.txt", nil, 2, nil)
	writer.holder.holderId = evsTestId("the next holder")
	writer.hold(t)
	writer.holder.comeBack()
	writer.refuseForRoom("store_cap", 1)
	if err := client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
		t.Fatalf("the round at the cap: %v", err)
	}
	writer.requireCommitted(t, removalId)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, removalId, waitingId)
}
