//go:build !sidecar_http && !js && !ios_extension

// Taking back mail that waits for a prover host (mail_send_cancel.go): of a cancel and a host's start one alone goes
// through, a cancelled send stays cancelled and is not queued again under its approval, and one that went, ended or is
// on its way is left as it is.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A store that runs before each write, for what another device does between a writer's read and its write.
type testMailRacedStore struct {
	mailStore
	before func()
}

func (self *testMailRacedStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	if before := self.before; before != nil {
		self.before = nil
		before()
	}
	return self.mailStore.Write(ctx, writes)
}

func TestMailCancelSendTakesBackMailThatWaits(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	sent, err := world.client.Send(ctx, testMailSubmitDraft())
	if err != nil {
		t.Fatal(err)
	}
	// another device of the member's, or an app opened again, finds it, and takes it back
	phone := world.deviceClient(world.phone)
	if waiting, err := phone.WaitingSends(ctx); err != nil || len(waiting) != 1 || waiting[0].SendId != sent.SendId || waiting[0].From != testMailSendFrom ||
		waiting[0].Subject != testMailSubmitDraft().Subject || len(waiting[0].Recipients) != 2 || waiting[0].CreateTime.IsZero() {
		t.Errorf("what waits: %+v, %v", waiting, err)
	}
	want := []string{"outside.example:cancelled", "elsewhere.example:cancelled"}
	cancelled, err := phone.CancelSend(ctx, sent.SendId)
	if err != nil || !slices.Equal(testMailSendResultWords(cancelled), want) {
		t.Fatalf("%+v, %v", cancelled, err)
	}
	if entries, err := world.mailbox().ListOutbox(ctx); err != nil || len(entries) != 0 {
		t.Errorf("%d entries wait still: %v", len(entries), err)
	}
	if waiting, err := phone.WaitingSends(ctx); err != nil || len(waiting) != 0 {
		t.Errorf("once cancelled what waits is %+v, %v", waiting, err)
	}
	for name, client := range map[string]*MailClient{"the composing device": world.client, "the phone": phone} {
		if result, err := client.SendResult(ctx, sent.SendId); err != nil || !slices.Equal(testMailSendResultWords(result), want) {
			t.Errorf("%s reads %+v: %v", name, result, err)
		}
		if _, err := client.CancelSend(ctx, sent.SendId); !errors.Is(err, ErrMailSendNotWaiting) {
			t.Errorf("%s cancelled it again: %v", name, err)
		}
	}

	// a host that read the entry before the cancel starts nothing, by either write a host starts with
	claimed := []*SmtpDomainOutcome{{Domain: "outside.example", Outcome: SmtpOutcomeQueued, UpdateTime: time.UnixMilli(testMailIngestPushMillis)}}
	if err := world.mailbox().WriteOutcomes(ctx, sent.EffectKey, claimed); !errors.Is(err, ErrSmtpMailboxNotTaken) {
		t.Errorf("a host's write over a cancelled send: %v", err)
	}
	if err := world.mailbox().WriteOutcomesAtHolder(ctx, sent.EffectKey, claimed, nil); !errors.Is(err, ErrSmtpMailboxNotTaken) {
		t.Errorf("a host's claim of a cancelled send: %v", err)
	}
	// a retry under its approval finds the record, and queues nothing
	outbox, err := world.client.memberOutbox(testMailOutboxStanding(AbuseStandingStandard, true))
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := outbox.Lookup(ctx, nil, sent.EffectKey); err != nil || outcome == nil || outcome.State != ApprovalOutcomeDone {
		t.Errorf("a retry of a cancelled send: %+v, %v", outcome, err)
	}

	for _, c := range []struct {
		sendId Id
		want   error
	}{{sendId: NewId(), want: ErrMailSendUnknown}, {sendId: Id{}, want: ErrMailSendInvalid}} {
		if _, err := phone.CancelSend(ctx, c.sendId); !errors.Is(err, c.want) {
			t.Errorf("a cancel of no send: %v, not %v", err, c.want)
		}
	}
}

func TestMailCancelSendLeavesWhatAHostHas(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	now := time.UnixMilli(testMailIngestPushMillis)
	queued := 0
	queue := func() *MailSendResult {
		t.Helper()
		// each its own mail: the test's gate answers the same draft with the send it made of it before
		queued += 1
		draft := testMailSubmitDraft()
		draft.Subject = fmt.Sprintf("Plans %d", queued)
		sent, err := world.client.Send(ctx, draft)
		if err != nil {
			t.Fatal(err)
		}
		return sent
	}
	host := func(effectKey []byte) {
		world.writeOutcomes(effectKey,
			&SmtpDomainOutcome{Domain: "outside.example", Outcome: SmtpOutcomeQueued, UpdateTime: now},
			&SmtpDomainOutcome{Domain: "elsewhere.example", Outcome: SmtpOutcomeQueued, UpdateTime: now},
		)
	}

	sending := queue()
	host(sending.EffectKey)
	if _, err := world.client.CancelSend(ctx, sending.SendId); !errors.Is(err, ErrMailSendNotWaiting) {
		t.Fatalf("a cancel of a send under way: %v", err)
	}

	// a host starts between the cancel's read of the record and its write
	raced := queue()
	mailbox, memberDeviceKey, err := world.client.sendMailbox()
	if err != nil {
		t.Fatal(err)
	}
	file, err := mailbox.ReadOutbox(ctx, raced.EffectKey)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	verified, err := verifySmtpOutboxEntry(file, memberDeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	mailbox.store = &testMailRacedStore{mailStore: mailbox.store, before: func() { host(raced.EffectKey) }}
	if _, err := mailbox.cancelOutbox(ctx, file, verified.Message); !errors.Is(err, ErrMailSendNotWaiting) {
		t.Fatalf("a cancel a host's start beat: %v", err)
	}
	for name, sent := range map[string]*MailSendResult{"under way": sending, "raced": raced} {
		if standing, err := world.mailbox().ReadOutbox(ctx, sent.EffectKey); err != nil {
			t.Errorf("the entry %s went: %v", name, err)
		} else {
			standing.Close()
		}
	}

	// of one that waits for its retry, the domain that has it keeps its outcome
	deferred := queue()
	world.writeOutcomes(deferred.EffectKey,
		&SmtpDomainOutcome{Domain: "outside.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, UpdateTime: now, TlsLevel: SmtpTlsLevelDane},
		&SmtpDomainOutcome{Domain: "elsewhere.example", Outcome: SmtpOutcomeDeferred, RetryAfter: time.Hour, UpdateTime: now},
	)
	result, err := world.client.CancelSend(ctx, deferred.SendId)
	if err != nil || !slices.Equal(testMailSendResultWords(result), []string{"outside.example:sent", "elsewhere.example:cancelled"}) {
		t.Fatalf("a deferred send: %+v, %v", result, err)
	}
}

// Before a person writes: nobody sends to other people's addresses until a computer of theirs recorded that it does.
func TestMailOutsideSenderNeedsAMembersComputer(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	record := &SmtpProverRecord{Measure: SmtpProverMeasure{DataProofBytes: 1 << 20, DataBytesPerSecond: 1000, MeasureTime: time.UnixMilli(testMailIngestPushMillis)}}
	for _, c := range []struct {
		name   string
		device Id
		want   MailOutsideSender
	}{
		{name: "no computer", want: MailOutsideSenderNone},
		{name: "another member's computer", device: world.stranger, want: MailOutsideSenderNone},
		{name: "a computer of the member's", device: world.phone, want: MailOutsideSenderComputer},
	} {
		if c.device != (Id{}) {
			if err := world.mailbox().WriteProverRecord(ctx, c.device, record); err != nil {
				t.Fatal(err)
			}
		}
		if sender, err := world.client.OutsideSender(ctx); err != nil || sender != c.want {
			t.Errorf("%s: %q, %v", c.name, sender, err)
		}
	}
	binding, _, _ := world.client.bound()
	copied := *binding
	copied.Sender = &testMailSendChecker{}
	world.client.Bind(&copied)
	if sender, err := world.client.OutsideSender(ctx); err != nil || sender != MailOutsideSenderHere {
		t.Errorf("a device that sends: %q, %v", sender, err)
	}
}

func TestSmtpCancelledOutcomesTakesBackOnlyWhatNobodyGot(t *testing.T) {
	now := time.UnixMilli(testMailIngestPushMillis)
	recipients := []string{"ann@one.example", "bo@one.example", "cy@two.example"}
	delivered := &protocol.MailRecipientProgress{Domain: "one.example", Delivered: []uint32{0}}
	for _, c := range []struct {
		name     string
		standing []*SmtpDomainOutcome
		want     []SmtpOutcomeKind
	}{
		{name: "no record", want: []SmtpOutcomeKind{SmtpOutcomeCancelled, SmtpOutcomeCancelled}},
		{name: "queued, no host's time", standing: []*SmtpDomainOutcome{{Domain: "one.example", Outcome: SmtpOutcomeQueued}, {Domain: "two.example", Outcome: SmtpOutcomeQueued}},
			want: []SmtpOutcomeKind{SmtpOutcomeCancelled, SmtpOutcomeCancelled}},
		{name: "one domain on its way", standing: []*SmtpDomainOutcome{{Domain: "one.example", Outcome: SmtpOutcomeDeferred, UpdateTime: now}, {Domain: "two.example", Outcome: SmtpOutcomeQueued, UpdateTime: now}}},
		{name: "one recipient has it", standing: []*SmtpDomainOutcome{{Domain: "one.example", Outcome: SmtpOutcomeDeferred, UpdateTime: now, progress: delivered}}},
		{name: "all ended", standing: []*SmtpDomainOutcome{{Domain: "one.example", Outcome: SmtpOutcomeRefused, UpdateTime: now}, {Domain: "two.example", Outcome: SmtpOutcomeSent, UpdateTime: now}}},
	} {
		outcomes, ok := smtpCancelledOutcomes(recipients, c.standing, now)
		if ok != (c.want != nil) {
			t.Errorf("%s: taken back %t", c.name, ok)
			continue
		}
		if !ok {
			continue
		}
		kinds := []SmtpOutcomeKind{}
		for _, outcome := range outcomes {
			kinds = append(kinds, outcome.Outcome)
		}
		if !slices.Equal(kinds, c.want) {
			t.Errorf("%s: %v", c.name, kinds)
		}
	}
}

// The same act asked of the receiver a paired device has its mail on, and of ur daemon by an app, which confirms it.
func TestMailCancelSendOverThePairAndTheDaemon(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	sendCount := 0
	send := func() Id {
		t.Helper()
		// each its own mail: the test's gate answers the same draft with the send it made of it before
		sendCount += 1
		draft := testMailSubmitDraft()
		draft.Subject = fmt.Sprintf("Plans %d", sendCount)
		sent, err := world.client.Send(ctx, draft)
		if err != nil {
			t.Fatal(err)
		}
		return sent.SendId
	}
	request, err := mailRemoteJson(&mailRemoteSendResultRequest{SendId: send()})
	if err != nil {
		t.Fatal(err)
	}
	if !mailRemoteSendCallKnown(MailRemoteCallCancelSend) {
		t.Error("the receiver knows no cancel_send")
	}
	if _, _, err := world.client.serveRemoteSendCall(ctx, MailRemoteCallCancelSend, request); err != nil {
		t.Fatalf("the receiver's cancel: %v", err)
	}
	_, _, err = world.client.serveRemoteSendCall(ctx, MailRemoteCallCancelSend, request)
	if _, code := mailRemoteErrorCode(err); !errors.Is(err, ErrMailSendNotWaiting) || !errors.Is(mailRemoteCodeError(code), ErrMailSendNotWaiting) {
		t.Errorf("the receiver's second cancel: %v, code %q", err, code)
	}

	daemon := newMailSendDaemonTestWorld(t, nil)
	daemon.sidecar.mail.Store(world.client)
	sendId := send()
	params, err := json.Marshal(&DaemonMailSendResultParams{Network: daemon.networkId.String(), SendId: &sendId})
	if err != nil {
		t.Fatal(err)
	}
	call := func(confirmed bool) *daemonRpcResponse {
		t.Helper()
		line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: DaemonMethodMailCancelSend, Params: params, UrConfirmed: confirmed})
		if err != nil {
			t.Fatal(err)
		}
		return dispatchTest(daemon.daemon, DaemonModeControl, string(line))
	}
	// what ur and a desktop app read before a person takes a mail back
	read := func(method string, reply any) {
		t.Helper()
		response := daemon.call(t, method, &DaemonMailNetworkParams{Network: daemon.networkId.String()})
		if response.Error != nil {
			t.Fatalf("%s: %+v", method, response.Error)
		}
		if err := json.Unmarshal(response.Result, reply); err != nil {
			t.Fatal(err)
		}
	}
	waiting := func() []*DaemonMailWaitingSend {
		t.Helper()
		reply := &DaemonMailWaitingSendsReply{}
		read(DaemonMethodMailWaitingSends, reply)
		return reply.Sends
	}
	sender := &DaemonMailOutsideSenderReply{Sender: "unread"}
	if read(DaemonMethodMailOutsideSender, sender); sender.Sender != string(MailOutsideSenderNone) {
		t.Errorf("a computer that proves nothing says %q sends", sender.Sender)
	}
	if sends := waiting(); len(sends) != 1 || sends[0].SendId != sendId || len(sends[0].Recipients) == 0 || sends[0].CreateTimeMillis == 0 {
		t.Errorf("what waits: %+v", sends)
	}
	if response := call(false); response.Error == nil {
		t.Error("an unconfirmed cancel ran")
	}
	if result, err := world.client.SendResult(ctx, sendId); err != nil || result.Domains[0].Outcome != SmtpOutcomeQueued {
		t.Errorf("after an unconfirmed cancel: %+v, %v", result, err)
	}
	if response := call(true); response.Error != nil {
		t.Errorf("a confirmed cancel: %+v", response.Error)
	}
	testMailSendDaemonRefused(t, "a second cancel", call(true), ErrMailSendNotWaiting)
	if sends := waiting(); len(sends) != 0 {
		t.Errorf("a cancelled mail waits: %+v", sends)
	}
}
