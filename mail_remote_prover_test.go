//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Internet sends from a device paired with the receiver (owner decision 816's answer 25; D-MAIL-22's phone clause,
// QD-1683; STORAGE-814.md T77) between two MailClients on the in-memory stand-ins, as mail_remote_test.go's are: a
// receiver R with the mail repos, its outbox bound, and a device E whose store holds none. With R proving (a desktop),
// E's send passes E's gate alone and R queues it in its own outbox under E's key, a retry sending nothing twice; with
// R a phone and E proving, R files the sent copy and or/ queued and E proves the message R answered, its outcomes
// filed at R, so every device reads them by send_result; where neither proves, the send fails closed with nothing
// reserved, kept or queued; and R refuses a filing for a send not filed, a proved send's route once it proves itself,
// and an outward send no gate passed. FS-148's send case on T2's paired islands, through SMTP's stub edge, is
// sidecartest/fault/fs148_send_test.go.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testMailRemoteProverInternet = "someone@example.com"

// The time the test sender files its outcomes at.
var testMailRemoteProverTime = time.UnixMilli(1_800_000_000_000).UTC()

// A receiver's bound sender, which makes it a host that proves (provesSends): it checks nothing here.
type mailRemoteProverTestChecker struct{}

func (self mailRemoteProverTestChecker) Check(ctx context.Context, message *SmtpOutboundMessage) (*SmtpSendCheck, error) {
	return &SmtpSendCheck{}, nil
}

// E's remote sender: each Send reads the outcomes standing at R, reads the message whole, files sent at each of its
// recipients' domains through the filing it was made over, and tells the test.
type mailRemoteProverTestSender struct {
	filing    MailRemoteFiling
	stateLock sync.Mutex
	messages  []*SmtpOutboundMessage
	bodies    [][]byte
	earlier   [][]*SmtpDomainOutcome
	sent      chan struct{}
	closed    bool
}

func (self *mailRemoteProverTestSender) Send(ctx context.Context, message *SmtpOutboundMessage) (*SmtpSendResult, error) {
	earlier, err := self.filing.ReadOutcomes(ctx, message.EffectKey)
	if err != nil {
		return nil, err
	}
	reader := NewBlobReader(message.Source)
	body, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		return nil, err
	}
	result := &SmtpSendResult{EffectKey: bytes.Clone(message.EffectKey)}
	for _, recipient := range message.Recipients {
		_, domain, ok := SplitSmtpEnvelopeAddress(recipient)
		if !ok {
			return nil, ErrSmtpSendInvalid
		}
		if slices.ContainsFunc(result.Domains, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domain }) {
			continue
		}
		result.Domains = append(result.Domains, &SmtpDomainOutcome{
			Domain: domain, Outcome: SmtpOutcomeSent, Mode: SmtpModeBdat, TlsLevel: SmtpTlsLevelDane, UpdateTime: testMailRemoteProverTime,
		})
	}
	if err := self.filing.WriteOutcomes(ctx, message.EffectKey, result.Domains); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.messages = append(self.messages, message)
	self.bodies = append(self.bodies, body)
	self.earlier = append(self.earlier, earlier)
	self.stateLock.Unlock()
	self.sent <- struct{}{}
	return result, nil
}

func (self *mailRemoteProverTestSender) Close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
}

// R, with mail on, the aliases bo and ann and its outbox bound under its own identity key (mail_send_result_test.go's
// world), and E bound to reach R as a paired peer; E proves
// through its test sender where proves, and R proves where receiverProves.
type mailRemoteProverTestPair struct {
	*mailRemoteTestPair
	parts  *mailSendTestParts
	sender *mailRemoteProverTestSender
}

func newMailRemoteProverTestPair(t *testing.T, receiverProves bool, proves bool) *mailRemoteProverTestPair {
	t.Helper()
	// R's outbox signer is its admitted identity key, so its entries verify as a member's device's (send_result)
	world := newMailSendResultTestWorld(t)
	receiver, parts, mailboxId := world.mailClientTestWorld, world.parts, world.mailboxId
	pair := &mailRemoteProverTestPair{
		mailRemoteTestPair: &mailRemoteTestPair{t: t, receiver: receiver, paired: newMailClientTestWorld(t), link: &mailRemoteTestLink{online: true, paired: true}, mailboxId: mailboxId},
		parts:              parts,
		sender:             &mailRemoteProverTestSender{sent: make(chan struct{}, 4)},
	}
	if receiverProves {
		binding, _, err := receiver.client.bound()
		if err != nil {
			t.Fatal(err)
		}
		proving := *binding
		proving.Sender = mailRemoteProverTestChecker{}
		receiver.client.Bind(&proving)
	}
	pair.peer = &StoragePeer{
		NetworkId:         testNetworkId,
		ClientId:          NewId(),
		SidecarId:         pair.paired.device,
		IdentityPublicKey: []byte("the paired device's identity key"),
		Class:             StoragePeerPaired,
	}
	pair.handler = receiver.client.remoteHandler(pair.judge)
	binding, _, err := pair.paired.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	remote := *binding
	remote.Remote = &mailRemoteTestBinding{
		link:     pair.link,
		receiver: MailPlaceReceiver{SidecarId: receiver.device, ClientId: NewId()},
		caller:   &mailRemoteTestCaller{link: pair.link, handler: pair.handler, peer: pair.peer, receiverId: receiver.device},
	}
	if proves {
		remote.RemoteSender = func(filing MailRemoteFiling) (MailRemoteSender, error) {
			pair.sender.filing = filing
			return pair.sender, nil
		}
	}
	pair.paired.client.Bind(&remote)
	return pair
}

// The send every case makes from E: to the member bo and to one internet recipient, with a Bcc to the internet one.
func testMailRemoteProverSend() *MailSendArgs {
	return &MailSendArgs{
		From:    testMailSendFrom,
		To:      []string{testMailIngestRecipient, testMailRemoteProverInternet},
		Bcc:     []string{"hidden@example.net"},
		Subject: "Plans",
		Text:    "Lunch at noon.",
	}
}

// The outcome of each recipient of result, by address.
func testMailRemoteProverOutcomes(result *MailSendResult) map[string]MailSendOutcome {
	outcomes := map[string]MailSendOutcome{}
	for _, recipient := range result.Recipients {
		outcomes[recipient.Address] = recipient.Outcome
	}
	return outcomes
}

// mailRemoteSendModeFor is the one choice: a receiver that proves queues every paired send, a phone receiver has a
// proving desktop prove its own, and with neither proving the send fails closed.
func TestMailRemoteProverSendModeForAnswersOneRoute(t *testing.T) {
	for _, paired := range []bool{false, true} {
		if mode, err := mailRemoteSendModeFor(true, paired); err != nil || mode != MailRemoteSendReceiverOutbox {
			t.Fatalf("a proving receiver, paired proving %v: %q %v", paired, mode, err)
		}
	}
	if mode, err := mailRemoteSendModeFor(false, true); err != nil || mode != MailRemoteSendPairedProves {
		t.Fatalf("a phone receiver and a proving desktop: %q %v", mode, err)
	}
	if mode, err := mailRemoteSendModeFor(false, false); !errors.Is(err, ErrMailRemoteSendInternet) || mode != "" {
		t.Fatalf("neither proving: %q %v", mode, err)
	}
}

// FS-148's send case with a desktop receiver, as the root package holds it: E's internet send passes E's gate alone,
// R's gate asked nothing, and R queues it in its own outbox under the key E's gate reserved, signed by R, keeping the
// sent copy and delivering the member part; a retry runs nothing again and leaves one entry; E reads the send's
// outcomes at R by send_result and checks a draft at R by check_send.
func TestMailRemoteProverReceiverOutboxQueuesTheSend(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteProverTestPair(t, true, true)
	device := pair.paired.client
	receiverActions := len(pair.receiver.gate.actions)

	result, err := device.Send(ctx, testMailRemoteProverSend())
	if err != nil {
		t.Fatal(err)
	}
	outcomes := testMailRemoteProverOutcomes(result)
	if outcomes[testMailIngestRecipient] != MailSendDelivered || outcomes[testMailRemoteProverInternet] != MailSendQueued ||
		outcomes["hidden@example.net"] != MailSendQueued || !result.SentCopy || result.SendId == (Id{}) {
		t.Fatalf("E's result %+v: %v", result, outcomes)
	}
	if len(pair.paired.gate.actions) != 1 || pair.paired.gate.actions[0].Kind != SidecarActionMail || pair.paired.gate.runCount != 1 {
		t.Fatalf("E's gate saw %d actions, ran %d", len(pair.paired.gate.actions), pair.paired.gate.runCount)
	}
	if len(pair.receiver.gate.actions) != receiverActions {
		t.Fatalf("R's gate was asked %d times", len(pair.receiver.gate.actions)-receiverActions)
	}
	effectKey := mailConfigTestEffectKey(pair.paired.gate.actions[0].Canonical)
	if !bytes.Equal(result.EffectKey, effectKey) {
		t.Fatalf("the send's key is not the use E's gate reserved")
	}
	outbox := testMailSendOutbox(t, pair.receiver)
	file := outbox[string(effectKey)]
	if len(outbox) != 1 || file == nil {
		t.Fatalf("R's outbox holds %d entries, none under E's key", len(outbox))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(file.Signed, signed); err != nil || !bytes.Equal(signed.GetSignerId(), pair.receiver.device.Bytes()) {
		t.Fatalf("R's entry is not signed by R: %v", err)
	}
	message := testSmtpOutboxMessage(t, file)
	if bytes.Contains(message, []byte("hidden@example.net")) || !bytes.Contains(message, []byte("Subject: Plans")) {
		t.Fatalf("R's entry's message names its Bcc or lost its subject")
	}
	if testMailSendRead(t, pair.receiver, MailFolderSent, "Plans") == nil {
		t.Fatal("R kept no sent copy")
	}
	if deposits := pair.parts.snapshot(); len(deposits) != 1 || deposits[0].repoId != pair.mailboxId {
		t.Fatalf("R deposited %d times", len(deposits))
	}

	again, err := device.Send(ctx, testMailRemoteProverSend())
	if err != nil || again.SendId != result.SendId || pair.paired.gate.runCount != 1 {
		t.Fatalf("a retry %+v ran %d times: %v", again, pair.paired.gate.runCount, err)
	}
	if outbox := testMailSendOutbox(t, pair.receiver); len(outbox) != 1 {
		t.Fatalf("a retry queued again: %d entries", len(outbox))
	}

	sendResult, err := device.SendResult(ctx, result.SendId)
	if err != nil || len(sendResult.Domains) != 2 || sendResult.Domains[0].Outcome != SmtpOutcomeQueued || !bytes.Equal(sendResult.EffectKey, effectKey) {
		t.Fatalf("E's send_result %+v: %v", sendResult, err)
	}
	if _, err := device.SendResult(ctx, NewId()); !errors.Is(err, ErrMailSendUnknown) {
		t.Fatalf("E's send_result of no send: %v", err)
	}
	check, err := device.CheckSend(ctx, testMailRemoteProverSend())
	if err != nil || check == nil {
		t.Fatalf("E's check_send %+v: %v", check, err)
	}
}

// FS-148's phone-receiver case, ungated (QD-1683): R proves nothing, so E proves its own send. R files the sent copy,
// the member part and or/ queued under E's key naming the send, and no o/ entry; E proves the message R answered, Bcc
// gone, from R's bounce address, its first attempt reading R's filing's queued outcomes as none (no attempt's live
// claim), its outcomes filed at R; E and R read sent at each domain by send_result. A retry proves nothing again.
func TestMailRemoteProverPairedProvesItsOwnSend(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteProverTestPair(t, false, true)
	device := pair.paired.client

	result, err := device.Send(ctx, testMailRemoteProverSend())
	if err != nil {
		t.Fatal(err)
	}
	outcomes := testMailRemoteProverOutcomes(result)
	if outcomes[testMailIngestRecipient] != MailSendDelivered || outcomes[testMailRemoteProverInternet] != MailSendQueued || !result.SentCopy {
		t.Fatalf("E's result %+v: %v", result, outcomes)
	}
	effectKey := mailConfigTestEffectKey(pair.paired.gate.actions[0].Canonical)
	// E proves in the background: the test sender says when it has filed its outcomes at R
	<-pair.sender.sent
	pair.sender.stateLock.Lock()
	message, body, earlier := pair.sender.messages[0], pair.sender.bodies[0], pair.sender.earlier[0]
	pair.sender.stateLock.Unlock()
	if !bytes.Equal(message.EffectKey, effectKey) || message.SendId != result.SendId {
		t.Fatalf("E proved another send: %x %v", message.EffectKey, message.SendId)
	}
	if !slices.Equal(message.Recipients, []string{testMailRemoteProverInternet, "hidden@example.net"}) {
		t.Fatalf("E proved for %v", message.Recipients)
	}
	if !strings.HasPrefix(message.Sender, mailBouncePrefix) || !strings.HasSuffix(message.Sender, "@"+mailBounceLabel+".acme.root.example") {
		t.Fatalf("the envelope sender is no bounce address: %q", message.Sender)
	}
	if bytes.Contains(body, []byte("hidden@example.net")) || !bytes.Contains(body, []byte("Subject: Plans")) ||
		!bytes.Contains(body, []byte(MailOutboxMessageId(result.SendId, "acme.root.example"))) {
		t.Fatalf("the message E proved: %q", body)
	}
	if len(earlier) != 0 {
		t.Fatalf("E's first attempt read R's filing as an attempt's outcomes: %+v", earlier)
	}
	if outbox := testMailSendOutbox(t, pair.receiver); len(outbox) != 0 {
		t.Fatalf("R queued %d o/ entries for a send E proves", len(outbox))
	}
	if testMailSendRead(t, pair.receiver, MailFolderSent, "Plans") == nil {
		t.Fatal("R kept no sent copy")
	}
	for name, client := range map[string]*MailClient{"R": pair.receiver.client, "E": device} {
		sendResult, err := client.SendResult(ctx, result.SendId)
		if err != nil || len(sendResult.Domains) != 2 || sendResult.Domains[0].Outcome != SmtpOutcomeSent || sendResult.Domains[1].Outcome != SmtpOutcomeSent {
			t.Fatalf("%s's send_result %+v: %v", name, sendResult, err)
		}
	}

	again, err := device.Send(ctx, testMailRemoteProverSend())
	if err != nil || again.SendId != result.SendId || pair.paired.gate.runCount != 1 {
		t.Fatalf("a retry %+v ran %d times: %v", again, pair.paired.gate.runCount, err)
	}
	select {
	case <-pair.sender.sent:
		t.Fatal("a retry proved the send again")
	default:
	}
}

// A paired send fails closed before anything leaves where it cannot go: neither end proving (only send_mode asked, no
// use reserved), a template's uses, and the receiver away; R files nothing for a key no proved send stands under or
// one its own outbox holds, takes no proved send once it proves itself, and no outward send no gate passed.
func TestMailRemoteProverRefusesWhatCannotGo(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteProverTestPair(t, false, false)
	device := pair.paired.client
	if _, err := device.Send(ctx, testMailRemoteProverSend()); !errors.Is(err, ErrMailRemoteSendInternet) {
		t.Fatalf("neither proving: %v", err)
	}
	if !slices.Equal(pair.link.calls, []string{MailRemoteCallSendMode}) || len(pair.paired.gate.actions) != 0 {
		t.Fatalf("neither proving asked %v and reserved %d uses", pair.link.calls, len(pair.paired.gate.actions))
	}
	runId := NewId()
	templated := testMailRemoteProverSend()
	templated.Uses, templated.Action.RunId = 3, &runId
	if _, err := device.Send(ctx, templated); !errors.Is(err, ErrMailRemoteSendGated) || len(pair.link.calls) != 1 {
		t.Fatalf("a template's uses: %v, %v", err, pair.link.calls)
	}
	pair.link.set(false, true)
	if _, err := device.Send(ctx, testMailRemoteProverSend()); !errors.Is(err, ErrEvsHolderOffline) || len(pair.paired.gate.actions) != 0 {
		t.Fatalf("R away: %v, %d uses", err, len(pair.paired.gate.actions))
	}
	pair.link.set(true, true)
	if outbox := testMailSendOutbox(t, pair.receiver); len(outbox) != 0 {
		t.Fatalf("R queued %d entries", len(outbox))
	}

	post := func(call string, value any) error {
		t.Helper()
		request, err := mailRemoteJson(value)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, call, request)
		if err == nil {
			reply.Close()
		}
		return err
	}
	unfiled := mailConfigTestEffectKey([]byte("no send"))
	record, err := mailRemoteOutcomeRecordBytes(Id{}, []*SmtpDomainOutcome{{Domain: "example.com", Outcome: SmtpOutcomeSent, UpdateTime: testMailRemoteProverTime}})
	if err != nil {
		t.Fatal(err)
	}
	if err := post(MailRemoteCallFileOutcomes, &mailRemoteFilingRequest{EffectKey: unfiled, Record: record}); !errors.Is(err, ErrMailRemoteNotFiled) {
		t.Fatalf("file_outcomes for no filed send: %v", err)
	}
	if err := post(MailRemoteCallFileDsn, &mailRemoteFilingRequest{EffectKey: unfiled, Dsn: []byte("Subject: x\r\n\r\nx")}); !errors.Is(err, ErrMailRemoteNotFiled) {
		t.Fatalf("file_dsn for no filed send: %v", err)
	}
	outward := mailRemoteSendRequestOf(testMailRemoteProverSend())
	if err := post(MailRemoteCallSend, outward); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("an outward send with no use: %v", err)
	}
	if err := post(MailRemoteCallSend, &mailRemoteSendRequest{From: outward.From, To: outward.To, Subject: "x", Text: "y", EffectKey: unfiled}); !errors.Is(err, ErrMailRemoteSendModeChanged) {
		t.Fatalf("a queued send to a receiver that proves nothing: %v", err)
	}

	// R proves now: a proved send is refused, and R's own entries are no paired device's to file
	binding, _, err := pair.receiver.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	proving := *binding
	proving.Sender = mailRemoteProverTestChecker{}
	pair.receiver.client.Bind(&proving)
	filed := &mailRemoteSendRequest{From: outward.From, To: outward.To, Subject: "x", Text: "y", EffectKey: unfiled}
	if err := post(MailRemoteCallFileSent, filed); !errors.Is(err, ErrMailRemoteSendModeChanged) {
		t.Fatalf("a proved send to a receiver that proves: %v", err)
	}
	if err := post(MailRemoteCallSend, filed); err != nil {
		t.Fatal(err)
	}
	if outbox := testMailSendOutbox(t, pair.receiver); len(outbox) != 1 || outbox[string(unfiled)] == nil {
		t.Fatalf("R's outbox %d", len(outbox))
	}
	if err := post(MailRemoteCallFileOutcomes, &mailRemoteFilingRequest{EffectKey: unfiled, Record: record}); !errors.Is(err, ErrMailRemoteNotFiled) {
		t.Fatalf("file_outcomes for R's own entry: %v", err)
	}
}
