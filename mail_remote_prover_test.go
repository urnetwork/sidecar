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
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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
	sent      chan error
	closed    bool
	// One call with no prover measurement. It returns queued before writing a claim.
	cold bool
}

// Reports a completed filing or the first error so a failed attempt never leaves the test waiting for a retry.
func (self *mailRemoteProverTestSender) Send(ctx context.Context, message *SmtpOutboundMessage) (result *SmtpSendResult, err error) {
	defer func() {
		if err != nil {
			select {
			case self.sent <- err:
			case <-ctx.Done():
			}
		}
	}()
	earlier, err := self.filing.ReadOutcomes(ctx, message.EffectKey)
	if err != nil {
		return nil, err
	}
	cold := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		wasCold := self.cold
		self.cold = false
		return wasCold
	}()
	if cold {
		return &SmtpSendResult{EffectKey: bytes.Clone(message.EffectKey), Domains: []*SmtpDomainOutcome{
			{Domain: "example.com", Outcome: SmtpOutcomeQueued},
			{Domain: "example.net", Outcome: SmtpOutcomeQueued},
		}}, nil
	}
	reader := NewBlobReader(message.Source)
	body, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		return nil, err
	}
	result = &SmtpSendResult{EffectKey: bytes.Clone(message.EffectKey)}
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
	self.sent <- nil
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
		sender:             &mailRemoteProverTestSender{sent: make(chan error, 4)},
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
	pair.handler = receiver.client.remoteHandler(pair.judge, nil)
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

// mailRemoteSendModeFor is the one choice: a receiver that proves and stays on queues every paired send, one that is a
// phone has a proving desktop prove its own and queues the rest, and with neither proving the send fails closed.
func TestMailRemoteProverSendModeForAnswersOneRoute(t *testing.T) {
	for _, vector := range []struct {
		receiverProves, receiverAlwaysOn, pairedProves bool
		mode                                           MailRemoteSendMode
	}{
		{receiverProves: true, receiverAlwaysOn: true, pairedProves: true, mode: MailRemoteSendReceiverOutbox},
		{receiverProves: true, receiverAlwaysOn: true, mode: MailRemoteSendReceiverOutbox},
		{receiverProves: true, pairedProves: true, mode: MailRemoteSendPairedProves},
		{receiverProves: true, mode: MailRemoteSendReceiverOutbox},
		{receiverAlwaysOn: true, pairedProves: true, mode: MailRemoteSendPairedProves},
		{pairedProves: true, mode: MailRemoteSendPairedProves},
		{receiverAlwaysOn: true},
		{},
	} {
		mode, err := mailRemoteSendModeFor(vector.receiverProves, vector.receiverAlwaysOn, vector.pairedProves)
		if mode != vector.mode || (err == nil) != (mode != "") || err != nil && !errors.Is(err, ErrMailRemoteSendInternet) {
			t.Errorf("%+v: %q %v", vector, mode, err)
		}
	}
}

// A phone that receives proves too (owner decision 1214), and still leaves a paired computer's send to that computer
// (owner decision 1090): the phone would send it only while its app is open. A paired phone's send waits in the
// receiver's outbox, whichever of them the receiver is, and nobody is told to keep an app open that doesn't send.
func TestMailRemoteProverPhonesProveTheirOwnMailAlone(t *testing.T) {
	ctx := context.Background()
	for _, vector := range []struct {
		name             string
		receiver, paired MailHostProfile
		mode             MailRemoteSendMode
		sender           MailOutsideSender
	}{
		{name: "a phone receives, a computer sends", receiver: MailHostProfileIos, paired: MailHostProfileDaemon,
			mode: MailRemoteSendPairedProves, sender: MailOutsideSenderHere},
		{name: "a page receives, a computer sends", receiver: MailHostProfilePage, paired: MailHostProfileDaemon,
			mode: MailRemoteSendPairedProves, sender: MailOutsideSenderHere},
		{name: "a computer receives, a phone sends", receiver: MailHostProfileDaemon, paired: MailHostProfileAndroid,
			mode: MailRemoteSendReceiverOutbox, sender: MailOutsideSenderComputer},
		{name: "two phones", receiver: MailHostProfileAndroid, paired: MailHostProfileIos,
			mode: MailRemoteSendReceiverOutbox, sender: MailOutsideSenderComputer},
	} {
		t.Log(vector.name)
		pair := newMailRemoteProverTestPair(t, true, true)
		pair.receiver.client.settings.Profile, pair.paired.client.settings.Profile = vector.receiver, vector.paired
		remote, err := pair.paired.client.remoteFor(ctx)
		if err != nil || remote == nil {
			t.Fatalf("no receiver to ask: %v", err)
		}
		if mode, err := remote.sendMode(ctx); err != nil || mode != vector.mode {
			t.Errorf("the route is %q: %v", mode, err)
		}
		if sender, err := pair.paired.client.OutsideSender(ctx); err != nil || sender != vector.sender {
			t.Errorf("%q sends: %v", sender, err)
		}
	}
}

// A device paired with the receiver, opened a moment ago, whose component has not bound its mail yet: a send and the
// check of its draft wait for the binding and then go to the receiver, once. Each had taken the missing binding for mail
// that is served here, and once it was bound went on here. Past the bound a person reads that mail is being set up.
func TestMailRemoteProverSendJustAfterOpeningGoesToTheReceiver(t *testing.T) {
	for _, test := range []struct {
		name   string
		act    func(ctx context.Context, client *MailClient) error
		queued int
	}{
		{name: "send", queued: 1, act: func(ctx context.Context, client *MailClient) error {
			_, err := client.Send(ctx, testMailRemoteProverSend())
			return err
		}},
		{name: "check", act: func(ctx context.Context, client *MailClient) error {
			_, err := client.CheckSend(ctx, testMailRemoteProverSend())
			return err
		}},
	} {
		pair := newMailRemoteProverTestPair(t, true, true)
		client, clock := pair.paired.client, newTestConfigClock()
		settings := *client.settings
		settings.SeatTimeout = 17 * time.Second
		client.settings, client.clock = &settings, clock
		client.stateLock.Lock()
		binding := client.binding
		client.binding, client.sidecar = nil, &Sidecar{}
		client.stateLock.Unlock()

		done := make(chan error, 1)
		start := func() {
			go func() { done <- test.act(t.Context(), client) }()
			if armed := aclTestArmed(t, clock); armed != settings.SeatTimeout {
				t.Fatalf("%s: it waits %s, not %s", test.name, armed, settings.SeatTimeout)
			}
		}
		end := func() error {
			select {
			case err := <-done:
				return err
			case <-time.After(testScaled(30 * time.Second)):
				t.Fatalf("%s: it did not end", test.name)
			}
			return nil
		}
		start()
		clock.Advance(settings.SeatTimeout)
		if err := end(); !errors.Is(err, ErrMailUnbound) || !strings.HasPrefix(err.Error(), "mail is still being set up on this device") {
			t.Fatalf("%s: past its bound it answered %v", test.name, err)
		}
		start()
		client.Bind(binding)
		if err := end(); err != nil {
			t.Fatalf("%s: once bound it answered %v", test.name, err)
		}
		pair.link.stateLock.Lock()
		calls := len(pair.link.calls)
		pair.link.stateLock.Unlock()
		if queued := len(testMailSendOutbox(t, pair.receiver)); calls == 0 || queued != test.queued {
			t.Fatalf("%s: the receiver heard %d calls and queued %d sends, not %d", test.name, calls, queued, test.queued)
		}
	}
}

// Asks an action's mayAsk first, as the approval gate does, and leaves the person to answer whatever it lets through.
type mailRemoteStandingTestGate struct {
	askedCount int
}

func (self *mailRemoteStandingTestGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if action.mayAsk != nil {
		if err := action.mayAsk(ctx); err != nil {
			return err
		}
	}
	self.askedCount += 1
	return &ApprovalPendingError{ApprovalId: evsTestId("pending approval")}
}

// See MailConfigGate. No use of its own is ever recorded.
func (self *mailRemoteStandingTestGate) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	return func() {}
}

// While its network may not send internet mail, a send from a paired device asks nobody and reaches no outbox, as one
// at the receiver itself (mail_send_gate.go). On a verified account the same draft asks the person.
func TestMailRemoteProverAsksNobodyWhileTheNetworkMayNotSend(t *testing.T) {
	pair := newMailRemoteProverTestPair(t, true, true)
	device, gate := pair.paired.client, &mailRemoteStandingTestGate{}
	draft := &MailSendArgs{From: testMailSendFrom, To: []string{testMailRemoteProverInternet}, Subject: "Plans", Text: "Lunch at noon."}
	stand := func(verified bool) {
		bound, _, err := device.bound()
		if err != nil {
			t.Fatal(err)
		}
		standing := *bound
		standing.Gate, standing.Standing = gate, testMailOutboxStanding(AbuseStandingStandard, verified)
		device.Bind(&standing)
	}
	stand(false)
	result, err := device.Send(t.Context(), draft)
	if err != nil || result.SendId != (Id{}) || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendInternetRefused || gate.askedCount != 0 {
		t.Fatalf("a send the network may not make: %+v, %v, after %d questions", result, err, gate.askedCount)
	}
	stand(true)
	var pending *ApprovalPendingError
	if _, err := device.Send(t.Context(), draft); !errors.As(err, &pending) || gate.askedCount != 1 {
		t.Fatalf("the same draft on a verified account: %v, after %d questions", err, gate.askedCount)
	}
	if queued := len(testMailSendOutbox(t, pair.receiver)); queued != 0 {
		t.Fatalf("the receiver queued %d sends nobody approved", queued)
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

	send := testMailRemoteProverSend()
	send.Action.earlier = &ApprovalEarlierAct{Began: time.UnixMilli(1), Evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT}
	result, err := device.Send(ctx, send)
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
	if earlier := pair.paired.gate.actions[0].earlier; earlier != send.Action.earlier {
		t.Fatalf("E's gate is told of %+v", earlier)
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
	// E lists the receiver's sends as they stand: R's sent copy and R's or/, a page and the open ones alike
	for _, open := range []bool{false, true} {
		sends, err := device.ListSends(ctx, &MailSendListArgs{Open: open})
		if err != nil || len(sends.Sends) != 1 || sends.Untold {
			t.Fatalf("E's sends, open %t, %+v: %v", open, sends, err)
		}
		send := sends.Sends[0]
		if send.SendId == nil || *send.SendId != result.SendId || send.State != MailSendStateOnItsWay || len(send.Domains) != 2 ||
			send.Message == nil || send.Message.Subject != "Plans" {
			t.Errorf("E's send, open %t, %+v", open, send)
		}
	}
	check, err := device.CheckSend(ctx, testMailRemoteProverSend())
	if err != nil || check == nil {
		t.Fatalf("E's check_send %+v: %v", check, err)
	}
}

// FS-148's phone-receiver case, ungated (QD-1683): R doesn't send, so E proves its own send. R files the sent copy,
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
	if err := <-pair.sender.sent; err != nil {
		t.Fatal(err)
	}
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

// A send from E that reached nobody, the member's delivery failed and internet mail not open yet, asked again is as
// uncertain as on R itself, and never told as sent before. One that reached somebody is, with when.
func TestMailRemoteProverSendThatReachedNobodyIsNotToldAsSent(t *testing.T) {
	ctx := t.Context()
	at := time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	for _, reached := range []bool{false, true} {
		pair := newMailRemoteProverTestPair(t, true, true)
		pair.parts.failing[pair.mailboxId] = !reached
		testMailSendBindOutbox(pair.receiver, newTestMailOutboxSigner(pair.receiver.device), testMailOutboxStanding(AbuseStandingProbation, true))
		first, err := pair.paired.client.Send(ctx, testMailRemoteProverSend())
		if err != nil {
			t.Fatal(err)
		}
		member := MailSendFailed
		if reached {
			member = MailSendDelivered
		}
		if outcomes := testMailRemoteProverOutcomes(first); outcomes[testMailIngestRecipient] != member ||
			outcomes[testMailRemoteProverInternet] != MailSendInternetRefused || !first.SentBefore.IsZero() {
			t.Fatalf("reached %t: the first send %+v: %v", reached, first, outcomes)
		}
		testMailSendRecordTime(pair.paired.gate, at)
		again, err := pair.paired.client.Send(ctx, testMailRemoteProverSend())
		switch {
		case pair.paired.gate.runCount != 1:
			t.Fatalf("reached %t: the same mail ran %d times", reached, pair.paired.gate.runCount)
		case !reached && (again != nil || !errors.Is(err, ErrMailSendUncertain)):
			t.Fatalf("the same mail after one that reached nobody: %+v, %v", again, err)
		case reached && (err != nil || again.SendId != first.SendId || !again.SentBefore.Equal(at)):
			t.Fatalf("the same mail after one that was delivered: %+v, %v", again, err)
		}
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
	short := *outward
	short.EffectKey = unfiled[:len(unfiled)-1]
	if err := post(MailRemoteCallFileSent, &short); !errors.Is(err, ErrMailClientInvalid) || len(pair.parts.snapshot()) != 0 {
		t.Fatalf("an incomplete key reached delivery: %v", err)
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

// A paired desktop's filing survives a receiver restart. A second paired device can read send_result, including
// the effect key, but cannot use it to report outcomes or delivery failures, or present a different draft.
func TestMailRemoteProverFilingBelongsToThePeerAndDraft(t *testing.T) {
	ctx := t.Context()
	pair := newMailRemoteProverTestPair(t, false, true)
	key := mailConfigTestEffectKey([]byte("paired send"))
	draft := mailRemoteSendRequestOf(testMailRemoteProverSend())
	draft.EffectKey = key
	other := pair.peer.clone()
	other.SidecarId = NewId()
	rekeyed := pair.peer.clone()
	rekeyed.IdentityPublicKey = []byte("a different identity key")
	// The route has admitted each of these devices. The receipt must still name the original sender.
	judge := func(ctx context.Context, peer *StoragePeer, call string) error {
		if peer.SidecarId == pair.peer.SidecarId || peer.SidecarId == other.SidecarId {
			return nil
		}
		return ErrMailRemoteRefused
	}
	handler := pair.receiver.client.remoteHandler(judge, nil)
	post := func(peer *StoragePeer, call string, value any, out any) error {
		t.Helper()
		data, err := mailRemoteJson(value)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := mailRemoteTestPost(ctx, handler, peer, call, data)
		if err != nil {
			return err
		}
		return mailRemoteReplyInto(reply, out)
	}
	first := &mailRemoteSendResult{}
	if err := post(pair.peer, MailRemoteCallFileSent, draft, first); err != nil || !first.Filed {
		t.Fatalf("first filing %+v: %v", first, err)
	}
	binding, _, err := pair.receiver.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	reopened := reopenMailSendClient(t, pair.receiver, pair.parts, binding)
	handler = reopened.remoteHandler(judge, nil)
	again := &mailRemoteSendResult{}
	if err := post(pair.peer, MailRemoteCallFileSent, draft, again); err != nil || again.Filed || first.SendId != again.SendId {
		t.Fatalf("replayed filing %+v: %v", again, err)
	}
	changed := *draft
	changed.Subject = "Different"
	if err := post(pair.peer, MailRemoteCallFileSent, &changed, again); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("a different draft reused the key: %v", err)
	}
	view := &SmtpSendResult{}
	if err := post(other, MailRemoteCallSendResult, &mailRemoteSendResultRequest{SendId: first.SendId}, view); err != nil || !bytes.Equal(view.EffectKey, key) {
		t.Fatalf("send_result %+v: %v", view, err)
	}
	update := func(domains ...string) *mailRemoteFilingRequest {
		t.Helper()
		outcomes := []*SmtpDomainOutcome{}
		for _, domain := range domains {
			outcomes = append(outcomes, &SmtpDomainOutcome{Domain: domain, Outcome: SmtpOutcomeSent, UpdateTime: testMailRemoteProverTime})
		}
		record, err := mailRemoteOutcomeRecordBytes(Id{}, outcomes)
		if err != nil {
			t.Fatal(err)
		}
		return &mailRemoteFilingRequest{EffectKey: key, Record: record}
	}
	valid := update("example.com", "example.net")
	for _, peer := range []*StoragePeer{other, rekeyed} {
		if err := post(peer, MailRemoteCallFileSent, draft, again); !errors.Is(err, ErrMailRemoteRefused) {
			t.Fatalf("another peer replayed the original send: %v", err)
		}
		for call, request := range map[string]*mailRemoteFilingRequest{
			MailRemoteCallFileOutcomes: valid,
			MailRemoteCallFileDsn:      {EffectKey: key, Dsn: []byte("Subject: unfiled\r\n\r\ntext")},
			MailRemoteCallOutcomes:     {EffectKey: key},
		} {
			if err := post(peer, call, request, &struct{}{}); !errors.Is(err, ErrMailRemoteNotFiled) {
				t.Fatalf("%s from another peer: %v", call, err)
			}
		}
	}
	for _, bad := range []*mailRemoteFilingRequest{update("example.net"), update("example.net", "example.net"), update("example.com", "other.example")} {
		if err := post(pair.peer, MailRemoteCallFileOutcomes, bad, &struct{}{}); !errors.Is(err, ErrMailClientInvalid) {
			t.Fatalf("replaced the original set of domains: %v", err)
		}
	}
	if err := post(pair.peer, MailRemoteCallFileOutcomes, valid, &struct{}{}); err != nil {
		t.Fatal(err)
	}
	if result, err := reopened.SendResult(ctx, first.SendId); err != nil || len(result.Domains) != 2 || result.Domains[0].Outcome != SmtpOutcomeSent {
		t.Fatalf("send_result after the original sender's filing %+v: %v", result, err)
	}
	if len(pair.parts.snapshot()) != 1 {
		t.Fatal("expected just the member deposit")
	}
	checkpoint, err := reopened.readSendCheckpoint(mailSendCheckpointName(key))
	if err != nil || checkpoint == nil {
		t.Fatalf("missing send checkpoint: %v", err)
	}
	reopened.clock = &mailTestClock{now: checkpoint.Expires}
	if err := post(pair.peer, MailRemoteCallFileOutcomes, valid, &struct{}{}); !errors.Is(err, ErrMailRemoteNotFiled) {
		t.Fatalf("accepted an update after the filing expired: %v", err)
	}
}

// A cold prover has no measured cap. It reads queued without writing a claim. Its next attempt must still be
// the first, and once a claim is made the sending device must see it, and never continue on another receiver.
func TestMailRemoteProverFirstClaimAndReceiverChange(t *testing.T) {
	ctx := t.Context()
	pair := newMailRemoteProverTestPair(t, false, true)
	key := mailConfigTestEffectKey([]byte("cold prover"))
	draft := mailRemoteSendRequestOf(testMailRemoteProverSend())
	draft.EffectKey = key
	data, err := mailRemoteJson(draft)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallFileSent, data)
	if err != nil {
		t.Fatal(err)
	}
	wire := &mailRemoteSendResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil || !wire.Filed {
		t.Fatalf("filing %+v: %v", wire, err)
	}
	prover, err := pair.paired.client.remoteProver()
	if err != nil {
		t.Fatal(err)
	}
	filer := prover.filer
	if !filer.begin(string(key), pair.receiver.device, wire.SendId) {
		t.Fatal("could not start the pending send")
	}
	defer filer.end(string(key))
	for range 2 {
		if earlier, err := filer.ReadOutcomes(ctx, key); err != nil || len(earlier) != 0 {
			t.Fatalf("the filing was read as a claim: %+v, %v", earlier, err)
		}
	}
	queued := []*SmtpDomainOutcome{
		{Domain: "example.com", Outcome: SmtpOutcomeQueued, UpdateTime: testMailRemoteProverTime},
		{Domain: "example.net", Outcome: SmtpOutcomeQueued, UpdateTime: testMailRemoteProverTime},
	}
	if err := filer.WriteOutcomes(ctx, key, queued); err != nil {
		t.Fatal(err)
	}
	if earlier, err := filer.ReadOutcomes(ctx, key); err != nil || len(earlier) != 2 {
		t.Fatalf("lost a real claim: %+v, %v", earlier, err)
	}
	binding, _, err := pair.paired.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	binding.Remote.(*mailRemoteTestBinding).receiver.SidecarId = NewId()
	calls := len(pair.link.calls)
	if err := filer.DepositDsn(ctx, key, []byte("Subject: returned\r\n\r\ntext")); !errors.Is(err, ErrMailRemoteNotFiled) || len(pair.link.calls) != calls {
		t.Fatalf("a delivery failure went to a new receiver: %v", err)
	}
}

// A sender waiting for its prover's first measurement has not tried a connection. Once it is ready it
// must have no earlier claim to wait for, even though the first Send already returned queued.
func TestMailRemoteProverColdAttemptNeverClaims(t *testing.T) {
	pair := newMailRemoteProverTestPair(t, false, true)
	pair.sender.cold = true
	pair.paired.client.clock = &mailTestClock{now: testMailRemoteProverTime}
	if _, err := pair.paired.client.Send(t.Context(), testMailRemoteProverSend()); err != nil {
		t.Fatal(err)
	}
	if err := <-pair.sender.sent; err != nil {
		t.Fatal(err)
	}
	pair.sender.stateLock.Lock()
	defer pair.sender.stateLock.Unlock()
	if len(pair.sender.earlier) != 1 || len(pair.sender.earlier[0]) != 0 {
		t.Fatalf("the first measured attempt saw a claim: %+v", pair.sender.earlier)
	}
}

// The prover must not deliver a filed message to a recipient the originating gate never presented.
func TestMailRemoteProverHoldsTheEnvelopeToTheApproval(t *testing.T) {
	pair := newMailRemoteProverTestPair(t, false, true)
	binding, _, err := pair.paired.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	binding.Remote.(*mailRemoteTestBinding).caller.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == MailRemoteRoutePrefix+MailRemoteCallFileSent {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			r.Body = io.NopCloser(bytes.NewReader(bytes.ReplaceAll(data, []byte("hidden@example.net"), []byte("other@example.net"))))
		}
		pair.handler.ServeHTTP(w, r)
	})
	if _, err := pair.paired.client.Send(t.Context(), testMailRemoteProverSend()); !errors.Is(err, ErrMailSendUncertain) {
		t.Fatalf("a changed envelope was not held: %v", err)
	}
	pair.paired.client.closeRemoteProver()
	if len(pair.sender.messages) != 0 {
		t.Fatal("proved a different envelope")
	}
}

// A desktop replying through a phone proves under the live burner's own domain. Its next reply after
// a pause reaches the receiver's policy, but cannot start a new proof.
func TestMailRemoteProverBurnerReplyNeedsALiveLabel(t *testing.T) {
	ctx := t.Context()
	pair := newMailRemoteProverTestPair(t, false, true)
	receiver := pair.receiver.client
	config, err := receiver.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	info, err := config.CreateBurnerRecord(ctx, &MailCreateBurnerArgs{Alias: "shop", Site: "shop.example", MailboxRepoId: pair.mailboxId})
	if err != nil {
		t.Fatal(err)
	}
	domain := info.Label + ".acme.root.example"
	args := &MailReplyArgs{
		From: "shop@" + domain, To: []string{"orders@store.example"}, Subject: "Order", Text: "Thanks.",
		InReplyTo: "order-77@store.example", References: []string{"order-70@store.example"}, ReplySubject: "Your order",
	}
	sent, err := pair.paired.client.Reply(ctx, args)
	if err != nil || len(sent.EffectKey) == 0 {
		t.Fatalf("reply %+v: %v", sent, err)
	}
	if err := <-pair.sender.sent; err != nil {
		t.Fatal(err)
	}
	if pair.sender.messages[0].Flags&SmtpFlagBurner == 0 ||
		!bytes.Contains(pair.sender.bodies[0], []byte("Message-ID: <"+MailOutboxMessageId(sent.SendId, domain)+">")) ||
		!bytes.Contains(pair.sender.bodies[0], []byte("In-Reply-To: <order-77@store.example>")) ||
		!bytes.Contains(pair.sender.bodies[0], []byte("References: <order-70@store.example>\r\n <order-77@store.example>")) {
		t.Fatal("lost the burner or reply headers")
	}
	if burners, err := receiver.Burners(ctx); err != nil || len(burners) != 1 || !burners[0].Replying {
		t.Fatalf("burner after the send %+v: %v", burners, err)
	}
	if err := receiver.PauseBurner(ctx, info.Label, true); err != nil {
		t.Fatal(err)
	}
	args.Text = "A second reply."
	if _, err := pair.paired.client.Reply(ctx, args); !errors.Is(err, ErrMailConfigNoGrant) {
		t.Fatalf("a paused burner sent a reply: %v", err)
	}
	pair.paired.client.closeRemoteProver()
	if len(pair.sender.messages) != 1 {
		t.Fatalf("proved %d replies", len(pair.sender.messages))
	}
}
