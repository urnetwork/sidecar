//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

// MAIL-M9-01's submission server on MAIL-M7-18's send world, through go-smtp's own client: §22.5's §5 row, plaintext
// only on loopback; AUTH over the local credential at a bounded rate and MAIL refused before it; a From outside
// mail:<alias>#send refused; an unapproved recipient held, then released by an approval of the same bytes; a mixed
// message splitting into its deposit and its queued rest; an unknown member address refused at RCPT; a tainted run's
// send needing a fresh decision; and FuzzMailSubmission.

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network's client world behind one submission server, its credential made, on a clock the test moves.
type testMailSubmissionWorld struct {
	t         *testing.T
	clock     *testMailCredentialClock
	send      *mailClientTestWorld
	parts     *mailSendTestParts
	mailboxId Id
	// the network's credential and its secret's text
	credential *MailLocalCredential
	secret     string
	server     *MailSubmissionServer
	fed        *testMailImapListener
}

func newTestMailSubmissionWorld(t *testing.T, settings *MailSubmissionSettings) *testMailSubmissionWorld {
	t.Helper()
	send, parts, mailboxId := newMailSendTestWorld(t)
	credential, err := NewMailLocalCredential(&testMailSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := NewMailLocalCredentialSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := credential.Install(secret.Verifier); err != nil {
		t.Fatal(err)
	}
	world := &testMailSubmissionWorld{
		t:          t,
		clock:      newTestMailCredentialClock(time.UnixMilli(testMailIngestPushMillis)),
		send:       send,
		parts:      parts,
		mailboxId:  mailboxId,
		credential: credential,
		secret:     secret.Text,
		fed:        newTestMailImapListener(),
	}
	account := &MailSubmissionAccount{NetworkId: testNetworkId, Credential: credential, Submitter: send.client}
	world.server, err = NewMailSubmissionServer(context.Background(), &MailSubmissionServerArgs{
		Accounts: func() []*MailSubmissionAccount { return []*MailSubmissionAccount{account} },
		Clock:    world.clock,
		Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		world.server.Serve(world.fed)
		close(served)
	}()
	t.Cleanup(func() {
		world.server.Close()
		<-served
	})
	return world
}

// A client on a connection the server reads as loopback plaintext.
func (self *testMailSubmissionWorld) loopbackClient() *smtp.Client {
	self.t.Helper()
	server, client := net.Pipe()
	self.fed.offer(self.t, server, true, false)
	smtpClient := smtp.NewClient(client)
	self.t.Cleanup(func() { smtpClient.Close() })
	if err := smtpClient.Hello("client.example"); err != nil {
		self.t.Fatal(err)
	}
	return smtpClient
}

// A loopback client signed in with the world's credential.
func (self *testMailSubmissionWorld) signedIn() *smtp.Client {
	self.t.Helper()
	client := self.loopbackClient()
	if err := client.Auth(sasl.NewPlainClient("", MailLocalCredentialUser, self.secret)); err != nil {
		self.t.Fatalf("AUTH: %v", err)
	}
	return client
}

// Sends message to recipients on client: the first error, of MAIL, a RCPT or DATA.
func testMailSubmit(client *smtp.Client, recipients []string, message string) error {
	if err := client.Mail(testMailSendFrom, nil); err != nil {
		return err
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(recipient, nil); err != nil {
			return err
		}
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write([]byte(message)); err != nil {
		return err
	}
	return writer.Close()
}

// A message from from, as a mail client writes one.
func testMailSubmissionMessage(from string, subject string) string {
	return "From: Ann <" + from + ">\r\nTo: " + testMailIngestRecipient + ", someone@outside.example\r\nSubject: " + subject +
		"\r\nDate: Wed, 02 Dec 2026 09:30:12 +0100\r\nMessage-ID: <client-1@laptop.example>\r\nUser-Agent: Example Mail 1.0\r\n\r\n" +
		"Dinner at eight.\r\n"
}

// The SMTP code of err, 0 for none.
func testMailSubmitCode(err error) int {
	var smtpErr *smtp.SMTPError
	if errors.As(err, &smtpErr) {
		return smtpErr.Code
	}
	return 0
}

// A connection off loopback that is not TLS gets no greeting, only a close; a TLS one is served and takes AUTH; a
// connection marked TLS that is not one is closed; a loopback one is served plaintext.
func TestMailSubmissionPlaintextOnlyOnLoopback(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)

	plainServer, plainClient := net.Pipe()
	defer plainClient.Close()
	world.fed.offer(t, plainServer, false, false)
	if read, err := plainClient.Read(make([]byte, 64)); err == nil {
		t.Fatalf("a plain connection off loopback read %d bytes", read)
	}

	serverConfig, _, _, err := EvsGitSelfSignedTls([]string{"submission.example"}, world.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(serverConfig.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	tlsServer, tlsClient := net.Pipe()
	world.fed.offer(t, tls.Server(tlsServer, serverConfig), false, true)
	client := smtp.NewClient(tls.Client(tlsClient, &tls.Config{ServerName: "submission.example", RootCAs: roots, Time: world.clock.Now}))
	defer client.Close()
	if err := client.Hello("client.example"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := client.Extension("STARTTLS"); ok {
		t.Fatal("STARTTLS offered on a TLS connection")
	}
	if err := client.Auth(sasl.NewPlainClient("", MailLocalCredentialUser, world.secret)); err != nil {
		t.Fatalf("AUTH over TLS: %v", err)
	}

	fakeServer, fakeClient := net.Pipe()
	defer fakeClient.Close()
	world.fed.offer(t, fakeServer, false, true)
	if read, err := fakeClient.Read(make([]byte, 64)); err == nil {
		t.Fatalf("a connection marked TLS but plain read %d bytes", read)
	}

	world.signedIn()
}

// MAIL before AUTH is refused 530; a wrong credential is refused 535 only once its cost has passed on the clock, and
// the right one opens the session.
func TestMailSubmissionAuthenticatesItsCallerAtABoundedRate(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	client := world.loopbackClient()
	if err := client.Mail(testMailSendFrom, nil); testMailSubmitCode(err) != 530 {
		t.Fatalf("MAIL before AUTH: %v", err)
	}
	answered := make(chan error, 1)
	go func() {
		answered <- client.Auth(sasl.NewPlainClient("", MailLocalCredentialUser, "not the secret"))
	}()
	for !slices.Contains(world.clock.pending(), DefaultMailLocalCredentialSettings().FailureDelay) {
		select {
		case err := <-answered:
			t.Fatalf("a refusal answered before its wait: %v", err)
		case <-world.clock.added:
		}
	}
	world.clock.Advance(DefaultMailLocalCredentialSettings().FailureDelay)
	if err := <-answered; testMailSubmitCode(err) != 535 {
		t.Fatalf("a wrong credential: %v", err)
	}
	world.signedIn()
}

// A credential made anew ends the sending of every session the one before opened: at MAIL, at RCPT, at DATA, and where it
// was replaced while the message came in. Nothing is kept, deposited or queued, and the new one sends.
func TestMailSubmissionReplacedCredentialSendsNothing(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	message := testMailSubmissionMessage(testMailSendFrom, "Late")
	atMail, atRcpt, atData, inData := world.signedIn(), world.signedIn(), world.signedIn(), world.signedIn()
	for _, client := range []*smtp.Client{atRcpt, atData, inData} {
		if err := client.Mail(testMailSendFrom, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, client := range []*smtp.Client{atData, inData} {
		if err := client.Rcpt(testMailIngestRecipient, nil); err != nil {
			t.Fatal(err)
		}
	}
	writer, err := inData.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}

	replacement, err := NewMailLocalCredentialSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.credential.Install(replacement.Verifier); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); testMailSubmitCode(err) != 530 {
		t.Errorf("a message that was coming in: %v", err)
	}
	if err := atMail.Mail(testMailSendFrom, nil); testMailSubmitCode(err) != 530 {
		t.Errorf("MAIL: %v", err)
	}
	if err := atRcpt.Rcpt(testMailIngestRecipient, nil); testMailSubmitCode(err) != 530 {
		t.Errorf("RCPT: %v", err)
	}
	writer, err = atData.Data()
	if err == nil {
		_, writeErr := writer.Write([]byte(message))
		err = errors.Join(writeErr, writer.Close())
	}
	if testMailSubmitCode(err) != 530 {
		t.Errorf("DATA: %v", err)
	}
	if len(world.parts.snapshot()) != 0 || len(testMailSendOutbox(t, world.send)) != 0 {
		t.Fatal("a replaced credential sent")
	}
	world.secret = replacement.Text
	if err := testMailSubmit(world.signedIn(), []string{testMailIngestRecipient}, message); err != nil {
		t.Fatalf("the new credential: %v", err)
	}
}

// A From this account may not send as is refused 553 at DATA, and nothing is kept, deposited or queued.
func TestMailSubmissionRefusesAFromOutsideItsSendGrant(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	err := testMailSubmit(world.signedIn(), []string{testMailIngestRecipient}, testMailSubmissionMessage("bo@acme.root.example", "Forged"))
	if testMailSubmitCode(err) != 553 {
		t.Fatalf("a From outside the grant: %v", err)
	}
	if len(world.parts.snapshot()) != 0 || len(testMailSendOutbox(t, world.send)) != 0 {
		t.Fatal("a refused From sent")
	}
}

// A message to an unapproved internet recipient is held for an I-8 approval, answered 451 4.7.1 naming it, nothing
// kept, deposited or queued; once a person approves, the same bytes sent again go: the member part deposits and the
// rest queues at o/, answered 250. The action is the submission's, its body the message's bytes.
func TestMailSubmissionHoldsAnUnapprovedRecipientUntilApproved(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	message := testMailSubmissionMessage(testMailSendFrom, "Plans")
	recipients := []string{testMailIngestRecipient, "Someone@outside.example", "someone@outside.example", "hidden@elsewhere.example"}

	testMailSubmitHold(world.send.gate, true)
	err := testMailSubmit(world.signedIn(), recipients, message)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 || smtpErr.EnhancedCode != (smtp.EnhancedCode{4, 7, 1}) ||
		!strings.Contains(smtpErr.Message, evsTestId("pending approval").String()) {
		t.Fatalf("a held submission: %v", err)
	}
	if len(world.parts.snapshot()) != 0 || len(testMailSendOutbox(t, world.send)) != 0 || testMailSendRead(t, world.send, MailFolderSent, "Plans") != nil {
		t.Fatal("a held submission kept, deposited or queued")
	}
	held := world.send.gate.lastAction()
	stored, err := ParseStoredCanonicalAction(held.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stored.Action.GetRecipients(), recipients) || stored.Action.GetAlias() != testMailSendFrom ||
		!strings.Contains(stored.Action.GetPreview(), "Dinner at eight.") {
		t.Fatalf("the held action %+v", stored.Action)
	}

	testMailSubmitHold(world.send.gate, false)
	if err := testMailSubmit(world.signedIn(), recipients, message); err != nil {
		t.Fatalf("the approved submission: %v", err)
	}
	if passed := world.send.gate.lastAction(); !bytes.Equal(passed.Canonical, held.Canonical) {
		t.Fatal("the same bytes built another action")
	}
	deposits := world.parts.snapshot()
	if len(deposits) != 1 || deposits[0].repoId != world.mailboxId || !slices.Equal(deposits[0].deposit.GetRecipients(), []string{testMailIngestRecipient}) {
		t.Fatalf("deposits %+v", deposits)
	}
	files := testMailSendOutbox(t, world.send)
	if len(files) != 1 {
		t.Fatalf("%d entries", len(files))
	}
	for _, file := range files {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(file.Signed, signed); err != nil {
			t.Fatal(err)
		}
		entry := &protocol.SmtpOutboxEntry{}
		if err := proto.Unmarshal(signed.Body, entry); err != nil || !slices.Equal(entry.GetRecipients(), recipients[1:]) {
			t.Fatalf("submitted envelope %v: %v", entry.GetRecipients(), err)
		}
		queuedMessage := testSmtpOutboxMessage(t, file)
		if bytes.Contains(queuedMessage, []byte("hidden@")) || !bytes.Contains(queuedMessage, []byte("Dinner at eight.")) {
			t.Fatal("the queued message is not the submission's, Bcc stripped")
		}
	}
	if testMailSendRead(t, world.send, MailFolderSent, "Plans") == nil {
		t.Fatal("no sent copy")
	}
}

// A gate that answers every action with err and runs none.
type testMailSubmissionAnswerGate struct {
	err error
}

// Answers the test's error, nil for an action that may go ahead.
func (self *testMailSubmissionAnswerGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.err
}

// Takes no lookup.
func (self *testMailSubmissionAnswerGate) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	return func() {}
}

// Only the gate's own refusal is a 5yz, at which a mail client drops the message for good. A read that failed, a time
// that ran out and a grace that holds the outbox answer 451, so the client keeps the message and sends it again; a
// grace beside a member the message did reach is refused, since each try would bring that member another copy.
func TestMailSubmissionRefusesForGoodOnlyWhatIsRefused(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	message := testMailSubmissionMessage(testMailSendFrom, "Plans")
	outside := []string{"someone@outside.example"}
	for _, test := range []struct {
		err  error
		code int
	}{
		{err: errors.New("the api is away"), code: 451},
		{err: context.DeadlineExceeded, code: 451},
		{err: ErrMailUnbound, code: 451},
		{err: ErrMailOutboxStanding, code: 451},
		{err: errors.Join(ErrSidecarEffectNotDone, errors.New("the store is away")), code: 451},
		{err: ErrSidecarGateDenied, code: 554},
		{err: ErrSidecarActionPolicy, code: 554},
		{err: errors.Join(errors.New("asked"), ErrApprovalDenied), code: 554},
		{err: ErrApprovalExpired, code: 554},
	} {
		testMailSubmitRebind(world.send, &testMailSubmissionAnswerGate{err: test.err})
		if err := testMailSubmit(world.signedIn(), outside, message); testMailSubmitCode(err) != test.code {
			t.Errorf("a gate that answers %q: %v, not %d", test.err, err, test.code)
		}
	}
	if len(world.parts.snapshot()) != 0 || len(testMailSendOutbox(t, world.send)) != 0 {
		t.Fatal("a refused or failed submission sent")
	}

	world.send.client.stateLock.Lock()
	world.send.client.binding.Grace = func() *MailGrace {
		return &MailGrace{Kind: StorageGraceKindChosen, End: time.UnixMilli(1796601600000).UTC(), Hosted: true}
	}
	world.send.client.stateLock.Unlock()
	if err := testMailSubmit(world.signedIn(), outside, message); testMailSubmitCode(err) != 451 {
		t.Fatalf("internet mail in a grace: %v", err)
	}
	if err := testMailSubmit(world.signedIn(), []string{testMailIngestRecipient, outside[0]}, message); testMailSubmitCode(err) != 554 || len(world.parts.snapshot()) != 1 {
		t.Fatalf("a member's mail beside it: %v, %d deposits", err, len(world.parts.snapshot()))
	}
}

// A mail client sends the same bytes again until they are taken, so an approved message that went to nobody is never
// answered 250 for its spent approval: where nothing was tried the person is asked again and it goes, and where a part of
// it went the client hears that some of its recipients were refused, also from a client opened anew.
func TestMailSubmissionNeverTakesWhatNeverWent(t *testing.T) {
	outside := []string{"someone@outside.example"}
	message := testMailSubmissionMessage(testMailSendFrom, "Plans")

	world := newTestMailSubmissionWorld(t, nil)
	testMailSendBindOutbox(world.send, newTestMailOutboxSigner(world.send.device), func(ctx context.Context) (*AbuseStatus, error) {
		return nil, errors.New("the api is away")
	})
	if err := testMailSubmit(world.signedIn(), outside, message); testMailSubmitCode(err) != 451 {
		t.Fatalf("an approved message while the standing does not read: %v", err)
	}
	if outcome := world.send.gate.lastAction().Outcome; outcome == nil || outcome.State != ApprovalOutcomeNotDone {
		t.Errorf("a use that tried nothing ended %+v", outcome)
	}
	testMailSendBindOutbox(world.send, newTestMailOutboxSigner(world.send.device), testMailOutboxStanding(AbuseStandingStandard, true))
	if err := testMailSubmit(world.signedIn(), outside, message); err != nil {
		t.Errorf("the same bytes once the standing reads: %v", err)
	}
	if queued := len(testMailSendOutbox(t, world.send)); queued != 1 {
		t.Errorf("%d entries queued for a message answered as sent", queued)
	}

	for _, test := range []struct {
		name     string
		standing AbuseStanding
		queued   int
	}{
		{name: "a member's deposit failed beside queued internet mail", standing: AbuseStandingStandard, queued: 1},
		{name: "a member's deposit failed beside refused internet mail", standing: AbuseStandingProbation, queued: 0},
	} {
		world := newTestMailSubmissionWorld(t, nil)
		testMailSendBindOutbox(world.send, newTestMailOutboxSigner(world.send.device), testMailOutboxStanding(test.standing, true))
		world.parts.stateLock.Lock()
		world.parts.failing[world.mailboxId] = true
		world.parts.stateLock.Unlock()
		recipients := []string{testMailIngestRecipient, outside[0]}
		if err := testMailSubmit(world.signedIn(), recipients, message); testMailSubmitCode(err) != 451 {
			t.Errorf("%s: %v", test.name, err)
		}
		if err := testMailSubmit(world.signedIn(), recipients, message); testMailSubmitCode(err) != 554 {
			t.Errorf("%s, the same bytes again: %v", test.name, err)
		}
		if queued := len(testMailSendOutbox(t, world.send)); queued != test.queued || len(world.parts.snapshot()) != 0 {
			t.Errorf("%s: %d entries and %d deposits", test.name, queued, len(world.parts.snapshot()))
		}
		binding, _, err := world.send.client.bound()
		if err != nil {
			t.Fatal(err)
		}
		reopened := reopenMailSendClient(t, world.send, world.parts, binding)
		result, err := reopened.SubmitMessage(t.Context(), &MailSubmitArgs{Message: []byte(message), Recipients: recipients})
		if err != nil || !result.missed {
			t.Errorf("%s, from a client opened anew: %+v, %v", test.name, result, err)
		}
	}
}

// A gate that has no decision on anything: it asks a person, unless the action says that nobody is to be asked.
type testMailSubmissionAskGate struct {
	testMailSubmissionAnswerGate
	stateLock sync.Mutex
	asked     int
}

func (self *testMailSubmissionAskGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if err := action.mayAsk(ctx); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	return &ApprovalPendingError{ApprovalId: evsTestId("pending approval")}
}

// A device that holds no outbox of its member's, an agent's or an unconsented one, asks nobody to approve internet mail
// that could not go from it: the message waits, whether a mail client's or a draft. Beside a member it asks as ever.
func TestMailSubmissionAsksNobodyWhereNothingCanBeQueued(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	gate := &testMailSubmissionAskGate{}
	testMailSubmitRebind(world.send, gate)
	world.parts.stateLock.Lock()
	world.parts.unwritable = map[Id]bool{world.mailboxId: true}
	world.parts.stateLock.Unlock()
	message := testMailSubmissionMessage(testMailSendFrom, "Plans")
	outside := []string{"someone@outside.example"}
	asked := func() int {
		gate.stateLock.Lock()
		defer gate.stateLock.Unlock()
		return gate.asked
	}
	var smtpErr *smtp.SMTPError
	if err := testMailSubmit(world.signedIn(), outside, message); !errors.As(err, &smtpErr) || smtpErr.Code != 451 ||
		smtpErr.EnhancedCode != (smtp.EnhancedCode{4, 3, 0}) || asked() != 0 {
		t.Errorf("a mail client's message: %v, %d asked", err, asked())
	}
	draft := testMailSubmitDraft()
	draft.To, draft.Cc, draft.Bcc = outside, nil, nil
	result, err := world.send.client.SubmitSend(t.Context(), draft)
	if err != nil || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendInternetWaits || asked() != 0 {
		t.Errorf("a draft: %+v, %v, %d asked", result, err, asked())
	}
	pending := &ApprovalPendingError{}
	draft.To = []string{testMailIngestRecipient, outside[0]}
	if _, err := world.send.client.SubmitSend(t.Context(), draft); !errors.As(err, &pending) || asked() != 1 {
		t.Errorf("a draft to a member too: %v, %d asked", err, asked())
	}
	world.parts.stateLock.Lock()
	world.parts.unwritable = nil
	world.parts.stateLock.Unlock()
	if err := testMailSubmit(world.signedIn(), outside, message); !errors.As(err, &smtpErr) ||
		smtpErr.EnhancedCode != (smtp.EnhancedCode{4, 7, 1}) || asked() != 2 {
		t.Errorf("a device with an outbox: %v, %d asked", err, asked())
	}
}

// A message to members alone goes at once with no approval, and a same-network address no record holds is refused
// at RCPT, 550 5.1.1.
func TestMailSubmissionDeliversToMembersAndRefusesAnUnknownOne(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	testMailSubmitHold(world.send.gate, true)
	actionsBefore, _ := world.send.gate.counts()
	if err := testMailSubmit(world.signedIn(), []string{testMailIngestRecipient}, testMailSubmissionMessage(testMailSendFrom, "Lunch")); err != nil {
		t.Fatalf("mail to members: %v", err)
	}
	if actionsAfter, _ := world.send.gate.counts(); actionsAfter != actionsBefore || len(world.parts.snapshot()) != 1 {
		t.Fatal("mail to members waited on the gate or was not deposited")
	}
	client := world.signedIn()
	if err := client.Mail(testMailSendFrom, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Rcpt("nobody@acme.root.example", nil); testMailSubmitCode(err) != 550 {
		t.Fatalf("an unknown member address: %v", err)
	}
}

// An outside recipient no RCPT of §14's carries is refused at its own RCPT, 501 5.1.3, so the mail app names it to the
// person, and the transaction's other recipients still go.
func TestMailSubmissionRefusesARecipientInternetMailCannotCarry(t *testing.T) {
	world := newTestMailSubmissionWorld(t, nil)
	client := world.signedIn()
	if err := client.Mail(testMailSendFrom, nil); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"a%b@outside.example", "bob@under_score.example", strings.Repeat("a", 65) + "@outside.example"} {
		var smtpErr *smtp.SMTPError
		if err := client.Rcpt(address, nil); !errors.As(err, &smtpErr) || smtpErr.Code != 501 {
			t.Errorf("RCPT %q: %v", address, err)
		}
	}
	if err := client.Rcpt("someone@outside.example", nil); err != nil {
		t.Fatal(err)
	}
	writer, err := client.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(testMailSubmissionMessage(testMailSendFrom, "Plans"))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("the other recipient's message: %v", err)
	}
	if count := len(testMailSendOutbox(t, world.send)); count != 1 {
		t.Fatalf("%d entries", count)
	}
}

// A tainted run's send needs a fresh decision, mail to members included: it waits on the gate, and an untainted
// run's same send goes at once (I-9).
func TestMailSendTaintedRunNeedsAFreshDecision(t *testing.T) {
	world, parts, _ := newMailSendTestWorld(t)
	tainted := map[Id]bool{testMailId(0x7a): true}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.RunTainted = func(runId Id) bool { return tainted[runId] }
	world.client.Bind(&copied)
	testMailSubmitHold(world.gate, true)
	taintedRun, cleanRun := testMailId(0x7a), testMailId(0x7b)
	_, err = world.client.Send(context.Background(), &MailSendArgs{
		From: testMailSendFrom, To: []string{testMailIngestRecipient}, Text: "x", Action: MailConfigActionArgs{RunId: &taintedRun},
	})
	var pending *ApprovalPendingError
	if !errors.As(err, &pending) || len(parts.snapshot()) != 0 {
		t.Fatalf("a tainted run's send to members: %v", err)
	}
	if held := world.gate.lastAction(); held.RunId == nil || *held.RunId != taintedRun {
		t.Fatal("the held action binds no run")
	}
	if _, err := world.client.Send(context.Background(), &MailSendArgs{
		From: testMailSendFrom, To: []string{testMailIngestRecipient}, Text: "x", Action: MailConfigActionArgs{RunId: &cleanRun},
	}); err != nil || len(parts.snapshot()) != 1 {
		t.Fatalf("an untainted run's send to members: %v", err)
	}
}

// A submitter that takes nothing, for the fuzz: every recipient known, every message refused as invalid.
type testMailSubmissionFuzzSubmitter struct{}

func (self *testMailSubmissionFuzzSubmitter) CheckSubmitRecipient(ctx context.Context, recipient string) error {
	return nil
}

func (self *testMailSubmissionFuzzSubmitter) SubmitMessage(ctx context.Context, args *MailSubmitArgs) (*MailSendResult, error) {
	return nil, ErrMailSendInvalid
}

// Whatever a client sends, the session neither panics nor outlives its connection, and its replies stay bounded.
func FuzzMailSubmission(f *testing.F) {
	f.Add([]byte("EHLO a\r\nAUTH PLAIN AHVyAHNlY3JldA==\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\nx\r\n.\r\nQUIT\r\n"))
	f.Add([]byte("HELO a\r\nMAIL FROM:<a@b>\r\nRSET\r\nNOOP\r\nVRFY x\r\nQUIT\r\n"))
	f.Add([]byte("EHLO a\r\nAUTH PLAIN\r\n*\r\nAUTH LOGIN\r\nBDAT 3 LAST\r\nabc"))
	settings := DefaultMailSubmissionSettings()
	settings.ReadTimeout = 5 * time.Second
	settings.WriteTimeout = 5 * time.Second
	credential, err := NewMailLocalCredential(&testMailSecrets{})
	if err != nil {
		f.Fatal(err)
	}
	secret, err := NewMailLocalCredentialSecret(nil)
	if err != nil {
		f.Fatal(err)
	}
	if err := credential.Install(secret.Verifier); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		login, err := NewMailLocalLogin(nil, &MailLocalCredentialSettings{
			CredentialByteCount: 32, FailureDelay: time.Nanosecond, FailureDelayMax: time.Nanosecond, FailureWindow: time.Minute, FailureAddressCount: 4,
		})
		if err != nil {
			t.Fatal(err)
		}
		account := &MailSubmissionAccount{Credential: credential, Submitter: &testMailSubmissionFuzzSubmitter{}}
		server, err := NewMailSubmissionServer(context.Background(), &MailSubmissionServerArgs{
			Accounts: func() []*MailSubmissionAccount { return []*MailSubmissionAccount{account} },
			Login:    login,
			Settings: settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		fed := newTestMailImapListener()
		served := make(chan struct{})
		go func() {
			server.Serve(fed)
			close(served)
		}()
		defer func() {
			server.Close()
			<-served
		}()
		serverConn, clientConn := net.Pipe()
		fed.offer(t, serverConn, true, false)
		readDone := make(chan int)
		go func() {
			total := 0
			buffer := make([]byte, 4096)
			for {
				read, err := clientConn.Read(buffer)
				total += read
				if err != nil {
					readDone <- total
					return
				}
			}
		}()
		clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		clientConn.Write(input)
		clientConn.Close()
		if total := <-readDone; 1024*1024 < total {
			t.Fatalf("replies of %d bytes", total)
		}
	})
}
