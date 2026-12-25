//go:build !ios_extension && !sidecar_http && !js

// A person's spam report (mail_spam_report.go) on the MailClient test world's in-memory mailbox, its messages stored by
// the real ingest from receivers' deposits, so the evidence above each is ingest's own; the api and the gate are the
// test's. What leaves is compared byte for byte: the headers alone to URnetwork, and only for mail it carried; the
// whole message to the provider only once the person turned it on, and only through the gate. Nothing leaves before the
// notice, and nothing leaves twice. Every name and address is synthetic.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The mail routes' fake with POST /abuse/mail-report, answering err.
type testMailSpamReportApi struct {
	*mailClientTestApi
	reportLock sync.Mutex
	err        error
	headers    [][]byte
}

// Keeps the headers reported.
func (self *testMailSpamReportApi) AbuseMailReport(ctx context.Context, headers []byte) error {
	self.reportLock.Lock()
	defer self.reportLock.Unlock()
	self.headers = append(self.headers, bytes.Clone(headers))
	return self.err
}

// Sets what the route answers.
func (self *testMailSpamReportApi) answer(err error) {
	self.reportLock.Lock()
	defer self.reportLock.Unlock()
	self.err = err
}

// The reports taken, in order.
func (self *testMailSpamReportApi) taken() [][]byte {
	self.reportLock.Lock()
	defer self.reportLock.Unlock()
	return slices.Clone(self.headers)
}

// The send world, whose device may also send as the address the messages reach, with the report route.
func newTestMailSpamReportWorld(t *testing.T) (*mailClientTestWorld, *testMailSpamReportApi, Id) {
	t.Helper()
	world, parts, mailboxId := newMailSendTestWorld(t)
	parts.maySend[world.device.String()+" "+testMailIngestRecipient] = true
	api := &testMailSpamReportApi{mailClientTestApi: world.api}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.Api = api
	world.client.Bind(&copied)
	return world, api, mailboxId
}

// A message from sender with subject, its headers claiming an X-UR-Ref anyone could write.
func testMailSpamReportMessage(sender string, subject string) []byte {
	return []byte("X-UR-Ref: v1.claimed\r\nFrom: Eve <" + sender + ">\r\nTo: " + testMailIngestRecipient + "\r\nSubject: " + subject +
		"\r\nMessage-ID: <" + strings.ToLower(subject) + "@" + sender[strings.Index(sender, "@")+1:] + ">\r\n\r\nA body that stays here: caf\xc3\xa9.\r\n")
}

// Deposits message with the evidence spfDomain and signers passed, and answers its ref once ingested.
func testMailSpamReportDeposit(t *testing.T, world *mailClientTestWorld, mailboxId Id, message []byte, spfDomain string, signers ...string) MailMessageRef {
	t.Helper()
	trailer := testMailIngestTrailer(world.ingest.receiverId, message)
	trailer.Evidence.Spf.Domain = spfDomain
	trailer.Evidence.Dkim = nil
	for _, signer := range signers {
		trailer.Evidence.Dkim = append(trailer.Evidence.Dkim, &protocol.DkimResult{Domain: signer, Selector: "s1", Result: protocol.DkimVerdict_DKIM_PASS})
	}
	deposit := world.ingest.repo.deposit(world.ingest.receiverId, world.ingest.receiverId, testMailIngestPlaintext(t, message, trailer))
	world.ingestAll(mailboxId)
	return MailMessageRef{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: deposit.id}
}

// The message as a list shows it.
func testMailSpamReportListed(t *testing.T, world *mailClientTestWorld, ref MailMessageRef) *MailInboxMessage {
	t.Helper()
	read, err := world.client.ReadMessage(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return &read.MailInboxMessage
}

// The two states of one confirmed report.
func testMailSpamReportStates(t *testing.T, world *mailClientTestWorld, ref MailMessageRef, noticeSeen bool) (*MailSpamReportResult, string) {
	t.Helper()
	result, err := world.client.ReportSpam(t.Context(), ref, &MailSpamReportArgs{Confirmed: true, NoticeSeen: noticeSeen})
	if err != nil {
		t.Fatal(err)
	}
	return result, result.Network + " " + result.Provider
}

// The first tap marks the message spam, sends nothing and answers the design's notice; after the notice the report is
// the receiver's Received field and the message's own headers, and no byte more; it is made once and shown as made.
func TestMailSpamReportSendsTheHeadersOnceAfterTheNotice(t *testing.T) {
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	message := testMailSpamReportMessage("eve@globex.root.example", "Pills")
	ref := testMailSpamReportDeposit(t, world, mailboxId, message, "b.globex.root.example", "globex.root.example")

	first, states := testMailSpamReportStates(t, world, ref, false)
	if states != "notice off" || first.Notice != MailSpamReportNotice || len(api.taken()) != 0 {
		t.Fatalf("before the notice: %+v, %d reports", first, len(api.taken()))
	}
	if shown := testMailSpamReportListed(t, world, ref); shown.Verdict != MailInboxVerdictSpam || shown.Reported {
		t.Fatalf("the message after the first tap: %+v", shown)
	}
	if preference, err := world.client.SpamReportPreference(t.Context()); err != nil || preference.NoticeSeen {
		t.Fatalf("a notice nobody read is kept as read: %+v, %v", preference, err)
	}

	second, states := testMailSpamReportStates(t, world, ref, true)
	if states != "reported off" || second.Notice != "" {
		t.Fatalf("after the notice: %+v", second)
	}
	reports := api.taken()
	if len(reports) != 1 {
		t.Fatalf("%d reports", len(reports))
	}
	received, headers, ok := bytes.Cut(reports[0], []byte("X-UR-Ref: "))
	wantHeaders, _, _ := bytes.Cut(message, []byte("\r\n\r\n"))
	if !ok || string(headers) != strings.TrimPrefix(string(wantHeaders), "X-UR-Ref: ")+"\r\n\r\n" {
		t.Fatalf("the message's headers %q", headers)
	}
	if text := string(received); !strings.HasPrefix(text, "Received: from out.sender.example (") || !strings.Contains(text, "[192.0.2.7]") ||
		strings.Count(text, "Received: ") != 1 || strings.Contains(text, "Authentication-Results") {
		t.Fatalf("above the headers: %q", received)
	}
	shown := testMailSpamReportListed(t, world, ref)
	if !shown.Reported || slices.Contains(shown.Labels, MailLabelReported) {
		t.Fatalf("the message after its report: %+v", shown)
	}

	// the notice stands for the next message, and this one is never reported again
	if _, states := testMailSpamReportStates(t, world, ref, false); states != "reported off" || len(api.taken()) != 1 {
		t.Fatalf("reported again: %s, %d reports", states, len(api.taken()))
	}
}

// A sender may end the header section with a bare line feed, which a reader of the message takes for its end, and put a
// CRLF blank line further down in the text. The report never carries that text: such a message is reported to nobody and
// stays the person's spam.
func TestMailSpamReportNeverTakesTextForHeaders(t *testing.T) {
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	for subject, blankLine := range map[string]string{"Bare": "\n\n", "Mixed": "\r\n\n"} {
		message := bytes.Replace(testMailSpamReportMessage("eve@globex.root.example", subject), []byte("\r\n\r\n"), []byte(blankLine), 1)
		message = append(message, "\r\nMore of the text.\r\n"...)
		if !bytes.Contains(message, []byte("\r\n\r\n")) {
			t.Fatal("the text holds no CRLF blank line, so this test shows nothing")
		}
		ref := testMailSpamReportDeposit(t, world, mailboxId, message, "b.globex.root.example", "globex.root.example")
		if _, states := testMailSpamReportStates(t, world, ref, true); states != "refused off" {
			t.Errorf("%s: %s", subject, states)
		}
		if shown := testMailSpamReportListed(t, world, ref); shown.Verdict != MailInboxVerdictSpam || shown.Reported {
			t.Errorf("%s is shown as %+v", subject, shown)
		}
	}
	for _, report := range api.taken() {
		t.Errorf("a report left: %q", report)
	}
}

// Only what reception sealed says URnetwork carried a message: a network's signature, or an envelope of one, which a
// custom domain's mail keeps. A header that claims it, and every other sender, sends URnetwork nothing.
func TestMailSpamReportSendsUrnetworkOnlyWhatItCarried(t *testing.T) {
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	custom := testMailSpamReportDeposit(t, world, mailboxId, testMailSpamReportMessage("eve@shop.example", "Custom"), "b.globex.root.example", "shop.example")
	if _, states := testMailSpamReportStates(t, world, custom, true); states != "reported off" || len(api.taken()) != 1 {
		t.Fatalf("a custom domain's mail: %s, %d reports", states, len(api.taken()))
	}
	for subject, signer := range map[string]string{"Claimed": "sender.example", "Suffix": "notroot.example"} {
		ref := testMailSpamReportDeposit(t, world, mailboxId, testMailSpamReportMessage("eve@"+signer, subject), signer, signer)
		if _, states := testMailSpamReportStates(t, world, ref, true); states != "not_carried off" {
			t.Errorf("%s: %s", subject, states)
		}
		if shown := testMailSpamReportListed(t, world, ref); shown.Verdict != MailInboxVerdictSpam || shown.Reported {
			t.Errorf("%s is shown as %+v", subject, shown)
		}
	}
	if len(api.taken()) != 1 {
		t.Errorf("%d reports", len(api.taken()))
	}
}

// The provider gets the whole message only once the person turned that on, from the address it reached and through the
// gate: nothing is queued while a person decides, then one RFC 5965 report of the same bytes, and never a second.
func TestMailSpamReportSendsTheProviderTheMessageThroughTheGate(t *testing.T) {
	ctx := t.Context()
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	message := testMailSpamReportMessage("eve@sender.example", "Offers")
	ref := testMailSpamReportDeposit(t, world, mailboxId, message, "sender.example", "sender.example", "out.mailer.example")
	actionsBefore, _ := world.gate.counts()
	if _, states := testMailSpamReportStates(t, world, ref, true); states != "not_carried off" {
		t.Fatalf("with the provider's switch off: %s", states)
	}
	on := true
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{ToProvider: &on}); err != nil {
		t.Fatal(err)
	}
	testMailSubmitHold(world.gate, true)
	pending, states := testMailSpamReportStates(t, world, ref, false)
	if states != "not_carried pending" || pending.ApprovalId == nil || len(testMailSendOutbox(t, world)) != 0 {
		t.Fatalf("while a person decides: %+v", pending)
	}
	asked := bytes.Clone(world.gate.lastAction().Canonical)
	testMailSubmitHold(world.gate, false)
	if _, states := testMailSpamReportStates(t, world, ref, false); states != "not_carried reported" {
		t.Fatalf("once approved: %s", states)
	}
	action := world.gate.lastAction()
	if action.Kind != SidecarActionMail || !bytes.Equal(action.Canonical, asked) {
		t.Fatal("the report sent is not the one the person was asked about")
	}
	outbox := testMailSendOutbox(t, world)
	if len(outbox) != 1 || len(api.taken()) != 0 {
		t.Fatalf("%d queued, %d reports to URnetwork", len(outbox), len(api.taken()))
	}
	for _, file := range outbox {
		queued := testSmtpOutboxMessage(t, file)
		testMailSpamReportCheckProviderMessage(t, queued, message)
		// what the member's host does with it next: §14.6's assembly, which takes the send's Message-ID and 7-bit octets alone
		_, domain, _ := strings.Cut(testMailIngestRecipient, "@")
		wire, err := AssembleSmtpMessage(&SmtpAssembleArgs{Message: queued, HeaderFromDomain: domain, MessageIdDomain: domain, Now: time.Now()})
		if err != nil {
			t.Fatalf("the report cannot leave: %v", err)
		}
		wire.Close()
	}
	if _, states := testMailSpamReportStates(t, world, ref, false); states != "not_carried reported" || len(testMailSendOutbox(t, world)) != 1 {
		t.Fatalf("reported again: %s", states)
	}
	if actions, _ := world.gate.counts(); actions != actionsBefore+2 {
		t.Errorf("%d actions reached the gate, want 2", actions-actionsBefore)
	}
}

// A message no mail server would take again, with a bare CR or a header in no character set, is refused before anyone is
// asked: nothing is queued, the gate hears of nothing, and no label says it was reported.
func TestMailSpamReportRefusesTheProviderWhatMailCannotCarry(t *testing.T) {
	world, _, mailboxId := newTestMailSpamReportWorld(t)
	on := true
	if err := world.client.SetSpamReportPreference(t.Context(), &MailSpamReportPreferenceUpdate{ToProvider: &on}); err != nil {
		t.Fatal(err)
	}
	refs := []MailMessageRef{}
	for _, message := range [][]byte{
		append(testMailSpamReportMessage("eve@sender.example", "Return"), "one\rtwo\r\n"...),
		testMailSpamReportMessage("eve@sender.example", "Caf\xe9"),
	} {
		refs = append(refs, testMailSpamReportDeposit(t, world, mailboxId, message, "sender.example", "sender.example", "out.mailer.example"))
	}
	actionsBefore, _ := world.gate.counts()
	for index, ref := range refs {
		if _, states := testMailSpamReportStates(t, world, ref, true); states != "not_carried refused" {
			t.Errorf("message %d: %s", index, states)
		}
		if listed := testMailSpamReportListed(t, world, ref); slices.Contains(listed.Labels, MailLabelReportedProvider) {
			t.Errorf("message %d is noted as reported", index)
		}
	}
	if actions, _ := world.gate.counts(); actions != actionsBefore || len(testMailSendOutbox(t, world)) != 0 {
		t.Errorf("%d actions reached the gate, %d reports are queued", actions-actionsBefore, len(testMailSendOutbox(t, world)))
	}
}

// An RFC 5965 report to the signer's provider, carrying message whole under the receiver's Received field.
func testMailSpamReportCheckProviderMessage(t *testing.T, queued []byte, message []byte) {
	t.Helper()
	report, err := mail.ReadMessage(bytes.NewReader(queued))
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(report.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/report" || params["report-type"] != "feedback-report" ||
		report.Header.Get("To") != "abuse@mailer.example" || report.Header.Get("From") != testMailIngestRecipient {
		t.Fatalf("the report's header %v: %v", report.Header, err)
	}
	if _, err := report.Header.Date(); err != nil {
		t.Errorf("its date: %v", err)
	}
	parts := multipart.NewReader(report.Body, params["boundary"])
	bodies := map[string]string{}
	for {
		part, err := parts.NextRawPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		bodies[part.Header.Get("Content-Type")] = string(body)
		if part.Header.Get("Content-Type") == "message/rfc822" && part.Header.Get("Content-Transfer-Encoding") != "8bit" {
			t.Errorf("a message past ASCII is said to be %q", part.Header.Get("Content-Transfer-Encoding"))
		}
	}
	if len(bodies) != 3 || bodies["text/plain; charset=us-ascii"] == "" {
		t.Fatalf("the parts %v", bodies)
	}
	if feedback := bodies["message/feedback-report"]; !strings.Contains(feedback, "Feedback-Type: abuse\r\n") || !strings.Contains(feedback, "Version: 1\r\n") ||
		!strings.Contains(feedback, "User-Agent: ur-spam-report/") || !strings.Contains(feedback, "Arrival-Date: ") {
		t.Errorf("the machine's part %q", feedback)
	}
	carried := bodies["message/rfc822"]
	if !strings.HasPrefix(carried, "Received: ") || !strings.HasSuffix(carried, string(message)) || strings.Contains(carried, "Authentication-Results") {
		t.Errorf("the message carried %q", carried)
	}
}

// The provider is a signer beside the sender's own domain, or a public mailbox provider; a message only its sender's
// own domain signed names none, and mail URnetwork carried names URnetwork.
func TestMailSpamReportNamesTheProvider(t *testing.T) {
	for _, reading := range []struct {
		name     string
		clauses  []string
		from     string
		carried  bool
		provider string
	}{
		{name: "the sender's own domain alone", clauses: []string{"spf=pass smtp.mailfrom=sender.example", "dkim=pass header.d=mail.sender.example header.s=s1"}, from: "sender.example"},
		{name: "a sending service", clauses: []string{"dkim=pass header.d=sender.example header.s=s1", "dkim=pass header.d=out.mailer.example header.s=s2"}, from: "sender.example", provider: "mailer.example"},
		{name: "a public mailbox provider", clauses: []string{"dkim=pass header.d=" + mailBlockGmailDomain + " header.s=s1"}, from: mailBlockGmailDomain, provider: mailBlockGmailDomain},
		{name: "a signature that failed", clauses: []string{"dkim=fail header.d=out.mailer.example header.s=s2"}, from: "sender.example"},
		{name: "a quoted signer", clauses: []string{`dkim=pass header.d="out.mailer.example" header.s=s2`}, from: "sender.example"},
		{name: "a network's signature", clauses: []string{"dkim=pass header.d=globex.root.example header.s=s1"}, from: "globex.root.example", carried: true},
		{name: "a network's envelope", clauses: []string{"spf=pass smtp.mailfrom=b.globex.root.example", "dkim=pass header.d=shop.example header.s=s1"}, from: "shop.example", carried: true},
		{name: "an envelope that failed", clauses: []string{"spf=softfail smtp.mailfrom=b.globex.root.example"}, from: "globex.root.example"},
		{name: "a greeting's name", clauses: []string{"spf=pass smtp.helo=out.root.example"}, from: "sender.example"},
		{name: "the root itself", clauses: []string{"dkim=pass header.d=root.example header.s=s1"}, from: "root.example"},
		{name: "a name that ends as the root does", clauses: []string{"dkim=pass header.d=notroot.example header.s=s1"}, from: "notroot.example"},
	} {
		if carried, provider := mailSpamReportEvidence(reading.clauses, "root.example", reading.from); carried != reading.carried || provider != reading.provider {
			t.Errorf("%s: %t %q, want %t %q", reading.name, carried, provider, reading.carried, reading.provider)
		}
	}
	if carried, _ := mailSpamReportEvidence([]string{"dkim=pass header.d=globex.root.example header.s=s1"}, "", "globex.root.example"); carried {
		t.Error("a device that knows no root called a message carried")
	}
}

// The switches start with URnetwork on and the provider off, change one field at a time beside the inboxes' own
// settings; both off, a report marks the message and sends nothing.
func TestMailSpamReportKeepsThePersonsSwitches(t *testing.T) {
	ctx := t.Context()
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	want := MailSpamReportPreference{ToNetwork: true, Notice: MailSpamReportNotice}
	if preference, err := world.client.SpamReportPreference(ctx); err != nil || *preference != want {
		t.Fatalf("at first %+v, %v", preference, err)
	}
	name, off := "Receipts", false
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{ToNetwork: &off, NoticeSeen: true}); err != nil {
		t.Fatal(err)
	}
	name = "Bills"
	if err := world.client.SetInboxSettings(ctx, &MailInboxPreferenceUpdate{Address: testMailIngestRecipient, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	want = MailSpamReportPreference{NoticeSeen: true, Notice: MailSpamReportNotice}
	if preference, err := world.client.SpamReportPreference(ctx); err != nil || *preference != want {
		t.Fatalf("once changed %+v, %v", preference, err)
	}
	if settings, err := world.client.InboxSettings(ctx); err != nil || settings[testMailIngestRecipient] == nil || settings[testMailIngestRecipient].DisplayName != name {
		t.Fatalf("the inbox's settings %+v, %v", settings, err)
	}
	version := world.ingest.store.file(MailInboxPreferencesPath).version
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{ToNetwork: &off, ToProvider: &off, NoticeSeen: true}); err != nil {
		t.Fatal(err)
	}
	if world.ingest.store.file(MailInboxPreferencesPath).version != version {
		t.Error("a change to what stands wrote the file")
	}
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{}); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("an empty change: %v", err)
	}
	ref := testMailSpamReportDeposit(t, world, mailboxId, testMailSpamReportMessage("eve@globex.root.example", "Pills"), "b.globex.root.example", "globex.root.example")
	if _, states := testMailSpamReportStates(t, world, ref, false); states != "off off" || len(api.taken()) != 0 {
		t.Fatalf("with both off: %s, %d reports", states, len(api.taken()))
	}
	if shown := testMailSpamReportListed(t, world, ref); shown.Verdict != MailInboxVerdictSpam {
		t.Errorf("the message is shown as %+v", shown)
	}
}

// What the person switched off on one device, and the notice they read there, hold on their others.
func TestMailSpamReportSwitchesFollowThePerson(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	phoneId := world.repos.fixture.device(world.member, world.device.Bytes())
	world.repos.rebuild()
	world.enable()
	off := false
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{ToNetwork: &off, NoticeSeen: true}); err != nil {
		t.Fatal(err)
	}
	phone := newTestMailInboxPreferenceDevice(t, world, phoneId, world.ingest.store)
	want := MailSpamReportPreference{NoticeSeen: true, Notice: MailSpamReportNotice}
	if preference, err := phone.SpamReportPreference(ctx); err != nil || *preference != want {
		t.Fatalf("on the phone %+v, %v", preference, err)
	}
}

// A report that did not arrive is made again by the next tap; one api refuses is not; neither is shown as made.
func TestMailSpamReportTriesAgainAfterAFailure(t *testing.T) {
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	ref := testMailSpamReportDeposit(t, world, mailboxId, testMailSpamReportMessage("eve@globex.root.example", "Pills"), "b.globex.root.example", "globex.root.example")
	for _, answer := range []struct {
		err    error
		states string
	}{
		{err: errors.New("no route to eve@globex.root.example"), states: "failed off"},
		{err: &SidecarApiError{Route: abuseMailReportRoute, Status: 429}, states: "failed off"},
		{err: &SidecarApiError{Route: abuseMailReportRoute, Status: 503}, states: "failed off"},
		{err: &SidecarApiError{Route: abuseMailReportRoute, Status: 403}, states: "refused off"},
	} {
		api.answer(answer.err)
		if _, states := testMailSpamReportStates(t, world, ref, true); states != answer.states {
			t.Errorf("%v: %s, want %s", answer.err, states, answer.states)
		}
		if testMailSpamReportListed(t, world, ref).Reported {
			t.Errorf("%v: shown as reported", answer.err)
		}
	}
	api.answer(nil)
	if _, states := testMailSpamReportStates(t, world, ref, false); states != "reported off" || len(api.taken()) != 5 {
		t.Fatalf("once api answers: %s, %d requests", states, len(api.taken()))
	}
}

// Without the person's confirmed tap, for a sent copy, a same-network deposit or a message no view holds, nothing is
// marked, filed or sent.
func TestMailSpamReportRefusesWhatIsNotThePersonsReceivedMail(t *testing.T) {
	ctx := t.Context()
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	ref := testMailSpamReportDeposit(t, world, mailboxId, testMailSpamReportMessage("eve@globex.root.example", "Pills"), "b.globex.root.example", "globex.root.example")
	for _, args := range []*MailSpamReportArgs{nil, {}, {NoticeSeen: true}} {
		if _, err := world.client.ReportSpam(ctx, ref, args); !errors.Is(err, ErrMailSpamReportConfirmation) {
			t.Errorf("unconfirmed: %v", err)
		}
	}
	if _, err := world.client.Send(ctx, &MailSendArgs{From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Lunch", Text: "At noon."}); err != nil {
		t.Fatal(err)
	}
	world.ingestAll(mailboxId)
	for _, folder := range []MailFolder{MailFolderInbox, MailFolderSent} {
		read := testMailSendRead(t, world, folder, "Lunch")
		if read == nil {
			t.Fatalf("%v holds no copy", folder)
		}
		member := MailMessageRef{Month: MailYearMonthOf(read.Entry.GetTime()), Id: mailEntryId(read.Entry)}
		if _, err := world.client.ReportSpam(ctx, member, &MailSpamReportArgs{Confirmed: true, NoticeSeen: true}); !errors.Is(err, ErrMailSpamReportScope) {
			t.Errorf("%v: %v", folder, err)
		}
	}
	if _, err := world.client.ReportSpam(ctx, MailMessageRef{Month: ref.Month, Id: NewId()}, &MailSpamReportArgs{Confirmed: true, NoticeSeen: true}); err == nil {
		t.Error("a message no view holds was reported")
	}
	if shown := testMailSpamReportListed(t, world, ref); shown.Verdict != "" || len(api.taken()) != 0 {
		t.Errorf("a refused report left %+v and %d reports", shown, len(api.taken()))
	}
	if world.ingest.store.file(MailInboxPreferencesPath) != nil {
		t.Error("a refused report kept a notice as read")
	}
}
