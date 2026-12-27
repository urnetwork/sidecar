//go:build !ios_extension && !sidecar_http && !js

// Burner's spam model and spam reports (mail_spam_choice.go) over the unsubscribe test's world, with a stand-in for the model and for the
// api. Only mail that the fixed limits leave to the model is read, once, and only a yes moves it. The person's word stands above the model's.
// Nothing is reported before they have read what a report sends, nothing that wasn't sent through URnetwork, and nothing but the head.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// See mailSpamReporter.
func (self *mailClientTestApi) ReportSpamHeaders(ctx context.Context, headerBlock []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.spamReportErr; err != nil {
		self.spamReportErr = nil
		return err
	}
	self.spamReports = append(self.spamReports, string(headerBlock))
	return nil
}

// A stand-in for the model: yes to a message whose question holds one of spam.
type testMailSpamJudge struct {
	stateLock sync.Mutex
	notReady  error
	failure   error
	spamWords []string
	asked     []string
	// called before each answer
	asking func()
}

// See mailSpamJudge.
func (self *testMailSpamJudge) ready(ctx context.Context, model string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.notReady
}

// See mailSpamJudge.
func (self *testMailSpamJudge) spam(ctx context.Context, model string, question string) (bool, string, error) {
	if self.asking != nil {
		self.asking()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failure != nil {
		return false, "", self.failure
	}
	self.asked = append(self.asked, question)
	return slices.ContainsFunc(self.spamWords, func(word string) bool { return strings.Contains(question, word) }), "acme-reader", nil
}

func (self *testMailSpamJudge) takeAsked() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := self.asked
	self.asked = nil
	return asked
}

func newTestMailSpamWorld(t *testing.T) (*mailClientTestWorld, *testMailSpamJudge, *mailTestClock) {
	t.Helper()
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	judge := &testMailSpamJudge{}
	world.client.spam.judge = judge
	return world, judge, world.client.clock.(*mailTestClock)
}

// Chooses model as a person did before the world's mail came.
func testMailSpamChoose(t *testing.T, world *mailClientTestWorld, model string) *MailVault {
	t.Helper()
	vault, err := world.client.Vault()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.changeSpamChoice(t.Context(), func(choice *mailSpamChoice) error {
		choice.Model, choice.Since = model, 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return vault
}

func testMailSpamPass(t *testing.T, world *mailClientTestWorld) time.Duration {
	t.Helper()
	retryTime := time.Time{}
	return world.client.passSpamModel(t.Context(), &retryTime)
}

// The messages of a folder, by subject.
func testMailSpamFolder(t *testing.T, world *mailClientTestWorld, folder MailFolder) map[string]*MailInboxMessage {
	t.Helper()
	page, err := world.client.ListSelected(t.Context(), &MailInboxSelect{Inboxes: true}, &MailListArgs{Folder: folder})
	if err != nil {
		t.Fatal(err)
	}
	messages := map[string]*MailInboxMessage{}
	for _, message := range page.Messages {
		messages[message.Subject] = message
	}
	return messages
}

func testMailSpamMark(t *testing.T, world *mailClientTestWorld, message *MailInboxMessage, flags *MailInboxFlags) {
	t.Helper()
	ref, err := ParseMailMessageRef(message.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.SetMessageFlags(t.Context(), []MailMessageRef{ref}, flags); err != nil {
		t.Fatal(err)
	}
}

// Nothing is read before a model is chosen. Then each message is read once, a yes moves it to Spam with the model's name, the person's Not
// spam moves it back for good, and an answer that comes after the person opened the message moves nothing.
func TestMailSpamModelReadsNewMailOnce(t *testing.T) {
	world, judge, _ := newTestMailSpamWorld(t)
	testMailSpamPass(t, world)
	if asked := judge.takeAsked(); len(asked) != 0 {
		t.Fatalf("with no model chosen it read %d messages", len(asked))
	}
	testMailSpamChoose(t, world, MailSpamModelDevice)
	judge.spamWords = []string{"Subject: Weekly list two\n"}
	testMailSpamPass(t, world)
	asked := judge.takeAsked()
	if len(asked) != 3 || !strings.Contains(asked[0], "From: Ada <ada@sender.example>") || !strings.Contains(asked[0], "Sender check: passed") {
		t.Fatalf("it read %q", asked)
	}
	testMailSpamPass(t, world)
	if again := judge.takeAsked(); len(again) != 0 {
		t.Fatalf("it read %d messages again", len(again))
	}
	spam, inbox := testMailSpamFolder(t, world, MailFolderSpam), testMailSpamFolder(t, world, MailFolderInbox)
	found := spam["Weekly list two"]
	if len(spam) != 1 || len(inbox) != 2 || found == nil || found.SpamReason != MailInboxSpamReasonModel || found.SpamModel != "acme-reader" || len(found.Labels) != 0 {
		t.Fatalf("Spam holds %+v, the inbox %d", found, len(inbox))
	}

	testMailSpamMark(t, world, found, &MailInboxFlags{Verdict: MailInboxVerdictNotSpam})
	testMailSpamPass(t, world)
	if inbox := testMailSpamFolder(t, world, MailFolderInbox); len(inbox) != 3 || inbox["Weekly list two"].SpamModel != "" || len(judge.takeAsked()) != 0 {
		t.Fatalf("after Not spam the inbox holds %d", len(inbox))
	}
}

// A message that the person opens while the model reads it stays where it is, and one that they opened, wrote to its sender or keep isn't
// read at all.
func TestMailSpamModelLeavesThePersonsMail(t *testing.T) {
	world, judge, _ := newTestMailSpamWorld(t)
	testMailSpamChoose(t, world, MailSpamModelDevice)
	seen := true
	inbox := testMailSpamFolder(t, world, MailFolderInbox)
	testMailSpamMark(t, world, inbox["Weekly list"], &MailInboxFlags{Seen: &seen})
	judge.spamWords = []string{"Weekly list"}
	judge.asking = sync.OnceFunc(func() {
		for _, subject := range []string{"Weekly list two", "Weekly list three"} {
			testMailSpamMark(t, world, inbox[subject], &MailInboxFlags{Seen: &seen})
		}
	})
	testMailSpamPass(t, world)
	if asked := judge.takeAsked(); len(asked) != 2 || slices.ContainsFunc(asked, func(question string) bool { return strings.Contains(question, "Subject: Weekly list\n") }) {
		t.Fatalf("it read %q", asked)
	}
	if spam := testMailSpamFolder(t, world, MailFolderSpam); len(spam) != 0 {
		t.Fatalf("it moved %d opened messages", len(spam))
	}

	known := &mailSpamKnown{addresses: map[uint64]bool{mailSentToKey("dana@friend.example"): true}, decisions: map[string]*mailBlockDecision{}}
	for from, want := range map[string]bool{"Dana <Dana@Friend.example>": true, "dana@friend.example": true, "Dana <dana@other.example>": false, "dana": false, "": false} {
		if known.has(from) != want {
			t.Errorf("%q is known: %t", from, !want)
		}
	}
}

// No model reads a mail with a link or a code that signs somebody in, on the device either and once it is known never again. Where the
// person's contacts are bound, theirs isn't read, and with contacts that can't be read no model is asked at all.
func TestMailSpamModelReadsNoSignInMail(t *testing.T) {
	world, judge, _ := newTestMailSpamWorld(t)
	shape := testMailUnsubscribeDefault()
	shape.from = "Docs <team@sender.example>"
	const plain = "A synthetic list message."
	for subject, text := range map[string]string{
		"Reset your password": "Open https://click.mailer.example/ls/click?upn=u001Zq8vT2x to go on.",
		"Your sign-in code":   "Your sign-in code is 771204.",
	} {
		world.ingest.depositMessage([]byte(strings.Replace(string(shape.raw(subject)), plain, text, 1)))
	}
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	world.ingestAll(mailboxId)
	if inbox := testMailSpamFolder(t, world, MailFolderInbox); len(inbox) != 5 {
		t.Fatalf("the inbox holds %d", len(inbox))
	}
	testMailSpamChoose(t, world, MailSpamModelDevice)
	for range 2 {
		testMailSpamPass(t, world)
	}
	asked := judge.takeAsked()
	if len(asked) != 3 || slices.ContainsFunc(asked, func(question string) bool {
		return strings.Contains(question, "upn=") || strings.Contains(question, "771204") || strings.Contains(question, "Reset")
	}) {
		t.Fatalf("it read %q", asked)
	}

	for _, test := range []struct {
		contacts []string
		err      error
		asked    int
	}{
		{contacts: []string{"cy@friend.example"}, asked: 3}, {contacts: []string{"Ada@sender.example"}}, {err: errors.New("synthetic")},
	} {
		world, judge, _ := newTestMailSpamWorld(t)
		binding, _, err := world.client.bound()
		if err != nil {
			t.Fatal(err)
		}
		copied := *binding
		copied.ContactAddresses = func(context.Context) ([]string, error) { return test.contacts, test.err }
		world.client.Bind(&copied)
		testMailSpamChoose(t, world, MailSpamModelDevice)
		testMailSpamPass(t, world)
		if asked := judge.takeAsked(); len(asked) != test.asked {
			t.Errorf("with contacts %q, %v, it read %d", test.contacts, test.err, len(asked))
		}
	}
}

// An answer that doesn't come writes nothing and says why. A model that isn't on the device is asked by one device at a time, for at most
// the day's count over all of them.
func TestMailSpamModelSaysWhyAndKeepsItsBounds(t *testing.T) {
	world, judge, clock := newTestMailSpamWorld(t)
	vault := testMailSpamChoose(t, world, MailSpamModelDevice)
	judge.notReady = ErrInferLocalNone
	if wait := testMailSpamPass(t, world); wait != vault.settings.spamChoiceSettings().ModelCheckInterval {
		t.Fatalf("with no model it looks again in %s", wait)
	}
	if notHere, _ := mailSpamNotHere(world.client.spam.failure); notHere != MailSpamNoModel || len(judge.takeAsked()) != 0 {
		t.Fatalf("it says %q", notHere)
	}
	judge.notReady, judge.failure = nil, &InferError{Code: InferErrorInsufficientQuota}
	testMailSpamPass(t, world)
	if notHere, _ := mailSpamNotHere(world.client.spam.failure); notHere != MailSpamNoBalance || len(testMailSpamFolder(t, world, MailFolderInbox)) != 3 {
		t.Fatalf("it says %q", notHere)
	}

	judge.failure = nil
	vault = testMailSpamChoose(t, world, "acme-reader")
	dayMaxCount := vault.settings.spamChoiceSettings().DayMaxCount
	// another device asks for a minute more, and left two of the day's messages
	if _, err := vault.changeSpamChoice(t.Context(), func(choice *mailSpamChoice) error {
		choice.LeaseDevice, choice.LeaseUntil = NewId(), clock.now.Add(time.Minute).UnixMilli()
		choice.DayStart, choice.DayCount = clock.now.UnixMilli(), dayMaxCount-2
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if wait := testMailSpamPass(t, world); wait != time.Minute || len(judge.takeAsked()) != 0 {
		t.Fatalf("while another device asks it waits %s", wait)
	}
	clock.now = clock.now.Add(2 * time.Minute)
	testMailSpamPass(t, world)
	choice, err := vault.spamChoice(t.Context())
	if err != nil || len(judge.takeAsked()) != 2 || choice.DayCount != dayMaxCount || choice.LeaseDevice != world.device {
		t.Fatalf("the day's count is %+v, %v", choice, err)
	}
	testMailSpamPass(t, world)
	if notHere, _ := mailSpamNotHere(world.client.spam.failure); notHere != MailSpamDayLimit || len(judge.takeAsked()) != 0 {
		t.Fatalf("past the day's count it says %q", notHere)
	}
	clock.now = clock.now.Add(24 * time.Hour)
	testMailSpamPass(t, world)
	if asked := judge.takeAsked(); len(asked) != 1 {
		t.Fatalf("the next day it read %d", len(asked))
	}
}

// Brings a message for each of subjects that another network at URnetwork sent: its domain under the root signed it.
func testMailSpamCarried(t *testing.T, world *mailClientTestWorld, subjects ...string) {
	t.Helper()
	const domain = "two." + testMailIngestRoot
	shape := testMailUnsubscribeDefault()
	shape.from, shape.signatures[0].domain = "Cy <cy@"+domain+">", domain
	for _, subject := range subjects {
		message := shape.raw(subject)
		trailer := testMailIngestTrailer(world.ingest.receiverId, message)
		trailer.Evidence.Dkim[0].Domain = domain
		world.ingest.repo.deposit(world.ingest.receiverId, world.ingest.receiverId, testMailIngestPlaintext(t, message, trailer))
	}
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	world.ingestAll(mailboxId)
}

// Marked as spam, a message that came through URnetwork asks first, and is reported once, a minute after, as its head alone. Undo in that
// minute, and Don't report, send nothing.
func TestMailSpamReportsTheHeadOnceAsked(t *testing.T) {
	ctx := t.Context()
	world, _, clock := newTestMailSpamWorld(t)
	testMailSpamCarried(t, world, "Buy now", "Buy more")
	inbox := testMailSpamFolder(t, world, MailFolderInbox)
	reports := func() []string {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		return slices.Clone(world.api.spamReports)
	}
	pass := func(later time.Duration) time.Duration {
		clock.now = clock.now.Add(later)
		return world.client.passSpamReports(ctx)
	}
	ask := func(request *MailSpamRequest) *MailSpamResult {
		t.Helper()
		result, err := world.client.SpamRequest(ctx, request)
		if err != nil {
			t.Fatalf("%+v: %v", request, err)
		}
		return result
	}
	first, second := inbox["Buy now"], inbox["Buy more"]
	if first == nil || second == nil {
		t.Fatalf("the inbox holds %d", len(inbox))
	}
	testMailSpamMark(t, world, first, &MailInboxFlags{Verdict: MailInboxVerdictSpam})
	pass(2 * time.Minute)
	if len(reports()) != 0 || !ask(&MailSpamRequest{Action: "asks", Message: first.Id}).Asks {
		t.Fatalf("before the person read what a report sends: %d", len(reports()))
	}

	yes, no := true, false
	if result := ask(&MailSpamRequest{Action: "reports", Reports: &yes, Message: first.Id}); !result.Reports || !result.ReportsRead || result.Providers {
		t.Fatalf("it stands as %+v", result)
	}
	if ask(&MailSpamRequest{Action: "asks", Message: second.Id}).Asks {
		t.Error("it asks again")
	}
	world.api.spamReportErr = &SidecarApiError{Status: 429, RetryAfterMs: uint32(time.Hour.Milliseconds())}
	if wait := pass(2 * time.Minute); wait != time.Hour || len(reports()) != 0 {
		t.Fatalf("refused for now it waits %s", wait)
	}
	pass(time.Hour)
	sent := reports()
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "Authentication-Results:") || !strings.Contains(sent[0], "Subject: Buy now\r\n") || strings.Contains(sent[0], "synthetic list message") || !strings.HasSuffix(sent[0], "\r\n\r\n") {
		t.Fatalf("it sent %q", sent)
	}
	if spam := testMailSpamFolder(t, world, MailFolderSpam)["Buy now"]; spam == nil || !spam.SpamReported || len(spam.Labels) != 0 {
		t.Fatalf("the message says %+v", spam)
	}

	testMailSpamMark(t, world, second, &MailInboxFlags{Verdict: MailInboxVerdictSpam})
	if wait := pass(30 * time.Second); wait != 30*time.Second || len(reports()) != 1 {
		t.Fatalf("within the minute it waits %s, %d sent", wait, len(reports()))
	}
	testMailSpamMark(t, world, second, &MailInboxFlags{Verdict: MailInboxVerdictNotSpam})
	pass(2 * time.Minute)
	if len(reports()) != 1 {
		t.Fatal("what was taken back was reported")
	}

	ask(&MailSpamRequest{Action: "reports", Reports: &no})
	testMailSpamMark(t, world, second, &MailInboxFlags{Verdict: MailInboxVerdictSpam})
	pass(2 * time.Minute)
	ask(&MailSpamRequest{Action: "reports", Reports: &yes})
	pass(2 * time.Minute)
	if len(reports()) != 1 {
		t.Fatal("what was marked while reports were off was reported")
	}
}

// Mail that didn't come through URnetwork is not URnetwork's to hear of, whatever the message says of itself.
func TestMailSpamReportsOnlyWhatURnetworkCarried(t *testing.T) {
	ctx := t.Context()
	world, _, clock := newTestMailSpamWorld(t)
	yes := true
	message := testMailSpamFolder(t, world, MailFolderInbox)["Weekly list"]
	testMailSpamMark(t, world, message, &MailInboxFlags{Verdict: MailInboxVerdictSpam})
	if result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "asks", Message: message.Id}); err != nil || result.Asks {
		t.Fatalf("it asks: %+v, %v", result, err)
	}
	if _, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "reports", Reports: &yes, Message: message.Id}); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(2 * time.Minute)
	world.client.passSpamReports(ctx)
	if len(world.api.spamReports) != 0 {
		t.Fatal("it was reported")
	}

	for _, test := range []struct {
		head    string
		domains []string
	}{
		{head: "Authentication-Results: mx.acme.root.example;\r\n\tspf=pass smtp.mailfrom=a.example;\r\n\tdkim=pass header.d=Mail.Two.root.example header.s=s1;\r\n\tdkim=fail header.d=three.root.example\r\nFrom: a\r\n",
			domains: []string{"mail.two.root.example"}},
		{head: "From: a\r\nAuthentication-Results: x; dkim=pass header.d=two.root.example\r\n"},
		{head: "Authentication-Results: x; spf=pass\r\nAuthentication-Results: x; dkim=pass header.d=two.root.example\r\n"},
		{head: ""},
	} {
		if domains := mailSpamVerifiedDomains([]byte(test.head)); !slices.Equal(domains, test.domains) {
			t.Errorf("%q names %q", test.head, domains)
		}
	}
	for domain, carried := range map[string]bool{"two.root.example": true, "mail.two.root.example": true, "acme.root.example": false, "root.example": false, "root.example.com": false, "xroot.example": false} {
		if world.client.spamCarried([]string{domain}) != carried {
			t.Errorf("%s was carried: %t", domain, !carried)
		}
	}
	for domain, address := range map[string]string{"news.sender.co.uk": "abuse@sender.co.uk", "sender.example": "abuse@sender.example"} {
		if got := mailSpamProviderAddress([]string{domain}, "Ada <ada@other.example>"); got != address {
			t.Errorf("%s has %s", domain, got)
		}
	}
	// the sender's own domain is asked only where nobody else signed
	both := []string{"news.spammer.example", "mailer.example"}
	if got := mailSpamProviderAddress(both, "Win <win@spammer.example>"); got != "abuse@mailer.example" {
		t.Errorf("of %q it takes %s", both, got)
	}
	if got := mailSpamProviderAddress(both[:1], "Win <win@spammer.example>"); got != "abuse@spammer.example" {
		t.Errorf("of the sender's own alone it takes %s", got)
	}
}

// A gate that keeps whether each action is the person's alone to decide, and passes it on their yes.
type testMailSpamGate struct {
	testMailApprovedGate
	asksPerson []bool
}

func (self *testMailSpamGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	self.asksPerson = append(self.asksPerson, action.asksPerson)
	return self.testMailApprovedGate.Authorize(ctx, action, decision)
}

// Each report to a provider is asked about: neither an approved recipient nor the yes to the report before lets one go, and a report's yes
// approves the address for no other mail.
func TestMailSpamProviderReportIsAskedEachTime(t *testing.T) {
	ctx := t.Context()
	world, _, _ := newMailSendTestWorld(t)
	recipient := "abuse@outside.example"
	report := func(text string) *MailSendArgs {
		return &MailSendArgs{From: testMailSendFrom, To: []string{recipient}, Subject: mailSpamProviderSubject, Text: text, asksEach: true}
	}
	accepting := &testMailApprovedState{}
	action := testMailApprovedAction(t, testMailSendFrom, recipient)
	gate := &testMailSpamGate{testMailApprovedGate: testMailApprovedGate{decision: accepting.decision(t, action)}}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.Gate = gate
	copied.SpendState = func() (SpendState, error) { return accepting, nil }
	world.client.Bind(&copied)
	approved := world.client.ApprovedRecipients()
	send := func(text string) {
		t.Helper()
		if result, err := world.client.SendOnApproval(ctx, report(text), func(Id) {}); err != nil || result.Recipients[0].Outcome != MailSendQueued {
			t.Fatalf("the report %q: %+v, %v", text, result, err)
		}
	}
	send("one")
	send("two")
	if !slices.Equal(gate.asksPerson, []bool{true, true}) || approved.ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
		t.Fatalf("two reports asked %v", gate.asksPerson)
	}
	approved.Record(ctx, testMailSendFrom, []string{recipient}, [][]byte{gate.decision}, action.Bytes)
	if !approved.ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
		t.Fatal("the recipient isn't approved")
	}
	send("three")
	if !slices.Equal(gate.asksPerson, []bool{true, true, true}) {
		t.Fatalf("to an approved recipient three reports asked %v", gate.asksPerson)
	}
}

// What is made for the provider is such a mail, with the whole message.
func TestMailSpamProviderMailIsOneThatIsAskedAbout(t *testing.T) {
	world, _, _ := newTestMailSpamWorld(t)
	page, err := world.client.List(t.Context(), &MailListArgs{Folder: MailFolderInbox})
	if err != nil || len(page.Entries) == 0 {
		t.Fatalf("the inbox %+v, %v", page, err)
	}
	entry := page.Entries[0]
	ref := MailMessageRef{Month: MailYearMonthOf(entry.Entry.GetTime()), Id: mailEntryId(entry.Entry)}
	args, err := world.client.spamProviderMail(t.Context(), ref, entry, "abuse@sender.example")
	if err != nil {
		t.Fatal(err)
	}
	if copied := mailSendCopyArgs(args); !copied.asksEach || copied.From != testMailIngestRecipient || !slices.Equal(copied.To, []string{"abuse@sender.example"}) ||
		len(copied.Files) != 1 || copied.Files[0].Name != mailSpamProviderFile {
		t.Fatalf("it made %+v", copied)
	}
}

// Arguments that don't belong together change nothing, and the choice of one device is every other's.
func TestMailSpamRequestIsWhole(t *testing.T) {
	ctx := t.Context()
	world, _, _ := newTestMailSpamWorld(t)
	device, yes, off := MailSpamModelDevice, true, ""
	for _, request := range []*MailSpamRequest{
		nil, {}, {Action: "later"}, {Action: "status", Model: &device}, {Action: "choose"}, {Action: "reports"}, {Action: "asks"},
		{Action: "choose", Model: &device, Reports: &yes}, {Action: "reports", Providers: &yes, Message: "x"},
	} {
		if result, err := world.client.SpamRequest(ctx, request); !errors.Is(err, ErrMailSpamInvalid) {
			t.Errorf("%+v: %+v, %v", request, result, err)
		}
	}
	if result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "choose", Model: &device}); err != nil || result.Model != MailSpamModelDevice || !result.Reports || result.ReportsRead {
		t.Fatalf("chosen: %+v, %v", result, err)
	}
	if result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "status"}); err != nil || result.Model != MailSpamModelDevice {
		t.Fatalf("it stands as %+v, %v", result, err)
	}
	if result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "choose", Model: &off}); err != nil || result.Model != "" || result.NotHere != "" {
		t.Fatalf("off: %+v, %v", result, err)
	}
}
