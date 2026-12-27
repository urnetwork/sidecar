//go:build !ios_extension && !sidecar_http && !js

// Burner's spam model (mail_spam_choice.go) over the unsubscribe test's world, with a stand-in for the model. Only mail that the fixed
// limits leave to the model is read, once, and only a yes moves it. The person's word stands above the model's. In the spam reports' world
// (mail_spam_report_test.go): whom a report would tell, and that the person is asked about each one to a provider.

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
	world, _, mailboxId := newTestMailSpamReportWorld(t)
	recipient := "abuse@mailer.example"
	accepting := &testMailApprovedState{}
	action := testMailApprovedAction(t, testMailIngestRecipient, recipient)
	gate := &testMailSpamGate{testMailApprovedGate: testMailApprovedGate{decision: accepting.decision(t, action)}}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.Gate = gate
	copied.SpendState = func() (SpendState, error) { return accepting, nil }
	world.client.Bind(&copied)
	on := true
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{ToProvider: &on, NoticeSeen: true}); err != nil {
		t.Fatal(err)
	}
	approved := world.client.ApprovedRecipients()
	report := func(subject string) {
		t.Helper()
		message := testMailSpamReportMessage("eve@sender.example", subject)
		ref := testMailSpamReportDeposit(t, world, mailboxId, message, "sender.example", "sender.example", "out.mailer.example")
		if _, states := testMailSpamReportStates(t, world, ref, true); states != "not_carried reported" {
			t.Fatalf("the report on %q: %s", subject, states)
		}
	}
	report("One")
	report("Two")
	if !slices.Equal(gate.asksPerson, []bool{true, true}) || approved.ApprovedAll(ctx, testMailIngestRecipient, []string{recipient}) {
		t.Fatalf("two reports asked %v", gate.asksPerson)
	}
	approved.Record(ctx, testMailIngestRecipient, []string{recipient}, [][]byte{gate.decision}, action.Bytes)
	if !approved.ApprovedAll(ctx, testMailIngestRecipient, []string{recipient}) {
		t.Fatal("the recipient isn't approved")
	}
	report("Three")
	if !slices.Equal(gate.asksPerson, []bool{true, true, true}) {
		t.Fatalf("to an approved recipient three reports asked %v", gate.asksPerson)
	}
}

// Whom a report would tell is said without marking or sending anything: our spam controls of what we carried, a provider only of what we
// didn't and only once that is on, and nobody twice.
func TestMailSpamSaysWhomAReportTells(t *testing.T) {
	ctx := t.Context()
	world, api, mailboxId := newTestMailSpamReportWorld(t)
	deposit := func(subject string, signers ...string) MailMessageRef {
		t.Helper()
		return testMailSpamReportDeposit(t, world, mailboxId, testMailSpamReportMessage("eve@sender.example", subject), "sender.example", signers...)
	}
	carried := deposit("Carried", "two."+testMailIngestRoot)
	mailed := deposit("Mailed", "sender.example", "out.mailer.example")
	own := deposit("Own", "sender.example")
	require := func(name string, ref MailMessageRef, to string, noticeSeen bool) {
		t.Helper()
		result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "asks", Message: ref.String()})
		if err != nil || result.AsksTo != to || result.NoticeSeen != noticeSeen {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
	}
	require("carried", carried, MailSpamReportToNetwork, false)
	require("a provider's, off", mailed, "", false)
	if shown := testMailSpamReportListed(t, world, carried); shown.Spam || shown.Reported || len(api.taken()) != 0 || len(testMailSendOutbox(t, world)) != 0 {
		t.Fatalf("the question did something: %+v", shown)
	}
	on, off := true, false
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{ToProvider: &on, NoticeSeen: true}); err != nil {
		t.Fatal(err)
	}
	require("a provider's", mailed, MailSpamReportToProvider, true)
	require("the sender's own domain", own, "", true)
	if _, states := testMailSpamReportStates(t, world, carried, true); states != "reported not_carried" {
		t.Fatalf("carried: %s", states)
	}
	require("carried, once reported", carried, "", true)
	if shown := testMailSpamReportListed(t, world, carried); !shown.Reported || slices.Contains(shown.Labels, MailLabelReported) {
		t.Fatalf("reported it shows %+v", shown)
	}
	other := deposit("Other", "two."+testMailIngestRoot)
	if err := world.client.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{ToNetwork: &off}); err != nil {
		t.Fatal(err)
	}
	require("carried, off", other, "", true)
}

// Arguments that don't belong together change nothing, and the choice of one device is every other's.
func TestMailSpamRequestIsWhole(t *testing.T) {
	ctx := t.Context()
	world, _, _ := newTestMailSpamWorld(t)
	device, off := MailSpamModelDevice, ""
	for _, request := range []*MailSpamRequest{
		nil, {}, {Action: "later"}, {Action: "status", Model: &device}, {Action: "choose"}, {Action: "asks"},
		{Action: "choose", Model: &device, Message: "x"}, {Action: "status", Message: "x"}, {Action: "asks", Model: &device, Message: "x"},
	} {
		if result, err := world.client.SpamRequest(ctx, request); !errors.Is(err, ErrMailSpamInvalid) {
			t.Errorf("%+v: %+v, %v", request, result, err)
		}
	}
	if result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "choose", Model: &device}); err != nil || result.Model != MailSpamModelDevice {
		t.Fatalf("chosen: %+v, %v", result, err)
	}
	if result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "status"}); err != nil || result.Model != MailSpamModelDevice {
		t.Fatalf("it stands as %+v, %v", result, err)
	}
	if result, err := world.client.SpamRequest(ctx, &MailSpamRequest{Action: "choose", Model: &off}); err != nil || result.Model != "" || result.NotHere != "" {
		t.Fatalf("off: %+v, %v", result, err)
	}
}
