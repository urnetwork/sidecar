//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Owner decisions 280 and 1562 (mail_send_taken_back.go), through §16.6's own gate: to a recipient approved already a mail
// goes at once, but not the very mail that the person took back, which asks until they said yes to it again.

package sidecar

import (
	"testing"
	"time"
)

// A member whose recipient someone@outside.example is approved for mail from testMailSendFrom.
type testTakenBackWorld struct {
	*mailSendResultTestWorld
	gate  *testStandsGate
	clock *recordTestClock
}

func newTestTakenBackWorld(t *testing.T) *testTakenBackWorld {
	t.Helper()
	world := &testTakenBackWorld{mailSendResultTestWorld: newMailSendResultTestWorld(t), gate: &testStandsGate{world: newTestApprovalWorld(t)},
		clock: &recordTestClock{at: time.UnixMilli(testMailIngestPushMillis)}}
	accepting := &testMailApprovedState{}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.Gate = world.gate
	copied.SpendState = func() (SpendState, error) { return accepting, nil }
	world.client.Bind(&copied)
	world.client.clock = world.clock
	recipients := []string{"someone@outside.example"}
	action := testMailApprovedAction(t, testMailSendFrom, recipients...)
	approved := world.client.ApprovedRecipients()
	approved.Record(t.Context(), testMailSendFrom, recipients, [][]byte{accepting.decision(t, action)}, action.Bytes)
	if !approved.ApprovedAll(t.Context(), testMailSendFrom, recipients) {
		t.Fatal("the recipient isn't approved")
	}
	return world
}

// An agent's send of draft, and the send it came to.
func (self *testTakenBackWorld) send(draft *MailSendArgs) (*testStandingAct, *Id) {
	sendId := &Id{}
	return &testStandingAct{name: "the mail", do: func() error {
		result, err := self.client.SubmitSend(self.t.Context(), draft)
		if err == nil {
			*sendId = result.SendId
		}
		return err
	}}, sendId
}

// draft goes at once, asking nobody; some time passes after it.
func (self *testTakenBackWorld) goes(name string, draft *MailSendArgs) Id {
	self.t.Helper()
	act, sendId := self.send(draft)
	act.name = name
	self.gate.stands(act)
	self.clock.advance(time.Minute)
	return *sendId
}

func (self *testTakenBackWorld) takesBack(client *MailClient, sendId Id) {
	self.t.Helper()
	if _, err := client.CancelSend(self.t.Context(), sendId); err != nil {
		self.t.Fatal(err)
	}
	self.clock.advance(time.Minute)
}

// The recipient's mail server took sendId.
func (self *testTakenBackWorld) sent(sendId Id) {
	self.t.Helper()
	record, err := self.client.SendResult(self.t.Context(), sendId)
	if err != nil {
		self.t.Fatal(err)
	}
	self.writeOutcomes(record.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Outcome: SmtpOutcomeSent, UpdateTime: self.clock.Now()})
}

func testTakenBackDraft() *MailSendArgs {
	return &MailSendArgs{From: testMailSendFrom, To: []string{"someone@outside.example"}, Subject: "Plans", Text: "Dinner at eight."}
}

// Taken back on the person's phone, the mail asks on the computer though its recipient is approved, whoever sends it but
// the person. Every other mail to them goes at once, and so does this one once it was sent again with a yes.
func TestAMailThePersonTookBackAsksThoughItsRecipientIsApproved(t *testing.T) {
	world := newTestTakenBackWorld(t)
	before := world.goes("a mail before", testTakenBackDraft())
	first := world.goes("the same mail again", testTakenBackDraft())
	phone := world.deviceClient(world.phone)
	phone.clock = world.clock
	world.takesBack(phone, first)

	for name, edit := range map[string]func(draft *MailSendArgs){
		"another text":     func(draft *MailSendArgs) { draft.Text = "Dinner at nine." },
		"another subject":  func(draft *MailSendArgs) { draft.Subject = "Other plans" },
		"an answer to one": func(draft *MailSendArgs) { draft.InReplyTo = "first@outside.example" },
	} {
		draft := testTakenBackDraft()
		edit(draft)
		world.goes(name, draft)
	}
	act, second := world.send(testTakenBackDraft())
	request := world.gate.asks(act)
	// asked again it waits for the same yes, and nothing went
	if err := act.do(); err == nil || world.gate.world.pendingRequest(err).ApprovalId() != request.ApprovalId() || world.gate.runs() != 0 {
		t.Fatalf("asked again: %v, %d runs", err, world.gate.runs())
	}
	world.gate.world.phoneApproves(request)
	if err := act.do(); err != nil || world.gate.runs() != 1 || *second == first || *second == before {
		t.Fatalf("approved: %v, %d runs, the send %s after %s and %s", err, world.gate.runs(), *second, before, first)
	}
	// while that one waits it is the answer, and once it went the mail goes as before
	world.gate.stands(act)
	approved := *second
	world.clock.advance(time.Minute)
	world.sent(approved)
	if third := world.goes("the same mail after the new yes", testTakenBackDraft()); third == approved {
		t.Error("a mail that may go is answered with the one before")
	}
}

// The person's own press sends it again, and from then on it isn't taken back any more.
func TestThePersonSendsAgainWhatTheyTookBack(t *testing.T) {
	world := newTestTakenBackWorld(t)
	first := world.goes("the mail", testTakenBackDraft())
	world.takesBack(world.client, first)
	filed := world.gate.world.log.filedCount()
	result, err := world.client.SubmitSend(WithPersonStart(t.Context(), SidecarActionMail), testTakenBackDraft())
	if err != nil || result.SendId == first || world.gate.world.log.filedCount() != filed {
		t.Fatalf("the person's press: %+v, %v, %d requests", result, err, world.gate.world.log.filedCount()-filed)
	}
	world.sent(result.SendId)
	world.goes("the same mail after it", testTakenBackDraft())
}

// What nobody can compare asks: a mail to the same domain while the copy of the one taken back is gone. With the send watch's
// last read the answers are the same, and where it says that a mail ended, its record isn't read for it again.
func TestAMailTakenBackThatCantBeComparedAsks(t *testing.T) {
	world := newTestTakenBackWorld(t)
	first := world.goes("the mail", testTakenBackDraft())
	other := testTakenBackDraft()
	other.Text = "Dinner at nine."
	world.sent(world.goes("another", other))
	world.takesBack(world.client, first)
	taken := func(draft *MailSendArgs) bool {
		t.Helper()
		plan, err := world.client.planSend(t.Context(), draft)
		if err != nil {
			t.Fatal(err)
		}
		return world.client.sendTakenBack(t.Context(), plan, draft)
	}
	for _, watched := range []bool{false, true} {
		if watched {
			if _, err := world.client.passSendWatch(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if !taken(testTakenBackDraft()) || taken(other) {
			t.Errorf("read by the watch %t: the mail taken back %t, another %t", watched, taken(testTakenBackDraft()), taken(other))
		}
	}
	elsewhere := testTakenBackDraft()
	elsewhere.To = []string{"someone@elsewhere.example"}
	path := MailMessagePath(MailYearMonthOf(uint64(testMailIngestPushMillis)), first)
	store := world.ingest.store
	_, version, err := store.Read(t.Context(), path, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(t.Context(), []*mailStoreWrite{{Path: path, Remove: true, IfVersion: version}}); err != nil {
		t.Fatal(err)
	}
	if !taken(testTakenBackDraft()) || !taken(other) || taken(elsewhere) {
		t.Errorf("without its copy: the mail %t, another to the same domain %t, one to another domain %t", taken(testTakenBackDraft()), taken(other), taken(elsewhere))
	}
}

// What the watch last read of a record settles it only where no later write could make it a cancelled one of these domains.
func TestAReadRecordSettlesOnlyWhatCantChange(t *testing.T) {
	domains := []string{"one.example", "two.example"}
	record := func(outcomes ...*mailSendWatchOutcome) *mailSendWatchRecord {
		return &mailSendWatchRecord{SendId: NewId(), Outcomes: outcomes}
	}
	at := func(domain string, outcome SmtpOutcomeKind) *mailSendWatchOutcome {
		return &mailSendWatchOutcome{Domain: domain, Outcome: uint32(outcome)}
	}
	for _, test := range []struct {
		name   string
		record *mailSendWatchRecord
		names  bool
		ended  bool
	}{
		{name: "both ended", record: record(at("one.example", SmtpOutcomeSent), at("two.example", SmtpOutcomeFailed)), names: true, ended: true},
		{name: "one still waits", record: record(at("one.example", SmtpOutcomeSent), at("two.example", SmtpOutcomeDeferred)), names: true},
		{name: "one isn't there yet", record: record(at("one.example", SmtpOutcomeSent)), names: true},
		{name: "one taken back", record: record(at("one.example", SmtpOutcomeSent), at("two.example", SmtpOutcomeCancelled)), names: true},
		{name: "another domain", record: record(at("three.example", SmtpOutcomeSent))},
	} {
		if names, ended := test.record.endedAt(domains); names != test.names || ended != test.ended {
			t.Errorf("%s: names %t, ended %t", test.name, names, ended)
		}
	}
}
