//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Owner decisions 280 and 1562 (mail_send_taken_back.go, record_gate_taken_back.go), through §16.6's own gate: to a recipient
// approved already a mail goes at once, but not the very mail that the person took back, which asks until they said yes to
// it again. No template, schedule or older approval speaks for that yes, on a paired device either.

package sidecar

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A member whose recipient someone@outside.example is approved for mail from testMailSendFrom.
type testTakenBackWorld struct {
	*mailSendResultTestWorld
	gate *testStandsGate
	// the gate's and every device's
	clock *recordTestClock
}

func newTestTakenBackWorld(t *testing.T) *testTakenBackWorld {
	t.Helper()
	return newTestTakenBackWorldOn(t, newTestApprovalWorld(t))
}

func newTestTakenBackWorldOn(t *testing.T, approvals *testApprovalWorld) *testTakenBackWorld {
	t.Helper()
	world := &testTakenBackWorld{mailSendResultTestWorld: newMailSendResultTestWorld(t), gate: &testStandsGate{world: approvals}, clock: approvals.clock}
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
	return self.sendFrom(self.t.Context(), self.client, draft)
}

func (self *testTakenBackWorld) sendFrom(ctx context.Context, client *MailClient, draft *MailSendArgs) (*testStandingAct, *Id) {
	sendId := &Id{}
	return &testStandingAct{name: "the mail", do: func() error {
		result, err := client.SubmitSend(ctx, draft)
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
	month := MailYearMonthOf(uint64(world.clock.Now().UnixMilli()))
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
	path := MailMessagePath(month, first)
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

// draft, sent in the approvals' run by their agent.
func (self *testTakenBackWorld) inRun(draft *MailSendArgs) *MailSendArgs {
	runId, agentId := self.gate.world.runId, self.gate.world.agentId
	draft.Action.RunId, draft.Action.AgentId = &runId, &agentId
	return draft
}

// What let the run send before doesn't let it send again what the person took back: a template with uses left, an approval
// of this very mail that nothing used yet, and a decision in hand. Each stays for what it was given for, and one new yes
// sends the mail once.
func TestAnOlderYesDoesNotSendWhatThePersonTookBack(t *testing.T) {
	for _, name := range []string{"a template", "a template, uses asked again", "this very mail", "in hand"} {
		t.Log(name)
		world := newTestTakenBackWorld(t)
		approvals := world.gate.world
		draft := world.inRun(testTakenBackDraft())
		plan, err := world.client.planSend(t.Context(), draft)
		if err != nil {
			t.Fatal(err)
		}
		exact, err := mailSendAction(draft, plan, world.client.sendSettings())
		if err != nil {
			t.Fatal(err)
		}
		older := (*StoredApprovalRequest)(nil)
		template := name == "a template" || name == "a template, uses asked again"
		if template {
			stored, err := NewMailTemplateAction(testMailSendFrom, plan.recipients)
			if err != nil {
				t.Fatal(err)
			}
			action := approvals.action(stored)
			action.Uses = 3
			older = approvals.pendingRequest(approvals.gate.Authorize(t.Context(), action, nil))
			approvals.log.putDecision(older.ApprovalId(), approvals.decision(older, approvals.spend.phone,
				protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 3))
			if err := approvals.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
		} else {
			older = approvals.approved(exact)
		}
		world.clock.advance(time.Minute)
		first := world.goes("the mail", draft)
		world.takesBack(world.client, first)

		again := world.inRun(testTakenBackDraft())
		if name == "a template, uses asked again" {
			again.Uses = 3
		}
		if name == "in hand" {
			decision, err := ParseStoredApprovalDecision(approvals.state(older.ApprovalId()).Decisions[0])
			if err != nil {
				t.Fatal(err)
			}
			again.Action.Decision = decision.Signed
		}
		act, second := world.send(again)
		request := world.gate.asks(act)
		if request.ApprovalId() == older.ApprovalId() || !bytes.Equal(request.Action.Bytes, exact.Bytes) {
			t.Fatalf("%s: asked for another act than this mail alone", name)
		}
		if uses, _ := request.Uses(); uses != 1 {
			t.Fatalf("%s: asked for %d uses", name, uses)
		}
		// the older decision may still come along
		approvals.phoneApproves(request)
		if err := act.do(); err != nil || world.gate.runs() != 1 || *second == first {
			t.Fatalf("%s: the new yes: %v, %d runs", name, err, world.gate.runs())
		}
		world.gate.stands(act)
		if used := approvals.state(older.ApprovalId()).Reserves; len(used) != 0 {
			t.Errorf("%s: %d uses of the older yes went", name, len(used))
		}
		if template {
			other := world.inRun(testTakenBackDraft())
			other.Text = "Dinner at nine."
			world.goes("another mail", other)
		}
	}
}

// A program whose schedule may mail this recipient by itself asks for the mail that the person took back, and sends every
// other one as before: on the computer that has the mailbox, and on a paired one, which asks the receiver.
func TestAScheduleAsksForWhatThePersonTookBack(t *testing.T) {
	for _, paired := range []bool{false, true} {
		t.Logf("on a paired device %t", paired)
		schedule := newTestScheduledApproval(t)
		schedule.terms.Scope.MailRecipients = []string{"someone@outside.example"}
		gate := &testStandsGate{world: schedule.testApprovalWorld}
		var world *testTakenBackWorld
		var client *MailClient
		if paired {
			pair := newMailRemoteProverTestPair(t, true, true)
			client = pair.paired.client
			binding, _, err := client.bound()
			if err != nil {
				t.Fatal(err)
			}
			copied := *binding
			copied.Gate = gate
			client.Bind(&copied)
			client.clock, pair.receiver.client.clock = schedule.clock, schedule.clock
			world = &testTakenBackWorld{mailSendResultTestWorld: &mailSendResultTestWorld{mailClientTestWorld: pair.receiver, parts: pair.parts, mailboxId: pair.mailboxId},
				gate: gate, clock: schedule.clock}
		} else {
			world = newTestTakenBackWorldOn(t, schedule.testApprovalWorld)
			world.gate, client = gate, world.client
			binding, _, err := client.bound()
			if err != nil {
				t.Fatal(err)
			}
			copied := *binding
			copied.Gate = gate
			client.Bind(&copied)
		}
		sends := func(name string, draft *MailSendArgs) Id {
			t.Helper()
			filed, pairs := schedule.log.filedCount(), schedule.local.pairs
			act, sendId := world.sendFrom(schedule.ctx, client, world.inRun(draft))
			if err := act.do(); err != nil || schedule.log.filedCount() != filed || schedule.local.pairs != pairs+1 {
				t.Fatalf("%s: %v, %d requests, %d decisions of the schedule", name, err, schedule.log.filedCount()-filed, schedule.local.pairs-pairs)
			}
			world.clock.advance(time.Minute)
			return *sendId
		}
		first := sends("the mail", testTakenBackDraft())
		// the person takes it back where the mailbox is
		world.takesBack(world.client, first)

		pairs, runs := schedule.local.pairs, gate.runs()
		act, second := world.sendFrom(schedule.ctx, client, world.inRun(testTakenBackDraft()))
		request := gate.asks(act)
		if schedule.local.pairs != pairs {
			t.Fatal("the schedule decided it by itself")
		}
		gate.world.phoneApproves(request)
		if err := act.do(); err != nil || gate.runs() != runs+1 || *second == first || schedule.local.pairs != pairs {
			t.Fatalf("the new yes: %v, %d runs, %d decisions of the schedule", err, gate.runs()-runs, schedule.local.pairs-pairs)
		}
		world.clock.advance(time.Minute)
		other := testTakenBackDraft()
		other.Text = "Dinner at nine."
		sends("another mail", other)
	}
}

// A paired device that can't ask its receiver doesn't know, so the mail asks; the person's own press never does.
func TestAPairedDeviceThatCantAskHoldsTheMail(t *testing.T) {
	pair := newMailRemoteProverTestPair(t, true, true)
	remote, err := pair.paired.client.remoteFor(t.Context())
	if err != nil || remote == nil {
		t.Fatalf("no receiver to ask: %v", err)
	}
	effect := &mailRemoteSendEffect{call: remote, name: MailRemoteCallSend, request: mailRemoteSendRequestOf(testTakenBackDraft()), outside: []string{"someone@outside.example"}}
	if taken, _ := effect.TakenBack(t.Context()); taken {
		t.Error("a mail that nobody sent was taken back")
	}
	pair.link.set(false, true)
	if taken, at := effect.TakenBack(t.Context()); !taken || !at.IsZero() {
		t.Errorf("with the receiver away: %t, %s", taken, at)
	}
	if taken, _ := effect.TakenBack(WithPersonStart(t.Context(), SidecarActionMail)); taken {
		t.Error("the person's own press asks")
	}
}

type testTakenBackEffect struct {
	SidecarEffect
	at time.Time
}

func (self *testTakenBackEffect) TakenBack(ctx context.Context) (bool, time.Time) {
	return true, self.at
}

// Which yes counts by its act and its time. Where the time isn't known, or another device's clock put it ahead of this
// one's, this very act is enough.
func TestAYesCountsOnlyForThisActAndSinceItWasTakenBack(t *testing.T) {
	world := newTestApprovalWorld(t)
	now := world.clock.Now()
	stored := world.mailAction("person@example.test")
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	if state := world.state(request.ApprovalId()); state.RequestMillis != now.UnixMilli() {
		t.Fatalf("the ledger dates the request %d, not %d", state.RequestMillis, now.UnixMilli())
	}
	for _, test := range []struct {
		name   string
		at     time.Time
		action *StoredCanonicalAction
		filed  int64
		counts bool
	}{
		{name: "asked after it", at: now.Add(-time.Minute), action: stored, filed: now.UnixMilli(), counts: true},
		{name: "asked before it", at: now.Add(-time.Minute), action: stored, filed: now.Add(-time.Hour).UnixMilli()},
		{name: "asked at some time", at: now.Add(-time.Minute), action: stored},
		{name: "no time known", action: stored, counts: true},
		{name: "taken back ahead of this clock", at: now.Add(time.Hour), action: stored, filed: now.UnixMilli(), counts: true},
		{name: "another act", at: now.Add(-time.Minute), action: world.mailAction("other@example.test"), filed: now.UnixMilli()},
		{name: "another act, no time known", action: world.mailAction("other@example.test"), filed: now.UnixMilli()},
	} {
		taken := approvalTakenBackOf(t.Context(), &SidecarAction{Effect: &testTakenBackEffect{at: test.at}}, now)
		if counts := taken.letsGo(test.action, request, &ApprovalLedgerState{RequestMillis: test.filed}); counts != test.counts {
			t.Errorf("%s: counts %t", test.name, counts)
		}
	}
	if taken := approvalTakenBackOf(t.Context(), world.action(stored), now); taken != nil || !taken.letsGo(stored, request, &ApprovalLedgerState{}) {
		t.Error("an effect without the question was taken back")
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
