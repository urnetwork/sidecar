//go:build !sidecar_http && !js && !ios_extension

// A host's submitted send (QD-853, owner decision 288; §15.10's step 1, I-8) on MAIL-M7-18's send world: mail to
// members goes at once with no gate; a send naming an outside recipient waits on the gate as one mail_send action
// listing every recipient, Bcc included, and nothing is kept or deposited until the gate passes it; a gate refusal, a
// From refused first, and an effect whose Send refuses each send nothing; a retry of a done use deposits nothing
// again; and the action is the draft's, byte for byte, its preview cut at a rune within its bound.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A mixed draft: a member's address, an outside one by To, and an outside Bcc.
func testMailSubmitDraft() *MailSendArgs {
	return &MailSendArgs{
		From:    testMailSendFrom,
		To:      []string{testMailIngestRecipient, "someone@Outside.Example"},
		Bcc:     []string{"hidden@elsewhere.example"},
		Subject: "Plans",
		Text:    "Dinner at eight.",
	}
}

// Sets whether the world's gate holds every action for a person's decision.
func testMailSubmitHold(gate *mailConfigTestGate, pending bool) {
	gate.stateLock.Lock()
	defer gate.stateLock.Unlock()
	gate.pending = pending
}

// A lookup that proves nothing, so the test gate reserves uses of kind mail.
func testMailSubmitLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
}

// Mail to the network's own addresses alone is W: it goes at once, and the gate is never asked.
func TestMailSubmitSendToMembersPassesNoGate(t *testing.T) {
	world, parts, mailboxId := newMailSendTestWorld(t)
	actionsBefore, _ := world.gate.counts()
	testMailSubmitHold(world.gate, true)
	result, err := world.client.SubmitSend(context.Background(), &MailSendArgs{
		From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Lunch", Text: "At noon.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendDelivered || !result.SentCopy {
		t.Fatalf("the result %+v", result)
	}
	if deposits := parts.snapshot(); len(deposits) != 1 || deposits[0].repoId != mailboxId {
		t.Fatalf("%d deposits", len(deposits))
	}
	if actionsAfter, _ := world.gate.counts(); actionsAfter != actionsBefore {
		t.Fatalf("mail to members asked the gate %d times", actionsAfter-actionsBefore)
	}
}

// A send naming an outside recipient waits on the gate as one mail_send action, and nothing is kept or deposited,
// its member part included, until a decision passes it. Once the gate passes it, the delivery runs once: the member
// part deposits and each outside recipient is queued at o/. A retry of the done use answers its send_id and deposits
// nothing again.
func TestMailSubmitSendOutsideWaitsOnTheGate(t *testing.T) {
	world, parts, mailboxId := newMailSendTestWorld(t)
	ctx := context.Background()
	actionsBefore, runsBefore := world.gate.counts()

	testMailSubmitHold(world.gate, true)
	_, err := world.client.SubmitSend(ctx, testMailSubmitDraft())
	var pending *ApprovalPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("a send to an outside recipient while the gate holds it: %v", err)
	}
	if len(parts.snapshot()) != 0 || testMailSendRead(t, world, MailFolderSent, "Plans") != nil {
		t.Fatal("a held send deposited or kept a copy")
	}
	actionsAfter, runsAfter := world.gate.counts()
	if actionsAfter != actionsBefore+1 || runsAfter != runsBefore {
		t.Fatalf("the gate took %d actions and ran %d effects", actionsAfter-actionsBefore, runsAfter-runsBefore)
	}
	held := world.gate.lastAction()
	stored, err := ParseStoredCanonicalAction(held.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	bodySha256 := sha256.Sum256([]byte("Plans\r\nDinner at eight."))
	action := stored.Action
	if held.Kind != SidecarActionMail || SidecarActionKind(action.GetKind()) != SidecarActionMail || held.Risk != SidecarRiskNormal ||
		held.RunId != nil || held.AgentId != nil || held.Effect == nil {
		t.Fatalf("the held action %+v", held)
	}
	if !slices.Equal(action.GetRecipients(), []string{testMailIngestRecipient, "someone@outside.example", "hidden@elsewhere.example"}) {
		t.Fatalf("the action lists %v, not every recipient with the Bcc", action.GetRecipients())
	}
	if action.GetAlias() != testMailSendFrom || !bytes.Equal(action.GetBodySha256(), bodySha256[:]) ||
		action.GetPreview() != "Subject: Plans\n\nDinner at eight." || action.GetScope() {
		t.Fatalf("the action's from %q, body hash %x, preview %q", action.GetAlias(), action.GetBodySha256(), action.GetPreview())
	}

	// the client registered the outbox's Lookup for kind mail when it was bound, so the gate reserves its uses
	world.gate.stateLock.Lock()
	registered := world.gate.lookups[SidecarActionMail] != nil
	world.gate.stateLock.Unlock()
	if !registered {
		t.Fatal("no Lookup for kind mail on the gate")
	}

	// a decision passes it: Send once
	testMailSubmitHold(world.gate, false)
	result, err := world.client.SubmitSend(ctx, testMailSubmitDraft())
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]MailSendOutcome{}
	for _, recipient := range result.Recipients {
		outcomes[recipient.Address] = recipient.Outcome
	}
	if outcomes[testMailIngestRecipient] != MailSendDelivered || outcomes["someone@outside.example"] != MailSendQueued ||
		outcomes["hidden@elsewhere.example"] != MailSendQueued || !result.SentCopy {
		t.Fatalf("outcomes %v, sent copy %t", outcomes, result.SentCopy)
	}
	deposits := parts.snapshot()
	if len(deposits) != 1 || deposits[0].repoId != mailboxId || !slices.Equal(deposits[0].deposit.GetRecipients(), []string{testMailIngestRecipient}) {
		t.Fatalf("deposits %+v", deposits)
	}
	if sent := testMailSendRead(t, world, MailFolderSent, "Plans"); sent == nil || mailEntryId(sent.Entry) != result.SendId {
		t.Fatal("the passed send kept no sent copy")
	}
	if passed := world.gate.lastAction(); !bytes.Equal(passed.Canonical, held.Canonical) {
		t.Fatal("the same draft built another action after the approval")
	}

	// a retry of the done use: its send_id, and no second deposit (AU4)
	retried, err := world.client.SubmitSend(ctx, testMailSubmitDraft())
	if err != nil || retried.SendId != result.SendId || len(retried.Recipients) != 0 {
		t.Fatalf("the retry %+v: %v", retried, err)
	}
	if _, runs := world.gate.counts(); runs != runsBefore+1 || len(parts.snapshot()) != 1 {
		t.Fatalf("the retry ran %d effects in all, %d deposits", runs-runsBefore, len(parts.snapshot()))
	}
}

// The same draft once more, answered from the gate's record: the answer says when it was sent, and so does the daemon's
// reply; the send itself says nothing of the kind.
func TestMailSubmitSendSaysWhenItWasSentBefore(t *testing.T) {
	ctx := t.Context()
	world, parts, _ := newMailSendTestWorld(t)
	draft := testMailSubmitDraft()
	first, err := world.client.SubmitSend(ctx, draft)
	if err != nil || first.SendId == (Id{}) || !first.SentBefore.IsZero() || newDaemonMailSendReply(first).SentBeforeMillis != 0 {
		t.Fatalf("the send %+v: %v", first, err)
	}
	at := time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	func() {
		world.gate.stateLock.Lock()
		defer world.gate.stateLock.Unlock()
		canonical := string(world.gate.actions[len(world.gate.actions)-1].Canonical)
		recorded := *world.gate.outcomes[canonical]
		recorded.RecordedTime = at
		world.gate.outcomes[canonical] = &recorded
	}()
	deposits := len(parts.snapshot())
	again, err := world.client.SubmitSend(ctx, draft)
	if err != nil || again.SendId != first.SendId || !again.SentBefore.Equal(at) || len(parts.snapshot()) != deposits {
		t.Fatalf("the same draft again %+v, %d deposits: %v", again, len(parts.snapshot())-deposits, err)
	}
	if reply := newDaemonMailSendReply(again); reply.SentBeforeMillis != at.UnixMilli() {
		t.Errorf("the daemon's reply %+v", reply)
	}
}

// What may already have been done reaches the gate with the action, so that only a person who is told of it lets the send go.
func TestMailSubmitSendHandsTheGateAnEarlierSend(t *testing.T) {
	world, _, _ := newMailSendTestWorld(t)
	testMailSubmitHold(world.gate, true)
	draft := testMailSubmitDraft()
	draft.Action.earlier = &ApprovalEarlierAct{Began: time.UnixMilli(1), Evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT}
	pending := (*ApprovalPendingError)(nil)
	if _, err := world.client.SubmitSend(t.Context(), draft); !errors.As(err, &pending) {
		t.Fatalf("a send to an outside recipient while the gate holds it: %v", err)
	}
	if held := world.gate.lastAction(); held.earlier != draft.Action.earlier {
		t.Fatalf("the gate is told of %+v", held.earlier)
	}
}

// The gate can lose its answer after a mixed send committed. Its repeated effect finds the same id in the live
// queue and later in the completed outcome, without repeating the sent copy or the member deposit.
func TestMailSubmitSendRecoversTheCommittedSendId(t *testing.T) {
	ctx := t.Context()
	world, parts, _ := newMailSendTestWorld(t)
	draft := testMailSubmitDraft()
	draft.Bcc = nil
	first, err := world.client.SubmitSend(ctx, draft)
	if err != nil || first.SendId == (Id{}) || len(first.EffectKey) != mailEffectKeyByteCount {
		t.Fatalf("first send %+v: %v", first, err)
	}
	action := world.gate.lastAction()
	replay := func(outcome *SidecarOutcome) {
		t.Helper()
		world.gate.stateLock.Lock()
		world.gate.outcomes[string(action.Canonical)] = outcome
		world.gate.stateLock.Unlock()
		writes := world.ingest.store.writeCount
		again, err := world.client.SubmitSend(ctx, draft)
		if err != nil || again.SendId != first.SendId {
			t.Fatalf("replayed send %+v, want %s: %v", again, first.SendId, err)
		}
		if len(parts.snapshot()) != 1 || world.ingest.store.writeCount != writes {
			t.Fatalf("replayed send left %d deposits, %d more mailbox writes", len(parts.snapshot()), world.ingest.store.writeCount-writes)
		}
	}
	uncertain := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	replay(uncertain)

	mailbox, err := world.client.SmtpMailbox()
	if err != nil {
		t.Fatal(err)
	}
	if err := mailbox.WriteOutcomes(ctx, first.EffectKey, []*SmtpDomainOutcome{{
		Domain: "outside.example", Outcome: SmtpOutcomeSent, UpdateTime: world.client.clock.Now(),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := mailbox.RemoveOutbox(ctx, first.EffectKey); err != nil {
		t.Fatal(err)
	}
	replay(uncertain)
	// A restarted gate can reconcile from its registered lookup without rerunning the effect.
	outcome, err := world.client.outboxLookup(ctx, action.Canonical, first.EffectKey)
	if err != nil || outcome.State != ApprovalOutcomeDone || !bytes.Equal(outcome.EffectRef, first.SendId.Bytes()) {
		t.Fatalf("reconciled outcome %+v: %v", outcome, err)
	}
	replay(outcome)
	delivered, err := world.client.SendResult(ctx, first.SendId)
	if err != nil || len(delivered.Domains) != 1 || delivered.Domains[0].Outcome != SmtpOutcomeSent {
		t.Fatalf("completed send %+v: %v", delivered, err)
	}
	// Historical ledger rows could omit the ref after removal or record the losing writer's id.
	replay(&SidecarOutcome{State: ApprovalOutcomeDone})
	replay(&SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: newMailOutboxSendId().Bytes()})
}

// A direct queue writer racing the sent copy must respect the reserved send's claim.
func TestMailSubmitSendClaimHoldsTheQueueWhileWritingTheCopy(t *testing.T) {
	ctx := t.Context()
	world, _, _ := newMailSendTestWorld(t)
	draft := &MailSendArgs{From: testMailSendFrom, To: []string{"someone@outside.example"}, Subject: "Plans", Text: "Dinner at eight."}
	plan, err := world.client.planSend(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	action, err := mailSendAction(draft, plan, world.client.sendSettings())
	if err != nil {
		t.Fatal(err)
	}
	effectKey := mailConfigTestEffectKey(action.Bytes)
	otherId := newMailOutboxSendId()
	outbox, err := world.client.memberOutbox(testMailOutboxStanding(AbuseStandingStandard, true))
	if err != nil {
		t.Fatal(err)
	}
	world.ingest.store.beforeWrite = func() {
		if _, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(otherId))); !errors.Is(err, ErrMailSendUncertain) {
			t.Fatalf("direct writer during the claimed send: %v", err)
		}
	}
	result, err := world.client.SubmitSend(ctx, draft)
	if err != nil || result.SendId == (Id{}) || result.SendId == otherId || !bytes.Equal(result.EffectKey, effectKey) {
		t.Fatalf("claimed send %+v: %v", result, err)
	}
	if ref := world.gate.lastAction().Outcome.EffectRef; !bytes.Equal(ref, result.SendId.Bytes()) {
		t.Fatalf("the gate recorded %x, want %s", ref, result.SendId)
	}
	if sent := testMailSendRead(t, world, MailFolderSent, draft.Subject); sent == nil || mailEntryId(sent.Entry) != result.SendId {
		t.Fatal("sent copy does not match the committed send")
	}
	again, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(otherId)))
	if err != nil || again.Created || again.SendId != result.SendId {
		t.Fatalf("direct retry after commit %+v: %v", again, err)
	}
}

// When every recipient failed, the sent copy can have an id, but replay has no committed delivery to name.
func TestMailSubmitSendKeepsNoSuccessRefForAFailedDelivery(t *testing.T) {
	ctx := t.Context()
	world, parts, mailboxId := newMailSendTestWorld(t)
	parts.failing[mailboxId] = true
	testMailSendBindOutbox(world, newTestMailOutboxSigner(world.device), testMailOutboxStanding(AbuseStandingProbation, true))
	draft := testMailSubmitDraft()
	first, err := world.client.SubmitSend(ctx, draft)
	if err != nil || !first.SentCopy || first.SendId == (Id{}) || len(first.Recipients) != 3 ||
		first.Recipients[0].Outcome != MailSendFailed || first.Recipients[1].Outcome != MailSendInternetRefused || first.Recipients[2].Outcome != MailSendInternetRefused {
		t.Fatalf("first send with all recipients unsuccessful %+v: %v", first, err)
	}
	if ref := world.gate.lastAction().Outcome.EffectRef; len(ref) != 0 {
		t.Fatalf("the gate recorded a sent copy as a successful send: %x", ref)
	}
	if _, err := world.client.SubmitSend(ctx, draft); !errors.Is(err, ErrMailSendUncertain) {
		t.Fatalf("replayed unsuccessful send: %v", err)
	}

	// a mail program's own message that reached nobody is not told as sent either, or the program drops it
	raw := []byte("From: " + testMailSendFrom + "\r\nTo: someone@outside.example\r\nMessage-ID: <client-2@laptop.example>\r\nSubject: Plans\r\n\r\nDinner at eight.\r\n")
	submission := &MailSubmitArgs{Message: raw, Recipients: []string{"someone@outside.example"}}
	if first, err := world.client.SubmitMessage(ctx, submission); err != nil || len(first.Recipients) != 1 || first.Recipients[0].Outcome != MailSendInternetRefused {
		t.Fatalf("a submission with its recipient refused %+v: %v", first, err)
	}
	// nothing was tried, so the same bytes ask anew and hear the same
	if again, err := world.client.SubmitMessage(ctx, submission); err != nil || len(again.Recipients) != 1 || again.Recipients[0].Outcome != MailSendInternetRefused ||
		!again.SentBefore.IsZero() {
		t.Fatalf("the submission again %+v: %v", again, err)
	}
}

// Gives every outcome gate recorded the time at, as the approval's ledger does.
func testMailSendRecordTime(gate *mailConfigTestGate, at time.Time) {
	gate.stateLock.Lock()
	defer gate.stateLock.Unlock()
	for _, outcome := range gate.outcomes {
		outcome.RecordedTime = at
	}
}

// A message written elsewhere leaves under its send's own Message-ID, the one form §14.6's assembly takes, in place of
// every one its writer gave it, so its receipt names a send and a replay answers the same send. Everything else of it stays as written.
func TestMailSubmitSendDeclaresItsOwnMessageId(t *testing.T) {
	ctx := t.Context()
	world, _, _ := newMailSendTestWorld(t)
	mailbox, err := world.client.SmtpMailbox()
	if err != nil {
		t.Fatal(err)
	}
	_, domain, _ := strings.Cut(testMailSendFrom, "@")
	const text = "\r\nDinner at eight.\r\n"
	for index, row := range []struct{ named, kept string }{
		{named: "Message-ID: <client-1@laptop.example>\r\nSubject: Plans 0\r\n", kept: "Subject: Plans 0\r\n"},
		{named: "Subject: Plans 1\r\nmessage-id:\r\n <client-1@laptop.example>\r\nX-Client: a\nMessage-ID: <second@laptop.example>\r\n", kept: "Subject: Plans 1\r\nX-Client: a\n"},
		{named: "Subject: Plans 2\r\n", kept: "Subject: Plans 2\r\n"},
		// another send's id is nobody's to claim
		{named: "Message-ID: <" + MailOutboxMessageId(NewId(), domain) + ">\r\nSubject: Plans 3\r\n", kept: "Subject: Plans 3\r\n"},
	} {
		head := "From: " + testMailSendFrom + "\r\nTo: someone@outside.example\r\n"
		submission := &MailSubmitArgs{Message: []byte(head + row.named + text), Recipients: []string{"someone@outside.example"}}
		first, err := world.client.SubmitMessage(ctx, submission)
		if err != nil || first.SendId == (Id{}) || len(first.Recipients) != 1 || first.Recipients[0].Outcome != MailSendQueued {
			t.Fatalf("submission %d %+v: %v", index, first, err)
		}
		want := head + row.kept + "Message-ID: <" + MailOutboxMessageId(first.SendId, domain) + ">\r\n" + text
		file, err := mailbox.ReadOutbox(ctx, first.EffectKey)
		if err != nil {
			t.Fatal(err)
		}
		queued := testSmtpOutboxMessage(t, file)
		if string(queued) != want {
			t.Fatalf("submission %d was queued as %q, want %q", index, queued, want)
		}
		wire, err := AssembleSmtpMessage(&SmtpAssembleArgs{Message: queued, HeaderFromDomain: domain, MessageIdDomain: domain, Now: time.Now()})
		if err != nil {
			t.Fatalf("submission %d cannot leave: %v", index, err)
		}
		wire.Close()
		again, err := world.client.SubmitMessage(ctx, submission)
		if err != nil || again.SendId != first.SendId || !bytes.Equal(again.EffectKey, first.EffectKey) {
			t.Fatalf("submission %d replayed %+v: %v", index, again, err)
		}
	}
}

// A Bcc behind a bare line feed is a field to every reader of the message, so it leaves with no copy of it.
func TestMailSendStripsABccBehindABareLineFeed(t *testing.T) {
	sendable, err := mailSendStripBcc(bytes.NewReader([]byte("From: a@n1.example\r\nX-Client: a\nBcc: hidden@outside.example\r\nTo: b@n1.example\r\n\r\nBcc: text\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	read, err := io.ReadAll(io.NewSectionReader(sendable, 0, sendable.Size()))
	if err != nil || string(read) != "From: a@n1.example\r\nX-Client: a\nTo: b@n1.example\r\n\r\nBcc: text\r\n" {
		t.Fatalf("what leaves is %q: %v", read, err)
	}
}

// A From this device may not send as is refused before the gate is asked, so no request is filed for a send that
// cannot go; a draft out of shape too.
func TestMailSubmitSendRefusesTheFromBeforeTheGate(t *testing.T) {
	world, parts, _ := newMailSendTestWorld(t)
	actionsBefore, _ := world.gate.counts()
	testMailSubmitHold(world.gate, true)
	draft := testMailSubmitDraft()
	draft.From = "bo@acme.root.example"
	if _, err := world.client.SubmitSend(context.Background(), draft); !errors.Is(err, ErrMailSendFromRefused) {
		t.Fatalf("a From it may not send as: %v", err)
	}
	draft = testMailSubmitDraft()
	draft.Subject = "two\r\nlines"
	if _, err := world.client.SubmitSend(context.Background(), draft); !errors.Is(err, ErrMailSendInvalid) {
		t.Fatalf("a subject with a line break: %v", err)
	}
	if _, err := world.client.SubmitSend(context.Background(), nil); !errors.Is(err, ErrMailSendInvalid) {
		t.Fatalf("no draft: %v", err)
	}
	if actionsAfter, _ := world.gate.counts(); actionsAfter != actionsBefore || len(parts.snapshot()) != 0 {
		t.Fatal("a refused send reached the gate or deposited")
	}
}

// A gate that passes every action and, before the effect runs, does what the test asks, as a policy change between a
// person's decision and the spend.
type mailSubmitTestGate struct {
	beforeEffect func()
	outcome      *SidecarOutcome
}

func (self *mailSubmitTestGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if self.beforeEffect != nil {
		self.beforeEffect()
	}
	effectRef, err := action.Effect.Run(ctx, []byte("synthetic effect key"))
	switch {
	case err == nil:
		self.outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: effectRef}
	case errors.Is(err, ErrSidecarEffectNotDone):
		self.outcome = &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: err}
	default:
		self.outcome = &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}
	}
	action.Outcome = self.outcome
	return nil
}

func (self *mailSubmitTestGate) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	return func() {}
}

// The client world bound again with gate in place of its own, the same engine and zone.
func testMailSubmitRebind(world *mailClientTestWorld, gate MailConfigGate) {
	binding, _, err := world.client.bound()
	if err != nil {
		world.t.Fatal(err)
	}
	world.client.Bind(&MailBinding{Engine: binding.Engine, Network: binding.Network, Gate: gate, Api: binding.Api})
}

// The effect runs Send again, so a From policy no longer grants when the gate spends refuses it there: not done, and
// nothing deposited. A client bound to no gate refuses every outside send.
func TestMailSubmitSendEffectRefusalAndNoGate(t *testing.T) {
	world, parts, _ := newMailSendTestWorld(t)
	gate := &mailSubmitTestGate{beforeEffect: func() {
		parts.stateLock.Lock()
		defer parts.stateLock.Unlock()
		parts.maySend = map[string]bool{}
	}}
	testMailSubmitRebind(world, gate)
	_, err := world.client.SubmitSend(context.Background(), testMailSubmitDraft())
	if !errors.Is(err, ErrSidecarEffectNotDone) || !errors.Is(err, ErrMailSendFromRefused) {
		t.Fatalf("a From refused at the spend: %v", err)
	}
	if gate.outcome == nil || gate.outcome.State != ApprovalOutcomeNotDone || len(parts.snapshot()) != 0 {
		t.Fatalf("the outcome %+v, %d deposits", gate.outcome, len(parts.snapshot()))
	}

	testMailSubmitRebind(world, nil)
	parts.stateLock.Lock()
	parts.maySend = map[string]bool{world.device.String() + " " + testMailSendFrom: true}
	parts.stateLock.Unlock()
	if _, err := world.client.SubmitSend(context.Background(), testMailSubmitDraft()); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatalf("no gate: %v", err)
	}
	if len(parts.snapshot()) != 0 {
		t.Fatal("a send with no gate deposited")
	}
}

// Losing a network alias can change a recipient from a case-folded local name to a case-sensitive external
// mailbox. A decision for the previous spelling cannot dispatch to the new one.
func TestMailSubmitSendRefusesAChangedDeliveryAddressAtTheSpend(t *testing.T) {
	world, parts, _ := newMailSendTestWorld(t)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	row := binding.Network()
	row.Alias = "former"
	updated := *binding
	updated.Network = func() NetworkLabelRow { return row }
	updated.Gate = &mailSubmitTestGate{beforeEffect: func() { row.Alias = "" }}
	world.client.Bind(&updated)
	draft := testMailSubmitDraft()
	draft.To = append(draft.To, "Bo@former.root.example")
	if _, err := world.client.SubmitSend(context.Background(), draft); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatalf("an address changed while awaiting approval: %v", err)
	}
	if len(parts.snapshot()) != 0 {
		t.Fatal("a send with changed recipients deposited mail")
	}
}

// The action is the draft's: the same draft builds the same bytes, and a subject, a text, a recipient or a From that
// differs builds another; distinct external local parts remain in To, Cc and Bcc order.
func TestMailSubmitSendActionIsTheDrafts(t *testing.T) {
	world, _, _ := newMailSendTestWorld(t)
	plan := func(args *MailSendArgs) *StoredCanonicalAction {
		t.Helper()
		planned, err := world.client.planSend(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := mailSendAction(args, planned, DefaultMailSendSettings())
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	first := plan(testMailSubmitDraft())
	if again := plan(testMailSubmitDraft()); !bytes.Equal(first.Bytes, again.Bytes) {
		t.Fatal("one draft built two actions")
	}
	changes := []func(args *MailSendArgs){
		func(args *MailSendArgs) { args.Subject = "Plan" },
		func(args *MailSendArgs) { args.Text = "Dinner at nine." },
		func(args *MailSendArgs) { args.Cc = []string{"third@outside.example"} },
		// the subject's end moved into the text: the CRLF keeps them apart
		func(args *MailSendArgs) { args.Subject, args.Text = "Plans Dinner", " at eight." },
	}
	for i, change := range changes {
		args := testMailSubmitDraft()
		change(args)
		if changed := plan(args); bytes.Equal(changed.Bytes, first.Bytes) {
			t.Errorf("change %d built the same action", i)
		}
	}
	args := testMailSubmitDraft()
	args.To = append(args.To, "SOMEONE@outside.example", "SOMEONE@Outside.Example", strings.ToUpper(testMailIngestRecipient))
	args.Cc = []string{"cc@outside.example"}
	if recipients := plan(args).Action.GetRecipients(); !slices.Equal(recipients, []string{
		testMailIngestRecipient, "someone@outside.example", "SOMEONE@outside.example", "cc@outside.example", "hidden@elsewhere.example",
	}) {
		t.Fatalf("recipients %v", recipients)
	}
}

// A preview past its bound is cut at a rune, never inside one, and ends with the mark where it fits; a long draft's
// action still builds.
func TestMailSubmitSendPreviewCutsAtARune(t *testing.T) {
	args := &MailSendArgs{Subject: "Grüße", Text: strings.Repeat("日本", 1000)}
	for _, maxByteCount := range []int{1, 2, 3, 4, 17, 18, 19, 20, 64, 2 * 1024} {
		preview := mailSendPreviewOf(args).preview(maxByteCount)
		if maxByteCount < len(preview) || !utf8.ValidString(preview) {
			t.Errorf("a preview within %d bytes is %d bytes, valid %t", maxByteCount, len(preview), utf8.ValidString(preview))
		}
		if len(mailSendPreviewCutMark) <= maxByteCount && !strings.HasSuffix(preview, mailSendPreviewCutMark) {
			t.Errorf("a preview cut at %d bytes has no mark: %q", maxByteCount, preview)
		}
	}
	if whole := mailSendPreviewOf(&MailSendArgs{Subject: "s", Text: "t"}).preview(64); whole != "Subject: s\n\nt" {
		t.Errorf("a short preview reads %q", whole)
	}

	world, _, _ := newMailSendTestWorld(t)
	long := testMailSubmitDraft()
	long.Text = strings.Repeat("ü", 4096)
	planned, err := world.client.planSend(t.Context(), long)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := mailSendAction(long, planned, DefaultMailSendSettings())
	if err != nil {
		t.Fatal(err)
	}
	if preview := stored.Action.GetPreview(); DefaultCanonicalActionSettings().PreviewMaxByteCount < len(preview) || !utf8.ValidString(preview) {
		t.Fatalf("a long draft's preview is %d bytes", len(preview))
	}
}

// A use done by the time the person was told of no longer answers for the mail, and a later one does.
func TestMailSendAgainEndsOnlyTheSendThatThePersonWasToldOf(t *testing.T) {
	at := time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	for _, c := range []struct {
		again int64
		done  time.Time
		ended bool
	}{
		{again: 0, done: at, ended: false},
		{again: at.UnixMilli(), done: at, ended: true},
		{again: at.UnixMilli(), done: at.Add(time.Second), ended: false},
	} {
		draft := testMailSubmitDraft()
		draft.AgainMillis = c.again
		effect := &mailSendEffect{content: &mailSendContent{draft: draft}}
		if ended := effect.Ended(t.Context(), nil, c.done); ended != c.ended {
			t.Errorf("again %d, done %v: ended %t", c.again, c.done, ended)
		}
	}
}
