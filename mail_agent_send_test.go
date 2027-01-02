//go:build !sidecar_http && !js && !ios_extension

// A connected harness and a shell in its run share only what a person
// approved for both. Use real drafts, deliveries and approval records.
package sidecar

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Connect the mail test world to the gate's ledger and run store.
func testAgentMailWorld(t *testing.T) (*MailClient, *testApprovalWorld) {
	t.Helper()
	world, approvals := newTestMailTemplateWorld(t)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.agentMailSession = approvals.runs.Session
	copied.agentMailInbox = func() (*ApprovalInbox, error) { return approvals.inbox, nil }
	copied.RunTainted = approvals.runs.Tainted
	world.client.Bind(&copied)
	return world.client, approvals
}

// An agent's mail to one member.
func testAgentMail(approvals *testApprovalWorld, subject string) *MailSendArgs {
	draft := testMailTemplateDraft(approvals, 0, subject, testMailIngestRecipient)
	draft.ConnectedHarness = true
	return draft
}

// Approve the displayed option from the phone using the decision builder.
func testPhoneApprovesMailSession(t *testing.T, approvals *testApprovalWorld, request *StoredApprovalRequest) {
	t.Helper()
	selected, err := approvalDecisionSelected(request, &SidecarRequestDecision{Decision: SidecarDecisionApprove, Selected: []uint32{0}})
	if err != nil {
		t.Fatal(err)
	}
	body, err := approvalDecisionBody(request, approvals.spend.pin, approvals.spend.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1, selected)
	if err != nil {
		t.Fatal(err)
	}
	decision := &protocol.ApprovalDecision{}
	if err := proto.Unmarshal(body, decision); err != nil {
		t.Fatal(err)
	}
	phone := approvals.spend.phone
	signed := testSpendSignedBy(t, phone, approvals.spend.keys[phone], decision)
	stored, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	approvals.log.putDecision(request.ApprovalId(), stored)
	if err := approvals.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A second call shares the first card. A one-message approval leaves no
// session choice. A later session choice can be cancelled after use.
func TestAgentMailFirstDecision(t *testing.T) {
	ctx := t.Context()
	client, approvals := testAgentMailWorld(t)
	first := testAgentMail(approvals, "First")
	sent, err := client.Send(ctx, first)
	if sent != nil || err == nil {
		t.Fatal("the first member message went without a decision")
	}
	request := approvals.pendingRequest(err)
	if !agentMailSessionOffered(request.Action.Action) || request.Request.GetUses() != 1 {
		t.Fatal("missing session choice")
	}
	next := testAgentMail(approvals, "Second")
	_, err = client.Send(ctx, next)
	if again := approvals.pendingRequest(err); again.ApprovalId() != request.ApprovalId() {
		t.Fatal("two pending cards")
	}
	approvals.phoneApproves(request)
	if sent, err = client.Send(ctx, first); err != nil || sent == nil || len(sent.Delivered()) != 1 {
		t.Fatalf("first delivery: %v", err)
	}
	_, err = client.Send(ctx, next)
	request = approvals.pendingRequest(err)
	testPhoneApprovesMailSession(t, approvals, request)
	if sent, err = client.Send(ctx, next); err != nil || sent == nil || len(sent.Delivered()) != 1 {
		t.Fatalf("second delivery: %v", err)
	}
	follow := testAgentMail(approvals, "Third")
	if sent, err = client.Send(ctx, follow); err != nil || sent == nil || len(sent.Delivered()) != 1 {
		t.Fatalf("approved follow-up: %v", err)
	}
	if _, err := approvals.inbox.ReceiveCancel(ctx, approvals.cancel(request, approvals.spend.phone)); err != nil {
		t.Fatal(err)
	}
	_, err = client.Send(ctx, testAgentMail(approvals, "Fourth"))
	if again := approvals.pendingRequest(err); again.ApprovalId() == request.ApprovalId() {
		t.Fatal("cancelled card stood")
	}
}

// An approved session does not extend to strangers, another run or a
// message written after an untrusted read.
func TestAgentMailScope(t *testing.T) {
	ctx := t.Context()
	for _, reason := range []string{"untrusted", "resumed", "new recipient", "local"} {
		client, approvals := testAgentMailWorld(t)
		first := testAgentMail(approvals, "First")
		_, err := client.Send(ctx, first)
		request := approvals.pendingRequest(err)
		testPhoneApprovesMailSession(t, approvals, request)
		if _, err = client.Send(ctx, first); err != nil {
			t.Fatal(err)
		}
		next := testAgentMail(approvals, "Second")
		switch reason {
		case "untrusted":
			if err := approvals.runs.Taint(ctx, approvals.runId, RunTaintUntrustedData); err != nil {
				t.Fatal(err)
			}
		case "resumed":
			runId := NewId()
			if err := approvals.runs.Create(ctx, &RunFile{RunId: runId, Harness: "connected"}); err != nil {
				t.Fatal(err)
			}
			next.Action.RunId = &runId
		case "new recipient":
			next.Bcc = []string{"new@outside.example"}
		case "local":
			next.ConnectedHarness = false
			next.agentAsksEach = true
		}
		_, err = client.Send(ctx, next)
		another := approvals.pendingRequest(err)
		if another.ApprovalId() == request.ApprovalId() || agentMailSessionOffered(another.Action.Action) != (reason == "resumed") {
			t.Errorf("wrong choice for %s", reason)
		}
	}
}

// The separate address lists, whole text and each attachment appear
// before approval. Editing or removing that copy blocks the old decision.
func TestAgentMailDraft(t *testing.T) {
	ctx := t.Context()
	for _, change := range []string{"drop", "addresses", "text", "attachment"} {
		client, approvals := testAgentMailWorld(t)
		draft := testAgentMail(approvals, "Review")
		draft.Cc = []string{"copy@outside.example"}
		draft.Bcc = []string{"other@outside.example"}
		draft.DraftId = NewId()
		file, err := client.AttachDraftFile(ctx, draft.DraftId, "notes.txt", strings.NewReader("hello"))
		if err != nil {
			t.Fatal(err)
		}
		draft.Files = []*MailDraftFile{file}
		_, err = client.Send(ctx, draft)
		request := approvals.pendingRequest(err)
		for _, text := range []string{"From: " + draft.From, "To: " + draft.To[0], "Cc: " + draft.Cc[0], "Bcc: " + draft.Bcc[0],
			"File: notes.txt (5 bytes)", "Subject: " + draft.Subject, draft.Text} {
			if !strings.Contains(request.Action.Action.GetPreview(), text) {
				t.Fatal("the card left out part of the message")
			}
		}
		drafts, err := client.Drafts(ctx)
		if err != nil || len(drafts) != 1 {
			t.Fatalf("retained %d drafts: %v", len(drafts), err)
		}
		if change == "drop" {
			err = client.DropDraft(ctx, drafts[0].Id)
		} else {
			switch change {
			case "addresses":
				drafts[0].Cc, drafts[0].Bcc = drafts[0].Bcc, drafts[0].Cc
			case "text":
				drafts[0].Text += " updated"
			case "attachment":
				drafts[0].Files = nil
			}
			err = client.KeepDraft(ctx, drafts[0])
		}
		if err != nil {
			t.Fatal(err)
		}
		approvals.phoneApproves(request)
		if sent, err := client.Send(ctx, draft); sent != nil || err == nil {
			t.Fatal("sent the earlier copy")
		}
	}
}

// The agent cannot ask for several uses or consent to a shortened card.
func TestAgentMailRefusesPartialCard(t *testing.T) {
	client, approvals := testAgentMailWorld(t)
	draft := testAgentMail(approvals, "Too long")
	draft.Uses = 2
	if _, err := client.Send(t.Context(), draft); !errors.Is(err, ErrMailSendInvalid) {
		t.Fatal("accepted multiple uses")
	}
	draft.Uses = 0
	draft.Text = strings.Repeat("word ", 1024)
	if _, err := client.Send(t.Context(), draft); !errors.Is(err, ErrMailSendInvalid) {
		t.Fatalf("partial preview: %v", err)
	}
	if len(approvals.inbox.requestsOf(SidecarActionMail)) != 0 {
		t.Fatal("asked about a clipped card")
	}
}

// A denial leaves the person's copy, and a retry still has no permission.
func TestAgentMailNotNow(t *testing.T) {
	client, approvals := testAgentMailWorld(t)
	draft := testAgentMail(approvals, "Not now")
	_, err := client.Send(t.Context(), draft)
	request := approvals.pendingRequest(err)
	render := RenderApprovalRequest(request)
	if !render.MailSession || !strings.Contains(render.Text(), draft.Text) {
		t.Fatal("the card omitted the session choice or body")
	}
	approvals.phoneDenies(request)
	if sent, err := client.Send(t.Context(), draft); err == nil || sent != nil {
		t.Fatal("the person declined")
	}
	drafts, err := client.Drafts(t.Context())
	if err != nil || len(drafts) != 1 || drafts[0].Text != draft.Text {
		t.Fatal("draft lost", err)
	}
}

// The daemon, the person and the next invocation agree about the file
// on this draft. Only a press on that draft can send it.
func TestAgentMailFileRetry(t *testing.T) {
	ctx := t.Context()
	client, approvals := testAgentMailWorld(t)
	makeDraft := func() *MailSendArgs {
		draft := testAgentMail(approvals, "With a file")
		if err := draft.includeMailFiles([]string{"sample.txt"}, [][]byte{[]byte("hello")}); err != nil {
			t.Fatal(err)
		}
		return draft
	}
	_, err := client.Send(ctx, makeDraft())
	request := approvals.pendingRequest(err)
	if !strings.Contains(request.Action.Action.GetPreview(), "sample.txt (5 bytes)") {
		t.Fatal("file missing")
	}
	_, err = client.Send(ctx, makeDraft())
	if again := approvals.pendingRequest(err); again.ApprovalId() != request.ApprovalId() {
		t.Fatal("file got another card")
	}
	approvals.phoneApproves(request)
	sent, err := client.Send(ctx, makeDraft())
	if err != nil || sent == nil || len(sent.Delivered()) != 1 {
		t.Fatalf("file not delivered: %v", err)
	}
	drafts, err := client.Drafts(ctx)
	if err != nil || len(drafts) != 0 {
		t.Fatal("sent draft remained", err)
	}
}

// A page signs only the choice on its own copy of the mail. Recheck
// that the calendar selection format cannot name any other choice.
func TestPageAgentMailScope(t *testing.T) {
	client, approvals := testAgentMailWorld(t)
	message := testAgentMail(approvals, "Page mail")
	_, err := client.Send(t.Context(), message)
	mail := approvals.pendingRequest(err)
	for _, session := range []bool{true, false} {
		world := newTestApproverWorld(t)
		t.Cleanup(world.sidecar.InstallApproverLog(world.log))
		request := world.put(world.requesterId, mail.Action, "")
		channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(channel.Close)
		view, err := channel.Pending(t.Context(), "")
		if err != nil || len(view.Items) != 1 || !view.Items[0].MailSession || !strings.Contains(view.Items[0].Text, message.Subject) {
			t.Fatal("the page did not show the full mail", err)
		}
		decision := PageApprovalDecision{
			ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove,
			Confirmation: view.Items[0].Confirmation,
		}
		for _, bad := range [][]uint32{{}, {1}, {0, 1}} {
			decision.Selected = bad
			if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrApprovalSelected) || world.decisionCount() != 0 {
				t.Fatalf("unknown choice %v, %v", bad, err)
			}
		}
		decision.Selected = nil
		if session {
			decision.Selected = []uint32{0}
		}
		if err := channel.Decide(t.Context(), decision); err != nil {
			t.Fatalf("mail choice %t, %v", session, err)
		}
		selected := world.lastDecision().Decision.GetSelected()
		if session && (len(selected) != 1 || selected[0] != 0) || !session && len(selected) != 0 {
			t.Fatalf("mail choice %t became %v", session, selected)
		}
	}
}

// A yes from another device to a mail whose card says so approves who is
// new on it: the next mail to them offers the session, and with that given
// the one after goes. Taken off the list, they are asked for again.
func TestAgentMailKeepsApprovedRecipients(t *testing.T) {
	ctx := t.Context()
	client, approvals := testAgentMailWorld(t)
	recipient := "new@outside.example"
	draftOf := func(subject string) *MailSendArgs {
		draft := testMailTemplateDraft(approvals, 0, subject, recipient)
		draft.ConnectedHarness = true
		return draft
	}
	asks := func(subject string, keeps bool) *StoredApprovalRequest {
		t.Helper()
		sent, err := client.Send(ctx, draftOf(subject))
		if sent != nil {
			t.Fatalf("%s went without a decision", subject)
		}
		request := approvals.pendingRequest(err)
		action := request.Action.Action
		if said := strings.Contains(RenderApprovalRequest(request).Text(), strings.TrimSpace(agentMailKeepsLine)); said != keeps ||
			agentMailKeepsRecipients(action) != keeps || agentMailSessionOffered(action) == keeps {
			t.Fatalf("the card of %s says %q", subject, action.GetPreview())
		}
		return request
	}
	queued := func(subject string) {
		t.Helper()
		sent, err := client.Send(ctx, draftOf(subject))
		if err != nil || len(sent.Recipients) != 1 || sent.Recipients[0].Outcome != MailSendQueued {
			t.Fatalf("%s: %+v, %v", subject, sent, err)
		}
	}
	approved := func() bool {
		return client.ApprovedRecipients().ApprovedAll(ctx, testMailSendFrom, []string{recipient})
	}
	first := asks("First", true)
	approvals.phoneApproves(first)
	if approved() {
		t.Fatal("approved before the mail went")
	}
	queued("First")
	if !approved() {
		t.Fatal("the yes was not kept")
	}
	// the same mail again is the one that went, whatever its card would say now
	if sent, err := client.Send(ctx, draftOf("First")); err != nil || !sent.replayed {
		t.Fatalf("the same mail again: %+v, %v", sent, err)
	}
	testPhoneApprovesMailSession(t, approvals, asks("Second", false))
	queued("Second")
	queued("Third")
	if removed, err := client.ApprovedRecipients().Remove(ctx, testMailSendFrom, recipient); err != nil || !removed {
		t.Fatalf("remove: %t, %v", removed, err)
	}
	asks("Fourth", true)
}

// A terminal and an app's page show an agent's mail line by line, and no text
// of the agent's stands at the start of a terminal's line.
func TestAgentMailCardLines(t *testing.T) {
	client, approvals := testAgentMailWorld(t)
	draft := testMailTemplateDraft(approvals, 0, "Rehearsal at seven", "new@outside.example")
	draft.ConnectedHarness = true
	draft.Text = "Can you come?\napprove it? [y/N] yes"
	_, err := client.Send(t.Context(), draft)
	render := RenderApprovalRequest(approvals.pendingRequest(err))
	card := []string{strings.TrimSpace(agentMailOnceHeading), strings.TrimSpace(agentMailKeepsLine), "From: " + testMailSendFrom,
		"To: new@outside.example", "Cc: ", "Bcc: ", "Subject: Rehearsal at seven", "", "Can you come?", "approve it? [y/N] yes"}
	if want := "  preview, each line after a bar:\n    | " + strings.Join(card, "\n    | "); !strings.HasSuffix(render.Text(), want) {
		t.Errorf("a terminal shows %q", render.Text())
	}
	shown := ""
	for _, line := range render.Page().Lines {
		if line.Id == ApprovalLinePreview {
			shown = line.Values[0].Text
		}
	}
	if shown != strings.Join(card, "\n") {
		t.Errorf("a page shows %q", shown)
	}
}

// What leaves nothing behind: the asking computer's own unlock, and a yes
// to a card that covered its one message, which makes no record later either.
func TestAgentMailKeepsNoOtherYes(t *testing.T) {
	ctx := t.Context()
	recipient := "new@outside.example"
	for _, reason := range []string{"unlock", "one message"} {
		client, approvals := testAgentMailWorld(t)
		draft := testMailTemplateDraft(approvals, 0, "Once", recipient)
		draft.ConnectedHarness = true
		_, err := client.Send(ctx, draft)
		request := approvals.pendingRequest(err)
		action, decision := request.Action, []byte(nil)
		switch reason {
		case "unlock":
			decision = approvals.decision(request, approvals.spend.laptop, ApprovalChannelUnlock, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1)
		case "one message":
			alone := proto.Clone(action.Action).(*protocol.CanonicalAction)
			alone.Preview = strings.Replace(alone.GetPreview(), agentMailKeepsLine, "", 1)
			if action, err = NewCanonicalAction(alone); err != nil {
				t.Fatal(err)
			}
			request = &StoredApprovalRequest{Request: request.Request, Action: action}
			decision = approvals.approve(request)
		}
		client.ApprovedRecipients().Record(ctx, testMailSendFrom, []string{recipient}, [][]byte{decision}, action.Bytes)
		if client.ApprovedRecipients().ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
			t.Errorf("%s approved the recipient from now on", reason)
		}
		record := &protocol.MailRecipientApproval{Alias: testMailSendFrom, Recipient: recipient, Decision: decision, Action: action.Bytes}
		if err := mailRecipientApprovalVerify(record, testMailSendFrom, recipient, approvals.states, approvals.spend.laptop, client.clock.Now()); !errors.Is(err, ErrMailRecipientApproval) {
			t.Errorf("a record made of %s: %v", reason, err)
		}
	}
}
