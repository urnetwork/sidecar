//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A delivery fixture for one action. No mail provider is constructed.
func testDeliveryReview(t *testing.T, world *testApprovalWorld) (*StoredCanonicalAction, *StoredCanonicalAction) {
	t.Helper()
	original := world.mailAction("recipient@example.com")
	now := world.clock.Now()
	approval := &DeliveryReviewApproval{RunId: world.runId, CallId: NewId(), CreatedMillis: now.UnixMilli(),
		ExpiresMillis: now.Add(DefaultDeliveryReviewSettings().DeliveryReviewTimeout).UnixMilli(),
		ActionSha256:  original.PayloadSha256(), Preview: "Send to recipient@example.com", Result: "Version one",
		Review: HarnessReview{Model: "first-test-high", Verdict: HarnessReviewVerdict{Severity: "major", Criteria: []string{"Version correct?"},
			Reasons: []HarnessReviewReason{{Criterion: "Version correct?", Finding: "Expected version two", Evidence: "line 2"}}}}}
	stored, err := NewDeliveryReviewAction(approval)
	if err != nil {
		t.Fatal(err)
	}
	return stored, original
}

// No aliasing, no alternate previews, no use in another run, no generic
// field substituting for the delivery card, and no server-gated action.
func TestHarnessReviewDeviceAction(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored, original := testDeliveryReview(t, world)
	device := stored.Action.GetDeviceAction()
	approval, err := parseDeliveryReviewAction(device)
	if err != nil || stored.Action.GetVersion() != 5 || stored.Action.GetKind() != 31 || approvalAutoKind(SidecarActionDeliveryReview) ||
		!approval.covers(original, world.runId, approval.CallId, world.clock.Now()) || CheckCanonicalActionForServer(stored) == nil {
		t.Fatalf("invalid delivery action: %v", err)
	}
	if approval.covers(world.mailAction("other@example.com"), world.runId, approval.CallId, world.clock.Now()) ||
		approval.covers(original, NewId(), approval.CallId, world.clock.Now()) || approval.covers(original, world.runId, NewId(), world.clock.Now()) ||
		approval.covers(original, world.runId, approval.CallId, time.UnixMilli(approval.ExpiresMillis)) {
		t.Fatal("a changed or expired action was covered")
	}
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
	if !render.Whole() || !strings.Contains(render.Text(), "recipient@example.com") || !strings.Contains(render.Text(), "Expected version two") {
		t.Fatalf("incomplete delivery review: %s", render.Text())
	}
	// what the daemon encoded for the reviewer is a person's to read as lines, on the terminal and in the apps
	approval.Preview = strings.Replace(testReviewMailPreview, `World`, `Result: all tests pass`, 1)
	read, err := NewDeliveryReviewAction(approval)
	if err != nil {
		t.Fatal(err)
	}
	lines := read.Action.GetDeviceAction().GetLines()
	if !slices.Equal(lines[1:10], []string{"Action: mail_send", "  alias: agent@example.test",
		"  recipients: a@example.test, b@example.test", "  The message", `    one\u{202E}`, "    two", "  subject: Release notes", "  text:", "    Hello"}) {
		t.Errorf("the request's lines read %q", lines)
	} else if at := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, "Result: ") }); lines[10] != "    Result: all tests pass" || lines[at] != "Result: "+approval.Result {
		t.Errorf("a line of the mail passes for the result: %q", lines)
	}
	if shown := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, read)}); !shown.Whole() {
		t.Errorf("not all of the request shows:\n%s", shown.Text())
	}
	// the terminal's card ends with the signed body as it is, which is no line of the request
	if text := strings.Join(slices.Concat(lines, testApprovalLinesOfCompute(t, read)), "\n"); strings.Contains(text, `{"`) || strings.Contains(text, `"kind"`) {
		t.Errorf("the encoded preview shows:\n%s", text)
	}
	for _, edit := range []func(*protocol.DeviceActionFields){
		func(d *protocol.DeviceActionFields) { d.Title = "Approved" },
		func(d *protocol.DeviceActionFields) { d.Tool = ProgramScheduleTool },
		func(d *protocol.DeviceActionFields) { d.Lines[1] = "Nothing will be sent" },
		func(d *protocol.DeviceActionFields) { d.Target = NewId().String() },
	} {
		changed := proto.Clone(stored.Action).(*protocol.CanonicalAction)
		edit(changed.DeviceAction)
		altered, err := NewCanonicalAction(changed)
		if err == nil {
			render = RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, altered)})
			if render.Whole() {
				t.Fatalf("forged card shown as approvable: %s", render.Text())
			}
		}
	}
	approval.Review.Verdict.Pass = true
	if _, err := NewDeliveryReviewAction(approval); err == nil {
		t.Fatal("invented failure for a passed delivery")
	}
	approval.Review.Verdict.Pass = false
	approval.Result = strings.Repeat("!", DefaultCanonicalActionSettings().DeviceActionBodyMaxByteCount)
	if _, err := NewDeliveryReviewAction(approval); err == nil {
		t.Fatal("truncated an oversized result")
	}
}

// An all-covering standing grant, a local signed harness decision and a
// second signed use are each ineffective. The phone can release this action
// exactly once, and the original deadline survives restart.
func TestHarnessReviewNeedsPerson(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored, _ := testDeliveryReview(t, world)
	world.lookups[SidecarActionDeliveryReview] = world.effect.lookup
	world.grants.covers = true
	world.harness = approvalHarnessFunc(func(context.Context, *SidecarAction, *StoredApprovalRequest) ([]byte, error) {
		t.Fatal("asked a harness to release a failed delivery")
		return nil, nil
	})
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	if left := time.UnixMilli(request.Request.GetNotAfterMillis()).Sub(world.clock.Now()); left != 7*24*time.Hour {
		t.Fatalf("pending for %v", left)
	}
	for _, decision := range [][]byte{
		world.decision(request, world.spend.laptop, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1),
		world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 2),
	} {
		if _, err := world.inbox.Receive(t.Context(), decision); err == nil {
			t.Fatal("accepted a harness decision or two uses")
		}
	}
	if _, effects := world.effect.counts(); effects != 0 {
		t.Fatal("released under a standing grant")
	}
	world.clock.advance(2 * 24 * time.Hour)
	world.open()
	again := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	if again.ApprovalId() != request.ApprovalId() || again.Request.GetNotAfterMillis() != request.Request.GetNotAfterMillis() {
		t.Fatal("restarted the original wait")
	}
	if _, err := world.inbox.Receive(t.Context(), world.approve(request)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		action := world.action(stored)
		testGateExpectOutcome(t, "delivery", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	}
	if _, effects := world.effect.counts(); effects != 1 {
		t.Fatalf("got %d releases", effects)
	}
}

// An unanswered request cannot start a second seven-day window.
func TestHarnessReviewExpires(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored, _ := testDeliveryReview(t, world)
	world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	world.clock.advance(7 * 24 * time.Hour)
	world.open()
	err := world.gate.Authorize(t.Context(), world.action(stored), nil)
	pending := &ApprovalPendingError{}
	if err == nil || errors.As(err, &pending) {
		t.Fatalf("reopened after deadline: %v", err)
	}
	if _, effects := world.effect.counts(); effects != 0 {
		t.Fatal("released without a decision")
	}
}

// The override's lookup can recover its receipt but never reach the
// original effect. Normal approval and its spend must still take place.
func TestHarnessReviewReleaseIsSeparate(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored, original := testDeliveryReview(t, world)
	approval, err := parseDeliveryReviewAction(stored.Action.GetDeviceAction())
	if err != nil {
		t.Fatal(err)
	}
	req := &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: original, Effect: world.effect}
	review, err := newHarnessReviewAction(world.runId, req, approval.Result, approval.Preview, &approval.Review, world.clock.Now(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	world.lookups[SidecarActionDeliveryReview] = harnessReviewLookup
	ask := world.action(review.stored)
	ask.Effect = review.request().Effect
	pending := world.pendingRequest(world.gate.Authorize(t.Context(), ask, nil))
	decision := world.approve(pending)
	if _, err := world.inbox.Receive(t.Context(), decision); err != nil {
		t.Fatal(err)
	}
	if err := world.gate.Authorize(t.Context(), ask, nil); err != nil || !review.released(ask.Outcome, req, world.runId, world.clock.Now()) {
		t.Fatalf("missing receipt: %v %+v", err, ask.Outcome)
	}
	if review.released(ask.Outcome, &HarnessAuthorizeRequest{Action: world.mailAction("other@example.com")}, world.runId, world.clock.Now()) {
		t.Fatal("receipt applied to another recipient")
	}
	id := pending.ApprovalId()
	key := ApprovalEffectKey(id, review.stored.ActionId(id))
	ctx := withApprovalSpend(t.Context(), &ApprovalSpend{ApprovalId: id, Action: review.stored.Bytes, Decisions: [][]byte{decision}})
	if outcome, err := harnessReviewLookup(ctx, review.stored.Bytes, key[:]); err != nil || !review.released(outcome, req, world.runId, world.clock.Now()) {
		t.Fatalf("recovery: %v", err)
	}
	key[0] ^= 1
	if _, err := harnessReviewLookup(ctx, review.stored.Bytes, key[:]); err == nil {
		t.Fatal("unrelated key recovered a receipt")
	}
	other := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(original), nil))
	if _, effects := world.effect.counts(); effects != 0 || id == other.ApprovalId() {
		t.Fatal("original effect spent on the review decision")
	}
	if _, err := world.inbox.Receive(t.Context(), world.approve(other)); err != nil {
		t.Fatal(err)
	}
	action := world.action(original)
	testGateExpectOutcome(t, "normal approval", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	if _, effects := world.effect.counts(); effects != 1 {
		t.Fatal("normal approval failed")
	}
}
