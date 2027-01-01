//go:build !ios_extension && !sidecar_http && !js

// Explicit native draft admission and the real mail effect against
// local in-memory mailboxes. No transport or public recipient is used.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Both an ordinary local agent and a mail-specific launch can ask.
// Keep explicit tool ceilings and the local profile boundary.
func TestHarnessMailSendExplicit(t *testing.T) {
	spec := harnessToolSpecs[harnessMailSendName]
	if spec == nil || !spec.BuiltIn || !slices.Equal(spec.Profiles, []HarnessProfile{HarnessProfileLocal}) {
		t.Fatal("registration")
	}
	if _, err := spec.New(nil); !errors.Is(err, ErrHarnessToolOff) {
		t.Fatal("detached")
	}
	registry := newHarnessToolRegistry(&Harness{network: &harnessSidecarNetwork{sidecar: &Sidecar{}}}, map[string]*HarnessToolSpec{spec.Name: spec})
	settings := DefaultHarnessSettings()
	if !slices.Equal(registry.Names(HarnessProfileLocal), []string{spec.Name}) {
		t.Fatal("cannot discover a draft")
	}
	if _, _, ok := registry.Tool(spec.Name, HarnessProfileEnclave); ok {
		t.Fatal("enclave")
	}
	if set, err := newHarnessToolSet(settings, registry, HarnessProfileLocal, nil, "", 10000); err != nil || !slices.Equal(set.names, []string{spec.Name}) {
		t.Fatal("default tools", err)
	}
	set, err := newHarnessToolSet(settings, registry, HarnessProfileLocal, []string{spec.Name}, "", 10000)
	if err != nil || !slices.Equal(set.names, []string{spec.Name}) {
		t.Fatal("explicit grant", err)
	}
	if _, err := (&harnessToolSet{}).prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, []string{spec.Name}, "", 10000); err != nil {
		t.Fatal("cannot load the mail tool", err)
	}
	if _, err := (&harnessToolSet{}).prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, []string{"read"}, []string{spec.Name}, "", 10000); !errors.Is(err, errHarnessToolOutsideCeiling) {
		t.Fatal("ignored a named tool ceiling", err)
	}
	tool := set.tools[0].(*harnessSendDraft)
	if _, err := tool.Outward(t.Context(), nil, []byte("{}")); err == nil {
		t.Fatal("direct call")
	}
	if _, err := tool.Execute(t.Context(), "send", nil, nil); err == nil {
		t.Fatal("no approved outcome")
	}
}

// Bind one unambiguous message. Rejected fields never reach the mail
// gate. Inspect decoded text so an escape cannot hide a credential.
func TestHarnessMailSendDraft(t *testing.T) {
	const raw = `{"from_alias":"a@local.example","to":["one@outside.example","two@outside.example"],"subject":"Hello","text":"\u0078yz"}`
	draft, err := harnessMailDraft([]byte(raw))
	if err != nil || draft.Text != "xyz" || !slices.Equal(draft.To, []string{"one@outside.example", "two@outside.example"}) {
		t.Fatal("ordinary draft", err)
	}
	if harnessMailPublicDraft(draft, nil) || harnessMailPublicDraft(draft, func(value []byte) bool { return bytes.Contains(value, []byte("xyz")) }) {
		t.Fatal("credential or unknown classifier")
	}
	if !harnessMailPublicDraft(draft, func([]byte) bool { return false }) {
		t.Fatal("ordinary text")
	}
	for _, field := range []string{`"cc":[]`, `"bcc":null`, `"uses":1`, `"in_reply_to":"a@x"`, `"subject":"again"`, `"BODY":"different"`, `"decision":{}`, `"agent":"external"`, `"files":[]`, `"raw":"x"`, `"template":"x"`,
		`"flags":["read"]`, `"unread":false`, `"mark_read":true`, `"message_id":"other"`} {
		if _, err := harnessMailDraft([]byte(raw[:len(raw)-1] + "," + field + "}")); err == nil {
			t.Fatal("extra or duplicate field", field)
		}
	}
	for _, bad := range []string{raw + "{}", strings.Replace(raw, "Hello", `bad\nheader`, 1), strings.Replace(raw, "Hello", `bad\u0000header`, 1),
		strings.Replace(raw, "two@", "one@", 1), strings.Replace(raw, `"Hello"`, "null", 1), strings.Replace(raw, `"subject"`, `"Subject"`, 1)} {
		if _, err := harnessMailDraft([]byte(bad)); err == nil {
			t.Fatal("ambiguous draft")
		}
	}
}

// Supply just the preplanned request from a synthetic mail owner. The
// loop, release, W/O classifier, mail effect, result and parked-call
// boundaries are the production methods.
type harnessTestDraft struct {
	harnessSendDraft
	request *HarnessAuthorizeRequest
}

// The enrollments in the SDK fixture are checked separately.
func (self *harnessTestDraft) Outward(ctx context.Context, call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
	call.mailOrigin = self.request.mailOrigin
	return self.request, nil
}

// Use a real device approval for the reviewer. Original mail keeps the
// in-memory gate and effect so any substitution is independently visible.
type harnessReviewMailGate struct {
	mail      *mailConfigTestGate
	person    *testApprovalWorld
	approvals int
	before    int
	uses      int
}

// No mail action is allowed to precede a required override.
func (self *harnessReviewMailGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if action.Kind != SidecarActionDeliveryReview {
		return self.mail.Authorize(ctx, action, decision)
	}
	if self.person == nil || decision != nil || self.approvals != 0 {
		return ErrSidecarGateDenied
	}
	pending := self.person.pendingRequest(self.person.gate.Authorize(ctx, action, nil))
	if actions, effects := self.mail.counts(); actions != self.before || effects != self.uses {
		return errors.New("mail was admitted before delivery review")
	}
	if _, err := self.person.inbox.Receive(ctx, self.person.approve(pending)); err != nil {
		return err
	}
	self.approvals++
	return self.person.gate.Authorize(ctx, action, nil)
}

// Enforce the exact pre-delivery review and independently preserve
// both mail permission tiers. Every gate counts its real effect.
func TestHarnessMailSendRelease(t *testing.T) {
	for _, name := range []string{"member", "approved", "new", "changed", "unknown", "missing", "moved", "tainted", "no scope", "revoked", "pending", "expired", "override", "second gate", "cancelled",
		"seven days", "expired after release", "expired at effect", "pause at effect", "pause limit", "before limit", "due at effect", "before due",
		"scheduled", "same network outside scope", "changed agent", "stale standing", "mixed", "mixed missing member",
		"revoked schedule at effect", "revoked recipient at effect", "changed generation at effect", "parked after expiry", "sent before",
		"mail pass at effect", "changed store at effect", "taken back"} {
		testHarnessMailSendRelease(t, name)
	}
}

// Each case owns a new run, mailbox and approval ledger.
func testHarnessMailSendRelease(t *testing.T, name string) {
	t.Helper()
	t.Log(name)
	world, parts, mailbox := newMailSendTestWorld(t)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	accepting := &testMailApprovedState{}
	copied.SpendState = func() (SpendState, error) { return accepting, nil }
	copied.RunTainted = func(Id) bool { return name == "tainted" }
	world.client.Bind(&copied)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	gate := &harnessReviewMailGate{mail: world.gate}
	args := &HarnessRunArgs{Gate: gate}
	clock := newHarnessTestClock()
	override := name == "override" || name == "second gate" || name == "expired at effect" || name == "expired after release" || name == "due at effect" || name == "before due"
	needsReview := override || name == "expired" || name == "seven days"
	if needsReview {
		person := newTestApprovalWorld(t)
		person.lookups[SidecarActionDeliveryReview] = harnessReviewLookup
		gate.person = person
		args.RunId, args.AgentId = person.runId, person.agentId
		clock.now = person.clock.Now()
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, args)
	agent := &harnessAgent{run: run, harness: &Harness{clock: clock, settings: DefaultHarnessSettings()}}
	recipient := testMailIngestRecipient
	mixed := name == "mixed" || name == "mixed missing member"
	approved := name == "approved" || name == "taken back" || name == "revoked" || name == "revoked recipient at effect" || mixed
	outside := approved || name == "new" || name == "second gate" || name == "sent before"
	if outside {
		recipient = "synthetic@outside.example"
	}
	recipients := []string{recipient}
	if mixed {
		recipients = append(recipients, testMailIngestRecipient)
	}
	raw, err := json.Marshal(map[string]any{"from_alias": testMailSendFrom, "to": recipients, "subject": "Fixture", "text": "Synthetic draft"})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := harnessMailDraft(raw)
	if err != nil {
		t.Fatal(err)
	}
	draft.Action.RunId, draft.Action.AgentId = run.commandOrigin()
	plan, err := world.client.planSend(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	if approved {
		action := testMailApprovedAction(t, testMailSendFrom, recipient)
		proof := accepting.decision(t, action)
		approvals := world.client.ApprovedRecipients()
		approvals.Record(ctx, testMailSendFrom, []string{recipient}, [][]byte{proof}, action.Bytes)
		if !approvals.ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
			t.Fatal("fixture approval")
		}
		if name == "revoked" {
			if removed, err := approvals.Remove(ctx, testMailSendFrom, recipient); err != nil || !removed {
				t.Fatal("remove", err)
			}
		}
	}
	if name == "taken back" {
		// this same mail went to the approved recipient before, and the person stopped it
		sent, err := world.client.Send(ctx, draft)
		if err != nil {
			t.Fatal(err)
		}
		if err := newMailSmtpMailbox(world.ingest.store, nil, nil, nil, nil).WriteOutcomes(ctx, sent.EffectKey,
			[]*SmtpDomainOutcome{{Domain: "outside.example", Outcome: SmtpOutcomeCancelled, UpdateTime: time.Now()}}); err != nil {
			t.Fatal(err)
		}
	}
	action, err := mailSendAction(draft, plan, world.client.sendSettings())
	if err != nil {
		t.Fatal(err)
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileLocal, ToolCallId: "send", ToolName: harnessMailSendName})
	call.agent = agent
	call.reviewRequired = true
	origin := harnessMailOrigin{client: world.client, source: harnessMailSourceOf(plan.binding), mailbox: mailbox, draft: sha256.Sum256(action.Bytes)}
	scope := &ProgramStandingApproval{Tools: []string{harnessMailSendName}, Scope: ProgramStandingScope{MailRecipients: slices.Clone(recipients)}}
	slices.Sort(scope.Scope.MailRecipients)
	if name == "same network outside scope" || name == "mixed missing member" {
		scope.Scope.MailRecipients = []string{"synthetic@outside.example"}
	}
	if mixed || slices.Contains([]string{"scheduled", "same network outside scope", "changed agent", "stale standing", "revoked schedule at effect", "parked after expiry"}, name) {
		run.scheduleRestricted = true
		run.schedule = &programScheduledRun{tools: []string{harnessMailSendName}, clock: clock, deadline: clock.Now().Add(time.Minute)}
		run.schedule.review = func(context.Context, *HarnessCall) (*programStandingDecision, error) {
			if name == "stale standing" {
				return nil, ErrProgramScheduleRefused
			}
			id := run.AgentId()
			if name == "changed agent" {
				id = NewId()
			}
			return &programStandingDecision{scope: scope, run: run.Id(), agent: id}, nil
		}
	}
	// Only the enrolled identity read is substituted. Rebuild every
	// plan and canonical action and use the real before-spend recheck.
	replans := 0
	request := harnessMailDraftRequest(call, draft, origin, action, func(ctx context.Context, bound *HarnessCall, draft *MailSendArgs) (harnessMailOrigin, *mailSendPlan, *StoredCanonicalAction, error) {
		if ctx.Err() != nil || bound != call || run.schedule != nil && run.schedule.checkWindow(ctx) != nil {
			return harnessMailOrigin{}, nil, nil, errHarnessMailSend
		}
		replans++
		current := origin
		if replans == 2 {
			switch name {
			case "expired at effect":
				clock.Advance(7 * 24 * time.Hour)
			case "pause at effect":
				clock.Advance(time.Hour)
			case "due at effect":
				clock.Advance(time.Minute)
			case "before due":
				clock.Advance(time.Minute - time.Millisecond)
			case "revoked schedule at effect":
				scope.Scope.MailRecipients = nil
			case "revoked recipient at effect":
				if removed, err := world.client.ApprovedRecipients().Remove(ctx, testMailSendFrom, recipient); err != nil || !removed {
					t.Fatal("remove at effect", err)
				}
			case "changed generation at effect":
				current.generation = &sidecarGeneration{}
			case "mail pass at effect":
				// a pass of the mail component binds the same store and state again
				world.client.Bind(&copied)
			case "changed store at effect":
				moved := copied
				moved.Evs = &EvsClient{}
				world.client.Bind(&moved)
			}
		}
		latest, err := world.client.planSend(ctx, draft)
		if err != nil {
			return harnessMailOrigin{}, nil, nil, err
		}
		current.source = harnessMailSourceOf(latest.binding)
		stored, err := mailSendAction(draft, latest, world.client.sendSettings())
		return current, latest, stored, err
	})
	effect := request.Effect.(*mailSendEffect)
	preview, err := agent.reviewPreview(request)
	if err != nil || !strings.Contains(preview, draft.Text) || !strings.Contains(preview, recipient) {
		t.Fatal("preview", err)
	}
	call.review = &harnessReviewBinding{digest: action.PayloadSha256(), preview: preview, mailOrigin: request.mailOrigin}
	if needsReview {
		review := &HarnessReview{Model: "first-test-high", Verdict: HarnessReviewVerdict{Severity: "major", Criteria: []string{"Version correct?"},
			Reasons: []HarnessReviewReason{{Criterion: "Version correct?", Finding: "Expected version two", Evidence: "line 2"}}}}
		call.review.review, err = newHarnessReviewAction(run.Id(), request, "Version one", preview, review, clock.Now(), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		switch name {
		case "expired":
			clock.Advance(8 * 24 * time.Hour)
		case "seven days", "expired after release":
			if name == "expired after release" {
				gate.before, gate.uses = world.gate.counts()
				if err := call.releaseDelivery(ctx, request); err != nil || !call.review.released || gate.approvals != 1 {
					t.Fatal("original one-use personal review", err)
				}
				call.resumingTier = HarnessToolTierOutward
				call.mailPending = true
			}
			clock.Advance(7 * 24 * time.Hour)
		}
	}
	switch name {
	case "sent before":
		// this same mail's use is on the gate's record
		func() {
			world.gate.stateLock.Lock()
			defer world.gate.stateLock.Unlock()
			world.gate.outcomes[string(action.Bytes)] = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: NewId().Bytes(),
				RecordedTime: time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)}
		}()
	case "changed":
		draft.Text += " changed"
	case "unknown":
		draft.Cc = []string{"other@outside.example"}
	case "missing":
		call.review = nil
	case "moved":
		call.review.mailOrigin.mailbox = NewId()
	case "no scope":
		run.scheduleRestricted = true
	case "pending":
		call.mailPending = true
	case "cancelled":
		cancel()
	case "due at effect", "before due":
		// The original invocation may be due even if the callback
		// has not yet withdrawn its still-live personal approval.
		call.resumingTier = HarnessToolTierOutward
		call.parkedInvocation = NewId()
		call.reviewUntil = clock.Now().Add(time.Hour)
		call.timer = &harnessTimedAction{agent: agent, due: clock.Now().Add(time.Minute)}
		defer call.timer.close()
	case "pause at effect", "pause limit", "before limit":
		call.resumingTier = HarnessToolTierOutward
		call.reviewUntil = clock.Now().Add(time.Hour)
		if name == "pause limit" {
			clock.Advance(time.Hour)
		}
		if name == "before limit" {
			clock.Advance(time.Hour - time.Millisecond)
		}
	case "parked after expiry":
		call.resumingTier = HarnessToolTierOutward
		call.mailPending = true
		clock.Advance(2 * time.Minute)
	}
	before, uses := world.gate.counts()
	gate.before, gate.uses = before, uses
	tool := &harnessTestDraft{request: request}
	result, err := harnessRunToolCall(ctx, call, harnessToolSpecs[harnessMailSendName], tool, raw, nil)
	after, effects := world.gate.counts()
	if (gate.approvals == 1) != override {
		t.Fatal("delivery approvals", gate.approvals)
	}
	blocked := slices.Contains([]string{"due at effect", "changed", "unknown", "missing", "moved", "expired", "cancelled", "seven days", "expired after release", "expired at effect", "pause at effect", "pause limit",
		"revoked schedule at effect", "revoked recipient at effect", "changed generation at effect", "changed store at effect", "parked after expiry"}, name)
	if blocked {
		if err == nil || after != before || effects != uses || len(parts.snapshot()) != 0 || effect.answer() != nil {
			t.Fatal("rejected draft took effect", err)
		}
		return
	}
	if name == "sent before" {
		if err != nil || !strings.HasPrefix(result.result.Text, "Not done again: this same action was already done at 2026-12-26T15:04:05Z") ||
			strings.Contains(result.result.Text, "Delivered") || after-before != 1 || effects != uses || len(parts.snapshot()) != 0 || effect.answer() != nil {
			t.Fatalf("a mail sent before: %+v, %v, %d presentations, %d effects", result, err, after-before, effects-uses)
		}
		return
	}
	expectedGates := 1
	if name == "member" || name == "mail pass at effect" || name == "before due" || name == "before limit" || name == "approved" || name == "override" || name == "scheduled" || name == "mixed" {
		expectedGates = 0
	}
	want := "Delivered."
	if outside {
		want = "Queued for delivery."
	}
	if err != nil || result == nil || result.result.Text != want || effects-uses != expectedGates || after-before != expectedGates ||
		(len(parts.snapshot()) == 1) != (!outside || mixed) || effect.answer() == nil || replans != 2 {
		t.Fatalf("delivery %v, presentations %d, effects %d, deposits %d", err, after-before, effects-uses, len(parts.snapshot()))
	}
	if name == "second gate" && world.gate.lastAction().Kind != SidecarActionMail {
		t.Fatal("kind 31 substituted for original gate")
	}
	// Reading the already completed effect must never repeat the send.
	if _, err := tool.Execute(harnessCallContext(ctx, call), "send", raw, nil); err != nil {
		t.Fatal("read result", err)
	}
	if actions, count := world.gate.counts(); actions != after || count != effects {
		t.Fatal("repeated delivery")
	}
}

// The personal decision row stays distinct from the signed schedule
// pause. A later park or replay cannot start either clock again.
func TestHarnessMailReviewScheduledExpiry(t *testing.T) {
	start, origin, clock := testScheduledExecution(t)
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	run := &HarnessRun{schedule: origin, runId: start.RunId}
	if err := run.ParkUnderFor("K-86", origin.pauseLimit); err != nil {
		t.Fatal(err)
	}
	if err := origin.enter(); err != nil {
		t.Fatal(err)
	}
	first := clock.Now()
	policy := run.parkPolicy.Load()
	if !policy.expiresAt(first, first.Add(time.Minute)).Equal(first.Add(time.Minute)) {
		t.Fatal("initial short approval")
	}
	clock.Advance(2 * time.Minute)
	review := &HarnessParkedCall{Row: harnessParkedRowOf(SidecarActionDeliveryReview), RunId: run.Id(), Outcome: HarnessParkedExpired,
		Expires: policy.expiresAt(clock.Now(), clock.Now().Add(DefaultDeliveryReviewSettings().DeliveryReviewTimeout))}
	if review.Row != "K-139" || harnessParkedCause(review.Row) != HarnessWaitPerson || !review.Expires.Equal(first.Add(origin.pauseLimit)) {
		t.Fatal("lost personal row or renewed the signed pause")
	}
	clock.Advance(review.Expires.Sub(clock.Now()) - time.Millisecond)
	if run.scheduledPauseExpired(review, clock.Now()) {
		t.Fatal("early timeout")
	}
	clock.Advance(time.Millisecond)
	if !run.scheduledPauseExpired(review, clock.Now()) {
		t.Fatal("still live at pause equality")
	}
	origin.leave(nil)
	if err := origin.wait(t.Context()); !errors.Is(err, ErrProgramSchedulePausedTimeout) {
		t.Fatal(err)
	}
	clock.Advance(8 * 24 * time.Hour)
	if got := policy.expiresAt(clock.Now(), clock.Now().Add(DefaultDeliveryReviewSettings().DeliveryReviewTimeout)); !got.Equal(review.Expires) {
		t.Fatal("replay renewed the signed pause")
	}
}
