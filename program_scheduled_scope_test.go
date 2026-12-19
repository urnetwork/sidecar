//go:build !ios_extension && !sidecar_http && !js

// Even a clean call keeps the scheduled scope and reports the actual taint on review.
package sidecar

import (
	"context"
	"strings"
	"testing"
)

// A scheduled request explains why it needs the person. It does not say
// the run read untrusted input, lost its file or composed an unlisted URL.
func TestScheduledScopeReasonOnCard(t *testing.T) {
	for _, kind := range []SidecarActionKind{SidecarActionFetchUnlistedUrl, SidecarActionTaintedSend, SidecarActionServiceWrite} {
		action := testComputeActions(t)[kind]
		action.TaintReasons = []string{"scheduled_scope"}
		stored := testComputeBuilt(t, action, nil)
		render := testComputeRender(t, stored, nil)
		if !strings.Contains(render.Meaning, "This action needs your approval under the program’s schedule.") ||
			strings.Contains(render.Meaning, "tainted by") || strings.Contains(render.Meaning, "appeared in nothing") {
			t.Errorf("kind %d: %q", kind, render.Meaning)
		}
		action.TaintReasons = []string{string(RunTaintUntrustedData)}
		render = testComputeRender(t, testComputeBuilt(t, action, nil), nil)
		if strings.Contains(render.Meaning, "program’s schedule") {
			t.Fatal("ordinary activity given a schedule", render.Meaning)
		}
	}
}

// A resumed run may have no private authorization in memory. Its file
// still prevents an unreviewed outward crossing.
func TestScheduledCleanSendKeepsRestriction(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	args := &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: runs}
	ctx := testScheduledOrigin().origin().bind(t.Context())
	scheduled, err := NewHarnessRun(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := NewHarnessRun(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range []*HarnessRun{scheduled, resumed} {
		if run.Tainted() || !run.SendIsOutward(&HarnessSendTarget{Kind: HarnessSendMemberAgent}) || run.SendIsOutward(&HarnessSendTarget{Kind: HarnessSendLocalAgent}) {
			t.Error("scheduled send treated the same as a clean interactive call")
		}
	}
	args.RunId = NewId()
	ordinary, err := NewHarnessRun(t.Context(), args)
	if err != nil || ordinary.SendIsOutward(&HarnessSendTarget{Kind: HarnessSendMemberAgent}) {
		t.Fatal("ordinary send", err)
	}
}

// The marker only explains this one request and cannot enable the
// classifier, even if taint arrives while the approval is being filed.
func TestScheduledRequestKeepsActualTaint(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	args := &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: runs}
	run, err := NewHarnessRun(testScheduledOrigin().origin().bind(t.Context()), args)
	if err != nil {
		t.Fatal(err)
	}
	reasons := run.scheduledRequestReasons()
	if len(reasons) != 1 || string(reasons[0]) != approvalScheduledScopeReason || run.Tainted() || len(run.TaintReasons()) != 0 {
		t.Fatal("request changed the run", reasons)
	}
	stored, err := FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{Url: "https://docs.example/ab", TaintReasons: reasons, Secrets: &testSafetySecrets{}})
	if err != nil {
		t.Fatal(err)
	}
	if approvalAsksAuto(stored, false) || approvalAsksAuto(stored, true) {
		t.Fatal("request eligible for the classifier")
	}
	if err := run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if reasons := run.scheduledRequestReasons(); len(reasons) != 1 || reasons[0] != RunTaintUntrustedData {
		t.Fatal("real taint lost", reasons)
	}
}

// Domain scope precedes the ordinary fetch exemptions. This fake
// transport has no network implementation.
func TestScheduledFetchUnapprovedHost(t *testing.T) {
	world := newTestWebFetchWorld(t, nil)
	start := testScheduledOrigin()
	start.Approval.Tools = []string{WebFetchToolName}
	start.Approval.Scope.FetchHosts = []string{"reports.example"}
	run, err := NewHarnessRun(start.origin().bind(t.Context()), &HarnessRunArgs{RunId: start.RunId, AgentId: NewId(), Runs: world.runs})
	if err != nil {
		t.Fatal(err)
	}
	world.run = run
	args := []byte(`{"url":"https://reports.example.other.test/page"}`)
	call := world.newCall()
	if got := world.tool.RunTier(call, args); got != HarnessToolTierOutward {
		t.Errorf("unexpected host ran as %s", got)
	}
	request, err := world.tool.Outward(t.Context(), call, args)
	if err != nil || !approvalScheduledScope(request.Action.Action) || run.Tainted() {
		t.Fatal("review did not explain the schedule", err)
	}
	if err := run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	world.personSays("https://reports.example/allowed")
	if got := world.tool.RunTier(world.newCall(), []byte(`{"url":"https://reports.example/allowed"}`)); got != HarnessToolTierOutward {
		t.Error("listed URL skipped the scheduled approval after taint")
	}
}

// The fixture models one already admitted agent. The review callback
// stands in for a read of the current verified schedule on each use.
func testScheduledInvocation(t *testing.T, tool string, scope *ProgramStandingScope) (context.Context, *HarnessCall) {
	t.Helper()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	start := testScheduledOrigin()
	start.Approval.Tools = []string{tool}
	start.Approval.Scope = *scope
	origin := start.origin()
	ctx := origin.bind(t.Context())
	run, err := NewHarnessRun(ctx, &HarnessRunArgs{RunId: start.RunId, AgentId: NewId(), Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	origin.review = func(context.Context, *HarnessCall) (*programStandingDecision, error) {
		current := &ProgramStandingApproval{Tools: []string{tool}, Scope: *scope}
		return &programStandingDecision{scope: current, run: run.Id(), agent: run.AgentId()}, nil
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: run, ToolName: tool, AgentName: "entry", Profile: HarnessProfileLocal})
	return harnessCallContext(ctx, call), call
}

// Before untrusted input, an ordinary connected send uses the connection
// consent. A scheduled send also needs its exact connection and method.
func TestScheduledServiceMethodAndConnection(t *testing.T) {
	scope := &ProgramStandingScope{Connections: []*ProgramStandingConnection{{Label: "work", Methods: []string{"POST"}}}}
	ctx, call := testScheduledInvocation(t, ServiceToolCall, scope)
	env := serviceHarnessEnv(call)
	write := testServiceWriteCall()
	write.Class = ServiceRuleSend
	if env.writeNeedsReview(ctx, write) {
		t.Fatal("approved clean call asked")
	}
	write.Method = "DELETE"
	ordinary := &ServiceToolEnv{Tainted: func() bool { return false }}
	if !env.writeNeedsReview(ctx, write) || !env.writeNeedsReview(t.Context(), write) || ordinary.writeNeedsReview(t.Context(), write) {
		t.Fatal("schedule and ordinary service consent conflated")
	}
	if got := env.requestReasons(ctx); len(got) != 1 || got[0] != approvalScheduledScopeReason {
		t.Fatal("clean review", got)
	}
	write.Method = "POST"
	write.Label = "home"
	if !env.writeNeedsReview(ctx, write) {
		t.Fatal("connection changed")
	}
	write.Label = "work"
	scope.Connections = nil
	if !env.writeNeedsReview(ctx, write) {
		t.Fatal("scope narrowed after preview")
	}
	scope.Connections = []*ProgramStandingConnection{{Label: "work", Methods: []string{"POST"}}}
	if err := call.run.Taint(ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if !env.writeNeedsReview(ctx, write) {
		t.Fatal("scheduled send after an untrusted read")
	}
	if got := env.requestReasons(ctx); len(got) != 1 || got[0] != RunTaintUntrustedData {
		t.Fatal("changed taint", got)
	}
}

// Every member of the recipient list is checked, including same-network
// addresses. A cached ordinary approval cannot enlarge the schedule.
func TestScheduledMailAllRecipients(t *testing.T) {
	scope := &ProgramStandingScope{MailRecipients: []string{"a@example.test"}, MailDomains: []string{"team.example.test"}}
	ctx, call := testScheduledInvocation(t, "mail_send", scope)
	run, agent := call.run.Id(), call.run.AgentId()
	action := MailConfigActionArgs{RunId: &run, AgentId: &agent}
	covers := call.run.schedule.coversMail
	list := []string{"a@example.test", "b@team.example.test"}
	if !covers(ctx, action, list) || covers(ctx, action, append(list, "c@team.example.test.extra")) || covers(ctx, action, nil) {
		t.Fatal("wrong scheduled recipients")
	}
	agent = NewId()
	if covers(ctx, action, list) {
		t.Fatal("another agent's approval")
	}
}

// The link id and account target must still agree for an unattended
// change to an event without attendees.
func TestScheduledCalendarCurrentTarget(t *testing.T) {
	link := &CalendarLink{Label: "personal", Form: CalendarLinkFormCaldav, Account: "https://calendar.example.test/a/",
		Url: "https://calendar.example.test/a/personal/", Salt: make([]byte, calendarLinkSaltByteCount), Calendar: &CalendarLinkCalendar{Name: "Personal"}}
	target, err := CalendarLinkTarget(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	repo := NewId()
	scope := &ProgramStandingScope{Calendars: []*ProgramStandingCalendar{{Link: repo, Target: ProgramSha256(target)}}}
	ctx, call := testScheduledInvocation(t, CalendarToolUpdate, scope)
	env := &CalendarToolEnv{RunId: call.run.Id(), AgentId: call.AgentId()}
	calendar := &calendarToolCall{entry: &CalendarLinkEntry{RepoId: repo, Link: link}}
	if env.scheduledCalendarReview(ctx, CalendarToolUpdate, calendar) {
		t.Fatal("current target refused")
	}
	link.Account = "https://calendar.example.test/b/"
	if !env.scheduledCalendarReview(ctx, CalendarToolUpdate, calendar) {
		t.Fatal("changed account accepted")
	}
}

// An allowed host at classification time must be checked again before
// leaving. An offline or narrowed approval cannot be inferred from it.
func TestScheduledFetchRechecksHost(t *testing.T) {
	scope := &ProgramStandingScope{FetchHosts: []string{"reports.example"}}
	ctx, call := testScheduledInvocation(t, WebFetchToolName, scope)
	url := "https://reports.example/notes"
	if call.scheduledFetchReview(url) || !call.scheduledFetchAllowed(ctx, url) {
		t.Fatal("approved read refused")
	}
	scope.FetchHosts = nil
	if call.scheduledFetchAllowed(ctx, url) {
		t.Fatal("scope narrowed")
	}
	scope.FetchHosts = []string{"reports.example"}
	call.run.schedule.review = nil
	if call.scheduledFetchAllowed(ctx, url) {
		t.Fatal("missing proof")
	}
}
