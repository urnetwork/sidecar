//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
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
	world.inputs = []string{"https://reports.example/allowed"}
	if got := world.tool.RunTier(world.newCall(), []byte(`{"url":"https://reports.example/allowed"}`)); got != HarnessToolTierOutward {
		t.Error("listed URL skipped the scheduled approval after taint")
	}
}
