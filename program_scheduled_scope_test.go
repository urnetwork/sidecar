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
