//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The check of a parked write once its person decided.

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The run's check reads a write its person decided as it reads one that never waited: what the write's readback found
// decides how the prompt that hears of it ends (§31.7).
func TestHarnessParkedOutcomeChecked(t *testing.T) {
	for _, tc := range []struct {
		found  harnessReadback
		check  string
		detail string
		reason string
	}{
		{found: harnessReadback{verified: 1}, check: "passed", detail: "1 write verified by readback", reason: HarnessStopEnded},
		{found: harnessReadback{different: 1, differences: []string{"the event's start"}}, check: "failed", detail: "1 write differs on readback: the event's start. Do not repeat an outward action.", reason: HarnessStopCheckFailed},
		{found: harnessReadback{unknown: 1}, check: "none", detail: "A write could not be read back.", reason: HarnessStopEnded},
	} {
		approval := newHarnessApprovalWorld(t, nil)
		request := approval.request(t)
		spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
			outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil },
			execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
				if call, ok := HarnessCallFromContext(ctx); ok {
					call.readback.add(tc.found)
				}
				return &HarnessToolResult{Text: "written", Trust: HarnessToolTrusted}, nil
			}}}, false, HarnessProfileLocal)
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
		approval.gate.runs = world.runs
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("It is in."))
		harnessPromptIdle(t, agent, "add the visit")
		parked := log.until(t, HarnessEventCallParked)
		view := parked[len(parked)-1].ParkedCall()
		testParkedOutcomeEnd(t, log, "none", "no independently checkable result", HarnessStopEnded)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
		log.until(t, HarnessEventCallResumed)
		testParkedOutcomeEnd(t, log, tc.check, tc.detail, tc.reason)
		if len(world.router.made()) != 3 || approval.effect.count() != 1 {
			t.Fatalf("a %s write took %d calls of the model and ran %d times", tc.check, len(world.router.made()), approval.effect.count())
		}
	}
}

// The next prompt to end carries the check and settles for reason.
func testParkedOutcomeEnd(t *testing.T, log *harnessEventLog, check, detail, reason string) {
	t.Helper()
	var gotCheck, gotDetail, gotReason string
	ended := log.until(t, HarnessEventAgentEnd)
	ended[len(ended)-1].Decode("check", &gotCheck)
	ended[len(ended)-1].Decode("checkDetail", &gotDetail)
	settled := log.until(t, HarnessEventAgentSettled)
	settled[len(settled)-1].Decode("stopReason", &gotReason)
	if gotCheck != check || !strings.HasPrefix(gotDetail, detail) || gotReason != reason {
		t.Fatalf("the prompt ended %q with the check %q %q, want %q with %q %q", gotReason, gotCheck, gotDetail, reason, check, detail)
	}
}
