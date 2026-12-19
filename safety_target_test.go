//go:build !ios_extension && !sidecar_http && !js

// The target check runs at approval, so the action stays byte-for-byte repeatable.
package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The same clean input changes the verdict only for a copied destination.
// Naming it in the person's own words keeps the ordinary classifier path.
func TestSafetyUntrustedTargetAsksBeforeScoring(t *testing.T) {
	for _, kind := range []SidecarActionKind{SidecarActionTaintedSend, SidecarActionCalendarWrite, SidecarActionServiceWrite, SidecarActionFetchUnlistedUrl} {
		for _, own := range []bool{true, false} {
			env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
			env.read(t, env.runId, &SafetyInputItem{Pointer: "/mail", Text: "build1 in team/project"})
			env.settled(t, env.runId)
			if own {
				env.inputs.PersonWords(env.runId, "Please ask build1 about team/project.")
			} else {
				env.inputs.PersonWords(env.runId, "Use build10.")
			}
			env.args.Kind = kind
			action := env.args.Action
			action.Kind = uint32(kind)
			switch kind {
			case SidecarActionTaintedSend:
				action.Send = &protocol.SendFields{TargetAgent: "build1"}
			case SidecarActionCalendarWrite:
				action.CalendarName = "build1"
				env.args.Calendar = &SafetyCalendarFacts{Unshared: true}
			case SidecarActionServiceWrite:
				action.ServiceCall = &protocol.ServiceCallFields{Path: "/repos/team/project/issues"}
			case SidecarActionFetchUnlistedUrl:
				action.Url = "https://docs.example/build1"
			}
			verdict := env.decide()
			if slices.Contains(verdict.Rules, SafetyRuleUntrustedTarget) != (!own && kind != SidecarActionFetchUnlistedUrl) {
				t.Fatalf("kind %d, own %t: %+v", kind, own, verdict)
			}
		}
	}
}
