//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"testing"
)

// The daemon's harness methods over harness, by name, as HarnessDaemonMethods serves them over a Sidecar's Harness: a
// confirmed caller whose pid is personPid is the person, and any other caller reads as one under a harness.
func HarnessDaemonMethodsForTest(harness *Harness, personPid int64) map[string]*DaemonMethod {
	methods := harnessDaemonMethods(&harnessDaemonSource{
		harness: func(call *DaemonCall) (*Harness, error) {
			return harness, nil
		},
		underHarness: func(ctx context.Context, call *DaemonCall) bool {
			return call.Hello == nil || call.Hello.PeerPid != personPid
		},
	})
	byName := map[string]*DaemonMethod{}
	for _, method := range methods {
		byName[method.Name] = method
	}
	return byName
}

// The program an agent of this package's Harness runs in, nil for none or for another HarnessAgent.
func HarnessAgentProgramForTest(agent HarnessAgent) *Id {
	inner, ok := agent.(*harnessAgent)
	if !ok {
		return nil
	}
	return harnessProgramCopy(inner.spec.Program)
}

// The Harness records its sessions' programs through programs from here on, set before it opens any.
func SetHarnessProgramsForTest(harness *Harness, programs HarnessPrograms) {
	harness.programs = programs
}

// Whether the agent's next delivery goes to an independent reviewer.
func HarnessAgentReviewedForTest(t testing.TB, agent HarnessAgent) bool {
	t.Helper()
	choice, err := agent.(*harnessAgent).reviewChoice(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return choice != nil
}

// Whether session takes programId for a person's session, as a continuation asks it.
func ProgramPromptSessionForTest(ctx context.Context, session *ProgramSession, programId Id) bool {
	return session.promptSession(ctx, programId)
}

// What a person's Go does in a browser with the plan it approves: whether they are asked, and the write they confirmed.
func ConfirmProgramWorkForTest(ctx context.Context, session *ProgramSession, programId Id, plan *AgentWorkPlan) (bool, func(ctx context.Context) error, error) {
	if !session.asksProgramWork() {
		return false, nil, nil
	}
	write, err := session.confirmProgramWork(ctx, programId, plan)
	return true, write, err
}
