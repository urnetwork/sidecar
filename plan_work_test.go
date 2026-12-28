//go:build !ios_extension && !sidecar_http

// Whose work a person's plan takes (plan_work.go).
package sidecar

import "testing"

// The person's own work goes, somebody else's never does, also beside the person's own or once background use is allowed,
// and work nobody started waits for the person to allow it.
func TestPlanWorksForItsPersonAlone(t *testing.T) {
	call := &InferCall{Entry: &InferCatalogEntry{Provider: PlanIdChatGpt, Model: "plain", Kind: InferCatalogKindPlan}}
	own, allowed := &PlanLogin{Id: PlanIdChatGpt}, &PlanLogin{Id: PlanIdChatGpt, Background: true}
	for name, test := range map[string]struct {
		work  *planWork
		login *PlanLogin
		code  InferErrorCode
	}{
		"the person's own":                  {work: &planWork{}, login: own},
		"a guest's":                         {work: &planWork{guest: true}, login: own, code: InferErrorModelRefused},
		"a guest's with background allowed": {work: &planWork{guest: true}, login: allowed, code: InferErrorModelRefused},
		"a guest's that nobody started":     {work: &planWork{guest: true, background: true}, login: allowed, code: InferErrorModelRefused},
		"work nobody started":               {work: &planWork{background: true}, login: own, code: InferErrorPlanNotAllowed},
		"work nobody started, once allowed": {work: &planWork{background: true}, login: allowed},
	} {
		err := test.work.check(call, test.login)
		if test.code == "" && err != nil || test.code != "" && InferErrorCodeOf(err) != test.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err, ok := (&planWork{background: true}).check(call, own).(*InferError); !ok || err.Reason != planBackgroundReason {
		t.Errorf("the reason a person can act on: %v", err)
	}
}

// What starts a run decides whether nobody started it: a person's text does not, a schedule's or another program's does,
// and an agent that goes on with its own run keeps what it had.
func TestPlanWorkStartedByNobody(t *testing.T) {
	agent := &harnessAgent{id: NewId()}
	other := NewId()
	for name, test := range map[string]struct {
		origin     *HarnessOrigin
		standing   bool
		background bool
	}{
		"a person":                      {origin: &HarnessOrigin{Kind: HarnessOriginPerson}},
		"a person after a schedule":     {origin: &HarnessOrigin{Kind: HarnessOriginPerson}, standing: true},
		"the agent's own run":           {origin: &HarnessOrigin{Kind: HarnessOriginRun, AgentId: &agent.id}},
		"the agent's own scheduled run": {origin: &HarnessOrigin{Kind: HarnessOriginRun, AgentId: &agent.id}, standing: true, background: true},
		"another agent":                 {origin: &HarnessOrigin{Kind: HarnessOriginRun, AgentId: &other}, background: true},
		"an agent at a person's work":   {origin: &HarnessOrigin{Kind: HarnessOriginRun, AgentId: &other, work: &harnessWork{}}},
		"an agent at a schedule's work": {origin: &HarnessOrigin{Kind: HarnessOriginRun, AgentId: &other, work: &harnessWork{background: true}}, background: true},
	} {
		agent.background = test.standing
		if agent.startsBackgroundWithLock(test.origin) != test.background {
			t.Errorf("%s", name)
		}
	}
}
