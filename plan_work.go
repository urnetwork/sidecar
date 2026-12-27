//go:build !ios_extension && !sidecar_http

// Whose work a call on a person's plan is for (DESIGN-COMPUTE §30.7). The companies let one person use their plan in
// their own work alone, and let an app use it with nobody there only once the person agreed:
//
//	guest       another member who was given one agent to prompt, or asks an agent shared with a Team
//	            (harness_guest_budget.go): refused, also where the person works in the same run
//	background  work that began with no person: a schedule's run, a text of another program, and all it starts. Refused
//	            until the person allowed it for the plan on this device (PlanLogin.Background)
//	else        the person's own, as they typed it, and what an agent goes on to do for it
//
// The agent that makes a call states it (harnessAgent.bindRun); a call that states nothing is refused, other than one of
// the gateway's own grant (gateway_plan.go). A schedule approved by another member never runs on this device
// (program_schedule_approval.go), and a rented or cloud computer holds no login at all (plan_device_store.go).

package sidecar

// See the file header.
type planWork struct {
	guest      bool
	background bool
}

// Why a call is refused where only the person's consent is missing (InferError.Reason).
const planBackgroundReason = "plan_background"

// Holds a call to login to the file header; nil where it may go.
func (self *planWork) check(call *InferCall, login *PlanLogin) error {
	if self == nil {
		return nil
	}
	if self.guest {
		return inferRefused(call, InferRefusedRuleSource, "a plan works for its own person alone, and this session works for somebody else")
	}
	if self.background && !login.Background {
		refused := newInferError(InferErrorPlanNotAllowed, "nobody started this work, and the plan isn't allowed for that: allow it in Plans")
		refused.Reason = planBackgroundReason
		return refused
	}
	return nil
}

// Binds request to the agent's run, and says whose work it is.
func (self *harnessAgent) bindRun(request *InferRequest) {
	self.run.bindInferRequest(request)
	work := self.currentWork()
	request.planWork.guest = len(work.guests) != 0
	request.planWork.background = request.planWork.background || work.background
}

// The member of a journaled text that says nobody started the work it is for, so that a reopened run still knows.
const harnessBackgroundMember = "sidecarBackground"

// Whether a text from origin that starts a run starts work of nobody's. One of the agent's own run that says nothing of
// its work goes on with what the agent worked on. Call it with stateLock held.
func (self *harnessAgent) startsBackgroundWithLock(origin *HarnessOrigin) bool {
	switch {
	case origin.work != nil:
		return origin.work.background
	case origin.Kind == HarnessOriginRun && origin.AgentId != nil && *origin.AgentId == self.id:
		return self.background
	}
	return origin.Kind != HarnessOriginPerson
}
