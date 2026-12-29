//go:build !ios_extension && !sidecar_http

// A plan's disclosure before its connection and its calls (DESIGN-COMPUTE §30.5's act, §30.7's router, §30.13 and
// §2.8; R-PLAN-3, PLAN-M12-02): plan:<id>, the disclosure each plan definition names (§30.4's text row), which the
// registry renders from the newest verified policy alone (disclosure_registry.go's plan family).
//
//	asks     before connecting: the person reads the whole text and acknowledges it by their own act alone
//	         (ComputeDisclosureAcks.Ack refuses any other origin), and a new version asks again under §2.8's grace: the
//	         previous version's acknowledgment covers until the instant the new one took effect plus its grace days
//	whose    the person's own acknowledgments alone. No network acknowledgment stands for a plan, since no tagged or
//	         cloud sidecar ever holds one (§30.6): on such a sidecar every check refuses, asks no one, and says why
//	connect  RequireConnect answers nil once the person's acknowledgment covers the current version now; else
//	         disclosure_required, naming the summary in the person's locale and the fix, which the connect screen and
//	         `ur plan connect` answer by showing the whole text first. Sign-in itself is PLAN-M12-05 to -07's
//	calls    the router's disclosure check reads the same id for a plan's model and holds it to the person's scope
//	         (infer_check_disclosure.go), so a call made after a new version waits too
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Why a plan's disclosure cannot be acknowledged on this sidecar: it reads no person's acknowledgments, and no network
// acknowledgment stands for a plan. errors.Is with it through a DisclosureRequiredError.
var ErrPlanDisclosureNotPersonal = errors.New("a plan is used only on its person's own devices, and no network acknowledgment stands for its disclosure")

// plan:<id>, the disclosure the plan definition of planId names (§30.4, §30.13).
func PlanDisclosureId(planId string) string {
	return string(ComputeDisclosureFamilyPlan) + ":" + planId
}

// Whether only its person's own acknowledgment covers id: a plan's disclosure, plan:<id>, their own key's,
// key:<provider>, or their yes to that key's use in one session (limited_use_yes.go).
func computeDisclosurePersonal(id string) bool {
	family, _, found := strings.Cut(id, ":")
	switch ComputeDisclosureFamily(family) {
	case ComputeDisclosureFamilyPlan, ComputeDisclosureFamilyKey, ComputeDisclosureFamilyLimitedUse:
		return found
	}
	return false
}

// The check a plan's connection and its calls wait on. See the file header.
type PlanDisclosureCheck struct {
	check *ComputeDisclosureCheck
	// where RequireConnect writes why a connection waits or is refused (plan_support.go)
	supportLog SupportLogWriter
}

// A plan check over the device's disclosure check (disclosure_check.go). It writes no support log: the Sidecar's own
// check does (Sidecar.PlanDisclosureCheck).
func NewPlanDisclosureCheck(check *ComputeDisclosureCheck) (*PlanDisclosureCheck, error) {
	return newPlanDisclosureCheck(check, nil)
}

// A plan check whose connections write to supportLog, which may be nil.
func newPlanDisclosureCheck(check *ComputeDisclosureCheck, supportLog SupportLogWriter) (*PlanDisclosureCheck, error) {
	if check == nil {
		return nil, errors.New("plan disclosure check: a disclosure check")
	}
	return &PlanDisclosureCheck{check: check, supportLog: SupportLogOrNone(supportLog)}, nil
}

// The verdict for connecting or calling the plan planId now: its disclosure's current version, whether the person's own
// acknowledgment covers it, through the previous version's grace included, and whether a person attached to the
// caller's run may be asked. On a sidecar that reads no person's acknowledgments nothing covers it and no one is asked,
// whatever the network's state names. An id outside the plan family is refused as ErrComputeDisclosureIdInvalid; a
// policy with nothing to acknowledge, as a DisclosureRequiredError with its reason.
func (self *PlanDisclosureCheck) Check(ctx context.Context, planId string) (*ComputeDisclosureVerdict, error) {
	verdict, _, err := self.verdict(ctx, planId)
	return verdict, err
}

// Check, with the class of a refusal for the support log.
func (self *PlanDisclosureCheck) verdict(ctx context.Context, planId string) (*ComputeDisclosureVerdict, SupportLogPlanDisclosureRefusal, error) {
	verdict, err := self.check.Check(ctx, PlanDisclosureId(planId))
	if err != nil {
		return nil, planDisclosureSupportRefusal(err), err
	}
	if !verdict.Asks {
		// the registry has every plan ask (computeDisclosureAsks); one that did not would pass unseen, so refuse it
		return nil, SupportLogPlanDisclosureRefusalAsksNothing, &DisclosureRequiredError{Id: verdict.Id, Version: verdict.Version, Scope: verdict.Scope,
			cause: fmt.Errorf("%w: it asks nothing", ErrComputeDisclosureRefused)}
	}
	if verdict.Scope != ComputeDisclosureScopePerson {
		verdict.Covered, verdict.InGrace, verdict.GraceEnd, verdict.Askable = false, false, time.Time{}, false
	}
	return verdict, 0, nil
}

// nil where the person's own acknowledgment covers connecting the plan planId now. Else disclosure_required: naming the
// current version, the summary in locale and the fix, which the connect screen and `ur plan connect` answer by showing
// the whole text for the person's acknowledgment, or, on a sidecar that reads no person's acknowledgments, wrapping
// ErrPlanDisclosureNotPersonal, since none can be given there. Each outcome but a plain cover writes its code: waiting
// on the person, connecting under the previous version's grace, or refused by its class.
func (self *PlanDisclosureCheck) RequireConnect(ctx context.Context, planId string, locale string) error {
	plan := planSupportLogPlan(planId)
	verdict, refusal, err := self.verdict(ctx, planId)
	if err != nil {
		self.supportLog.Event(SupportLogCodePlansDisclosureRefused, SupportLogFieldPlan(plan), SupportLogFieldPlanDisclosureRefusal(refusal))
		return err
	}
	if verdict.Covered {
		if verdict.InGrace {
			self.supportLog.Event(SupportLogCodePlansDisclosureInGrace, SupportLogFieldPlan(plan))
		}
		return nil
	}
	summary, _ := self.check.registry.Line(verdict.Id, locale)
	if verdict.Scope != ComputeDisclosureScopePerson {
		self.supportLog.Event(SupportLogCodePlansDisclosureRefused, SupportLogFieldPlan(plan),
			SupportLogFieldPlanDisclosureRefusal(SupportLogPlanDisclosureRefusalNotPersonal))
		return &DisclosureRequiredError{Id: verdict.Id, Version: verdict.Version, Summary: summary, Scope: verdict.Scope,
			cause: ErrPlanDisclosureNotPersonal}
	}
	self.supportLog.Event(SupportLogCodePlansDisclosureRequired, SupportLogFieldPlan(plan),
		SupportLogFieldPlanAcknowledgedBefore(verdict.Acknowledged != 0))
	return verdict.Required(summary)
}

// This Sidecar's plan disclosure check over its disclosure check, writing to its support log; or an error wrapping
// ErrComputeComponentUnavailable that says why there is none: with none, no plan connects and no plan's call goes
// ahead.
func (self *Sidecar) PlanDisclosureCheck() (*PlanDisclosureCheck, error) {
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return nil, err
	}
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err != nil {
		return nil, err
	}
	return newPlanDisclosureCheck(check, plans.supportLog)
}
