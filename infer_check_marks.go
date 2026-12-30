//go:build !ios_extension && !sidecar_http

// The limited_use check (DESIGN-COMPUTE §25.10, §6.4, IC-20): a run that read a connected service under a definition
// whose model rule is limited_use carries the mark for good, and its calls reach only local models and the remote
// models the signed policy's limited_use line lists, of any label, AP included, since at AP the provider's own code
// reads the request; any other answers service_model. A gateway call is checked against the union of the marks of
// every run its binding may name, the marks GW's binder unions, and a call without a handle against those of every
// run of its grant's live harness processes (§8.9). A call with neither a run nor a binding, such as ur infer at a
// terminal, carries no run's mark.
//
// A person's own provider key reaches such a run's words only where that line names its company and the person said yes
// for the run's session (limited_use_yes.go): disclosure_required, naming that yes, until they did. A gateway call asks
// no one and needs the yes of every session whose runs carry the mark. A scheduled program has nobody to ask, so its
// marked runs use no key; and a plan's model, an unlisted seller's and an address of the person's own answer
// service_model whatever the person says.
//
// Marks that do not read refuse the call, model_refused naming the marks, so an unreadable mark never lets a marked
// run's words out.

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// A run's mark that limits which models it reaches (§25.10), as the run store keeps it.
const inferMarkLimitedUse = "limited_use"

// The marks a call carries: its binding's union, else its run's, else none.
func (self *inferSourceChecker) callMarks(ctx context.Context, request *InferRequest) ([]string, error) {
	switch {
	case request == nil || request.trial:
		// a tuning's run reads no service, so it carries no mark, and no store holds it
		return nil, nil
	case request.Binding != nil:
		return self.sources.Marks.BindingMarks(ctx, request.Binding)
	case request.RunId != nil:
		return self.sources.Marks.RunMarks(ctx, *request.RunId)
	}
	return nil, nil
}

// service_model where call carries limited_use, or a mark this build does not know (RunMarksLimitedUse), and policy's
// limited_use line does not list its model, or the company of its own key; a local model, which nothing leaves, is never
// refused here, and the checks never ask the marks of one. A key it passes on a marked call still waits for the person's
// yes (checkLimitedUseYes).
func (self *inferSourceChecker) checkMarks(ctx context.Context, call *InferCall, policy *ComputePolicy) error {
	marks, err := self.callMarks(ctx, call.Request)
	if err != nil {
		return inferRefused(call, InferRefusedRuleMarks, "the run's marks do not read: %s", err)
	}
	if call.Entry.Kind == InferCatalogKindTee {
		call.placement.private = call.Request != nil && call.Request.private || HarnessMarkOf(marks)&HarnessMarkPrivate != 0
	}
	call.limitedUse = RunMarksLimitedUse(marks, nil)
	switch {
	case !call.limitedUse, !call.Entry.Kind.personal() && policy.LimitedUse(call.Entry.Provider, call.Entry.Model):
		return nil
	case call.Entry.Kind == InferCatalogKindKey && call.Entry.Key != nil && harnessMarksKnown(marks) &&
		policy.LimitedUseKey(call.Entry.Key.Provider) && !inferScheduled(ctx):
		return nil
	}
	return inferLimitedUseRefused(call.Name)
}

// Whether ctx is a scheduled program's, whose calls ask no person anything.
func inferScheduled(ctx context.Context) bool {
	run, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	return run != nil
}

// The refusal of a model that may not have what the run read.
func inferLimitedUseRefused(model string) *InferError {
	return &InferError{Code: InferErrorServiceModel, Model: model, Message: limitedUseRefusedText}
}

// The sessions whose person must have said yes to call, which carries limited_use.
func (self *inferSourceChecker) limitedUseSessions(ctx context.Context, request *InferRequest) ([]Id, error) {
	switch {
	case request == nil:
	case request.Binding != nil:
		return self.sources.Marks.BindingLimitedSessions(ctx, request.Binding)
	case request.RunId != nil:
		session, err := self.sources.Marks.RunSession(ctx, *request.RunId)
		return []Id{session}, err
	}
	return nil, nil
}

// Nil where call, on a person's own key that checkMarks let pass, carries no limited_use, or where the person said yes to
// its company for every session it is of; else disclosure_required, naming the yes that is missing. Only the person's own
// acknowledgment is one, so a sidecar that reads none answers service_model. It asks no one itself: the Harness does,
// where the person is (askDisclosure).
func (self *inferSourceChecker) checkLimitedUseYes(ctx context.Context, call *InferCall, policy *ComputePolicy) error {
	if !call.limitedUse {
		return nil
	}
	sessions, err := self.limitedUseSessions(ctx, call.Request)
	if err != nil {
		return inferRefused(call, InferRefusedRuleMarks, "the run's session does not read: %s", err)
	}
	if len(sessions) == 0 || slices.Contains(sessions, Id{}) {
		return inferLimitedUseRefused(call.Name)
	}
	for _, session := range sessions {
		disclosure := computeDisclosureEntryOf(policy, limitedUseYesId(call.Entry.Key.Provider, session))
		if disclosure == nil {
			return inferLimitedUseRefused(call.Name)
		}
		covered, scope, err := self.disclosureCovered(ctx, disclosure)
		switch {
		case err != nil:
			return inferRefused(call, InferRefusedRuleSource, "the disclosure acknowledgments do not read: %s", err)
		case !inferAcknowledgmentPersonal(scope):
			return inferLimitedUseRefused(call.Name)
		case !covered:
			return &InferError{
				Code: InferErrorDisclosureRequired, Model: call.Name, Reason: InferDisclosureReasonUnacknowledged,
				DisclosureId: disclosure.Id, DisclosureVersion: disclosure.Version,
				Message: fmt.Sprintf("this session read a Google calendar, and %s may get that only once the person says yes, "+
					"in the app or with ur disclosures ack %s in a terminal of their own. A model on this device needs no yes", call.Name, disclosure.Id),
			}
		}
	}
	return nil
}
