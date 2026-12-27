//go:build !ios_extension && !sidecar_http

// The disclosure check. Where the signed policy carries the tiers' page (§59.4, D-PMT-3), its acceptance, models:tiers,
// is the one permission before any call off this device, a TEE model's included. The person's, the sponsor's or the
// network's covers it as below, it is asked for as below, and no provider's own text asks at a call. A plan's or a key's
// text was accepted as the person connected it, at whatever version, and a call holds only to that. A schedule's approval
// still names each recipient, and stands in for no page. A run nobody watches is refused here too: the Harness then
// waits for the person (askDisclosure).
//
// With a policy from before the page, each provider's text asks (§6.4, §2.8; CO-34, D-INFER-6, R-INFER-8): before any call to a model labeled
// none, the router reads the acknowledgments that cover the caller, the person's compute.disclosures on their own
// devices, an enclave's sponsor's, or on a tagged or cloud sidecar the network's (CO-41), which CTRUST's source decides,
// and the call passes only where they cover its provider's disclosure, inference:<provider>, at the newest verified
// policy's current version, or at the previous version while the current one's grace runs (§2.8's new version: grace
// days from the instant the version took effect, compute-plan-disclosure-grace-start; a grace of 0 refuses at once).
//
// Scheduled inference uses the exact standing disclosure for this occurrence (§29.10), with no grace, ordinary
// acknowledgment or prompt. A scheduled plan must still satisfy the separate personal acknowledgment below.
//
// Otherwise, where a person is attached to the run, the router asks them through the run (§7.6's disclosure request,
// naming the id and version alone) and waits: their acknowledgment must then have landed in the acknowledgments the
// source reads, since the router takes no answer on its word, and "Not now" fails the call disclosure_required with
// reason declined, which the Harness answers with §7.4's choice of another model or local. Any other caller gets
// disclosure_required, reason unacknowledged, naming the id and version and the fix, before the broker is asked or a
// byte leaves the device: a child agent, a run its inbox woke, an enclave's agent with no session attached, an MCP or a
// gateway call, ur without a terminal. A gateway call never asks: a harness behind the gateway has no one to show the
// request to.
//
// A plan's model (§30.7) waits on its plan's disclosure, plan:<id> (§30.13), the same way, but only its person's own
// acknowledgments cover it, an agents' enclave's sponsor's among them (§30.12): no network acknowledgment stands for a
// plan, since no tagged or cloud sidecar holds one, so there the call is refused disclosure_required and no one is asked.
//
// A person's own provider key (DESIGN-THIRD-PASS §56.9) waits on key:<provider> exactly as a plan's model does. Its text is
// this build's or a newer one of the policy's, so it is asked with no policy too.
//
// The text of the disclosure is never here: CTRUST renders it from the signed policy by its id (D-ATTEST-7). A policy
// that carries no disclosure for the provider refuses its models, since no one could acknowledge it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The length of one of a disclosure's grace days: a unit, not a tunable.
const inferDisclosureGraceDay = 24 * time.Hour

// The context key of a check that must not ask: a listing's, such as models_list's (INFER-M11-09).
type inferCheckNoAskKey struct{}

// ctx for a check that lists rather than calls: a none model waiting for its disclosure answers disclosure_required at
// once, asking no person even where one is attached to the run, so a listing never raises a dialog.
func inferCheckWithoutAsking(ctx context.Context) context.Context {
	return context.WithValue(ctx, inferCheckNoAskKey{}, true)
}

// Whether ctx's check may ask the person attached to its run.
func inferCheckMayAsk(ctx context.Context) bool {
	noAsk, _ := ctx.Value(inferCheckNoAskKey{}).(bool)
	return !noAsk
}

// One read of the acknowledgments that cover the caller.
type inferAcknowledgmentsRead func(ctx context.Context) (*InferAcknowledgmentSet, error)

// The two ways the acknowledgments are read: those last read, nil where the source keeps none, and those read now.
type inferAcknowledgmentsReads struct {
	kept, current inferAcknowledgmentsRead
}

// The context key of a list's inferAcknowledgmentsReads.
type inferAcknowledgmentsReadsKey struct{}

// self, whose first answer stands for every later one. A list checks its rows in turn, so it takes no lock.
func (self inferAcknowledgmentsRead) once() inferAcknowledgmentsRead {
	answered := false
	var set *InferAcknowledgmentSet
	var err error
	return func(ctx context.Context) (*InferAcknowledgmentSet, error) {
		if !answered {
			set, err = self(ctx)
			answered = true
		}
		return set, err
	}
}

// How ctx's checks read the acknowledgments: a list's its own way, any other the source's.
func (self *inferSourceChecker) acknowledgmentsReads(ctx context.Context) *inferAcknowledgmentsReads {
	if reads, _ := ctx.Value(inferAcknowledgmentsReadsKey{}).(*inferAcknowledgmentsReads); reads != nil {
		return reads
	}
	reads := &inferAcknowledgmentsReads{current: self.sources.Acknowledgments.Covering}
	if acks, keeps := self.sources.Acknowledgments.(inferAcknowledgmentsKept); keeps {
		reads.kept = acks.CoveringKept
	}
	return reads
}

// ctx for the checks of one list's plan rows: they ask no one, and read the acknowledgments once each way for the whole
// list, since a read may be a store's and every row of a plan waits on the same disclosure.
func (self *inferSourceChecker) checkOfList(ctx context.Context) context.Context {
	ctx = inferCheckWithoutAsking(ctx)
	if self.sources == nil || self.sources.Acknowledgments == nil {
		return ctx
	}
	reads := self.acknowledgmentsReads(ctx)
	listed := &inferAcknowledgmentsReads{current: reads.current.once()}
	if reads.kept != nil {
		listed.kept = reads.kept.once()
	}
	return context.WithValue(ctx, inferAcknowledgmentsReadsKey{}, listed)
}

// Whether the acknowledged version covers disclosure at now: its current version or a later one, or the previous one
// while the current version's grace runs.
func inferDisclosureCovered(acknowledged uint32, disclosure *ComputePolicyDisclosure, now time.Time) bool {
	switch {
	case disclosure.Version <= acknowledged:
		return true
	case acknowledged == 0 || acknowledged+1 != disclosure.Version || disclosure.GraceDays == 0:
		return false
	}
	graceEnd := time.UnixMilli(disclosure.SinceMs).Add(time.Duration(disclosure.GraceDays) * inferDisclosureGraceDay)
	return now.Before(graceEnd)
}

// Whether the acknowledgments that cover the caller cover disclosure now, and whose they are. A plan's disclosure is
// covered by its person's own alone, never by the network's, and so is a key's. Those last read may cover it while the
// store is away; only those read now say that nothing does.
func (self *inferSourceChecker) disclosureCovered(ctx context.Context, disclosure *ComputePolicyDisclosure) (bool, InferAcknowledgmentScope, error) {
	reads := self.acknowledgmentsReads(ctx)
	if reads.kept != nil {
		if covered, scope, err := self.disclosureCoveredBy(ctx, disclosure, reads.kept); err == nil && covered {
			return true, scope, nil
		}
	}
	return self.disclosureCoveredBy(ctx, disclosure, reads.current)
}

// disclosureCovered over one read of the acknowledgments.
func (self *inferSourceChecker) disclosureCoveredBy(ctx context.Context, disclosure *ComputePolicyDisclosure,
	covering inferAcknowledgmentsRead) (bool, InferAcknowledgmentScope, error) {
	set, err := covering(ctx)
	if err != nil {
		return false, "", err
	}
	if set == nil {
		return false, "", errors.New("no acknowledgments")
	}
	if computeDisclosurePersonal(disclosure.Id) && !inferAcknowledgmentPersonal(set.Scope) {
		return false, set.Scope, nil
	}
	return inferDisclosureCovered(set.Versions[disclosure.Id], disclosure, self.sources.Policy.Now()), set.Scope, nil
}

// Whether scope's acknowledgments are a person's own: their own devices', or the sponsor's an agents' enclave reads.
func inferAcknowledgmentPersonal(scope InferAcknowledgmentScope) bool {
	return scope == InferAcknowledgmentPerson || scope == InferAcknowledgmentSponsor
}

// disclosure_required for call's disclosure, saying who may acknowledge it and how (§2.8's refusal row).
func inferDisclosureRequired(call *InferCall, disclosure *ComputePolicyDisclosure, scope InferAcknowledgmentScope, reason string) *InferError {
	fix := fmt.Sprintf("acknowledge %s in the app's settings, or with ur disclosures ack %s", disclosure.Id, disclosure.Id)
	switch {
	case computeDisclosurePersonal(disclosure.Id) && !inferAcknowledgmentPersonal(scope):
		whose := "a plan's models run"
		if providerKeyDisclosureId(disclosure.Id) {
			whose = "a person's own key works"
		}
		fix = fmt.Sprintf("%s only on its person's own devices, where the person acknowledges %s; no network acknowledgment stands for it", whose, disclosure.Id)
	case scope == InferAcknowledgmentNetwork:
		fix = fmt.Sprintf("an Owner or Admin acknowledges %s for the network, in its settings or with ur disclosures ack %s --network", disclosure.Id, disclosure.Id)
	case scope == InferAcknowledgmentSponsor:
		fix = fmt.Sprintf("the enclave's sponsor acknowledges %s on one of their devices", disclosure.Id)
	}
	message := fmt.Sprintf("%s's provider runs outside any TEE, and its disclosure %s version %d is not acknowledged: %s", call.Name, disclosure.Id, disclosure.Version, fix)
	if disclosure.Id == ComputeDisclosureIdModelTiers {
		message = fmt.Sprintf("%s runs outside this device, and the page on who can read your work, %s version %d, is not accepted yet: %s", call.Name, disclosure.Id, disclosure.Version, fix)
	}
	if reason == InferDisclosureReasonDeclined {
		message = fmt.Sprintf("the disclosure %s version %d was not acknowledged (Not now)", disclosure.Id, disclosure.Version)
	}
	return &InferError{
		Code:              InferErrorDisclosureRequired,
		Model:             call.Name,
		Reason:            reason,
		Message:           message,
		DisclosureId:      disclosure.Id,
		DisclosureVersion: disclosure.Version,
	}
}

// What a remote call waits for under policy: the tiers' page, or without one a none model's provider's own text.
func (self *inferSourceChecker) checkDisclosure(ctx context.Context, call *InferCall, policy *ComputePolicy) error {
	id := call.Entry.DisclosureId()
	if policy.tiersPage() == nil {
		if call.Entry.Label.Tee() {
			return nil
		}
		return self.checkDisclosureOf(ctx, call, policy, id)
	}
	if !call.Entry.Label.Tee() {
		disclosure := computeDisclosureEntryOf(policy, id)
		if disclosure == nil {
			return inferRefused(call, InferRefusedRuleDisclosure, "the policy carries no disclosure %s, which says who reads the model's work", id)
		}
		if run, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun); run != nil && !run.coversInference(ctx, call, disclosure, true) {
			return inferDisclosureRequired(call, disclosure, InferAcknowledgmentPerson, InferDisclosureReasonUnacknowledged)
		}
		if computeDisclosurePersonal(id) {
			if err := self.checkConnected(ctx, call, disclosure); err != nil {
				return err
			}
		}
	}
	return self.checkDisclosureOf(ctx, call, policy, ComputeDisclosureIdModelTiers)
}

// Whether the person accepted the text of their plan or key as they connected it. That is the sign-in's question, so a
// call never asks it, and a later version of the text shows on the page instead.
func (self *inferSourceChecker) checkConnected(ctx context.Context, call *InferCall, disclosure *ComputePolicyDisclosure) error {
	set, err := self.sources.Acknowledgments.Covering(ctx)
	if err != nil || set == nil {
		return inferRefused(call, InferRefusedRuleSource, "the disclosure acknowledgments do not read")
	}
	if !inferAcknowledgmentPersonal(set.Scope) || set.Versions[disclosure.Id] == 0 {
		return inferDisclosureRequired(call, disclosure, set.Scope, InferDisclosureReasonUnacknowledged)
	}
	return nil
}

// call's check of the disclosure id, over policy's text for it: the provider's, a plan's model's plan:<id>, or a key's
// key:<provider>, for which policy may be nil.
func (self *inferSourceChecker) checkDisclosureOf(ctx context.Context, call *InferCall, policy *ComputePolicy, id string) error {
	disclosure := computeDisclosureEntryOf(policy, id)
	if disclosure == nil {
		return inferRefused(call, InferRefusedRuleDisclosure, "the policy carries no disclosure %s, which a model labeled none waits for", id)
	}
	if run, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun); run != nil {
		// A plan or a key needs both the exact scheduled terms and the person's
		// acknowledgment. Only the latter has ordinary grace (QD-2169). The page needs
		// its acceptance alone: checkDisclosure held the call to the terms.
		if id != ComputeDisclosureIdModelTiers {
			if !run.coversInference(ctx, call, disclosure, false) {
				return inferDisclosureRequired(call, disclosure, InferAcknowledgmentPerson, InferDisclosureReasonUnacknowledged)
			}
			if !computeDisclosurePersonal(id) {
				return nil
			}
		}
		ctx = inferCheckWithoutAsking(ctx)
	}
	covered, scope, err := self.disclosureCovered(ctx, disclosure)
	if err != nil {
		return inferRefused(call, InferRefusedRuleSource, "the disclosure acknowledgments do not read: %s", err)
	}
	if covered {
		return nil
	}
	request := call.Request
	asker := self.sources.Asker
	// a plan's or a key's disclosure is asked of its own person alone, so a sidecar under the network's acknowledgments asks no one
	personal := !computeDisclosurePersonal(disclosure.Id) || inferAcknowledgmentPersonal(scope)
	if request == nil || request.Binding != nil || request.RunId == nil || asker == nil || !inferCheckMayAsk(ctx) ||
		!personal || !asker.Attached(*request.RunId) {
		return inferDisclosureRequired(call, disclosure, scope, InferDisclosureReasonUnacknowledged)
	}
	testHookBarrier("infer.disclosure.ask.before", disclosure.Id)
	acknowledged, err := asker.Ask(ctx, &InferDisclosureAsk{
		RunId:             *request.RunId,
		AgentId:           request.AgentId,
		DisclosureId:      disclosure.Id,
		DisclosureVersion: disclosure.Version,
	})
	switch {
	case ctx.Err() != nil:
		return &InferError{Code: InferErrorCanceled, Model: call.Name, Message: "the call's context ended while its disclosure was asked"}
	case err != nil:
		return inferDisclosureRequired(call, disclosure, scope, InferDisclosureReasonUnacknowledged)
	case !acknowledged:
		return inferDisclosureRequired(call, disclosure, scope, InferDisclosureReasonDeclined)
	}
	// the answer's word is not taken: the acknowledgment must have landed
	covered, scope, err = self.disclosureCovered(ctx, disclosure)
	if err != nil {
		return inferRefused(call, InferRefusedRuleSource, "the disclosure acknowledgments do not read: %s", err)
	}
	if !covered {
		return inferDisclosureRequired(call, disclosure, scope, InferDisclosureReasonUnacknowledged)
	}
	return nil
}
