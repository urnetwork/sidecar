//go:build !ios_extension && !sidecar_http

// The plans area's support-log codes (DESIGN-COMPUTE §28.7, QD-1644; support/registry/plans.yml) and the Sidecar's
// plans component, which holds what its plan sources and disclosure checks share:
//
//	read      plans.definitions_read with the count of plans listed on, or plans.definitions_refused with the class
//	          of the step that refused the line, once for each policy version the Sidecar's sources read: a new
//	          policy's line is a state change, and every later read of that version gives the same answer
//	connect   plans.disclosure_required while the person has yet to acknowledge the current version, whether they
//	          acknowledged an earlier one or none; plans.disclosure_in_grace when the previous version's grace covers
//	          it; plans.disclosure_refused with its class when no one can be asked (plan_disclosure.go)
//
// Typed fields alone: a plan by its id in §30.4's closed set, any other as other, a count bucket and the enumerated
// class of a refusal, never an id the caller named, a host, a client id, a text or an error string (I-13). A policy
// the gate does not hold current writes nothing here: that is the attest component's state.

package sidecar

import (
	"errors"
	"sync"
	"sync/atomic"
)

// The plans component's name among the Sidecar's compute components.
const planComponentName = "plans"

// The scoped sealer for personal plan records alone.
const planConnectionComponentName = "plan_connections"

// Registers the plans component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(planComponentName, newSidecarPlans, nil)
	registerComputeComponent(planConnectionComponentName, newPlanConnectionStore, (*ConnectionStore).close)
}

// The plans component on one Sidecar: its support log, the report its plan sources share, and its plan store, made
// at first use, since the connection store it reads may construct after this component.
type sidecarPlans struct {
	// A managed task link owns no plan credentials.
	google atomic.Pointer[googlePlanRegistration]
	// Active only for the full, enrolled ur.io Worker.
	page atomic.Pointer[PlanPageHost]
	// A native device that a test has stand in for that Worker: its calls leave as a page's do.
	standsForPage atomic.Bool
	// Per-network, short-lived second account decisions. Only a random
	// request id and a one-shot response channel live here, never a token.
	decisionLock sync.Mutex
	decisions    map[string]chan bool
	supportLog   SupportLogWriter
	report       *planDefinitionsReport
	// This Sidecar's plan limits. Nil takes the defaults.
	settings *PlanSettings

	storeLock sync.Mutex
	store     *PlanStore
	renewer   *PlanRenewer
	end       *PlanEnd
}

// The Sidecar's plan store (plan_store.go), made once over its connection store and plan definitions, with the
// Sidecar's own word on whether it is an enclave read at each use.
func (self *sidecarPlans) planStore(sidecar *Sidecar) (*PlanStore, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	if self.store != nil {
		return self.store, nil
	}
	connections, err := sidecarComputeComponent[ConnectionStore](sidecar, planConnectionComponentName)
	if err != nil {
		return nil, err
	}
	definitions, err := sidecar.PlanDefinitionSource()
	if err != nil {
		return nil, err
	}
	store, err := newPlanStore(&planStoreArgs{
		Connections: connections,
		Definitions: definitions,
		Settings:    sidecar.planSettings(),
		Enclave:     func() bool { return webSearchSidecarEnclave(sidecar) },
	})
	if err != nil {
		return nil, err
	}
	store.supportLog = self.supportLog
	self.store = store
	return store, nil
}

// The Sidecar's plans component, writing to its support log, or to none where it keeps none.
func newSidecarPlans(sidecar *Sidecar) (*sidecarPlans, error) {
	supportLog := SupportLogOrNone(sidecar.settings.SupportLog)
	return &sidecarPlans{supportLog: supportLog, report: newPlanDefinitionsReport(supportLog), settings: sidecar.planSettings()}, nil
}

// Writes the outcome of each policy version's plans line once. Safe for concurrent use; a nil report writes nothing.
type planDefinitionsReport struct {
	supportLog SupportLogWriter

	stateLock     sync.Mutex
	reported      bool
	policyVersion uint64
}

// A report writing to supportLog.
func newPlanDefinitionsReport(supportLog SupportLogWriter) *planDefinitionsReport {
	return &planDefinitionsReport{supportLog: SupportLogOrNone(supportLog)}
}

// Records the read of policyVersion's line: definitions where it read, else refusal, the class err was refused by.
// Only the first read of a version other than the last one reported writes.
func (self *planDefinitionsReport) read(policyVersion uint64, definitions *PlanDefinitions, refusal SupportLogPlanDefinitionsRefusal, err error) {
	if self == nil || !self.claim(policyVersion) {
		return
	}
	if err != nil {
		self.supportLog.Event(SupportLogCodePlansDefinitionsRefused, SupportLogFieldPlanDefinitionsRefusal(refusal))
		return
	}
	self.supportLog.Event(SupportLogCodePlansDefinitionsRead, SupportLogFieldCount(int64(len(definitions.definitions))))
}

// Whether policyVersion is one this report has yet to write, marking it written.
func (self *planDefinitionsReport) claim(policyVersion uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.reported && self.policyVersion == policyVersion {
		return false
	}
	self.reported, self.policyVersion = true, policyVersion
	return true
}

// planId as the support log tells it: §30.4's ids by name, anything else as other.
func planSupportLogPlan(planId string) SupportLogPlan {
	switch planId {
	case PlanIdChatGpt:
		return SupportLogPlanChatgpt
	case PlanIdGrok:
		return SupportLogPlanGrok
	}
	return SupportLogPlanOther
}

// The class of err, which the device's disclosure check answered for a plan's disclosure: its id, its policy, how
// the policy carries it, or else the person's acknowledgments, which did not read.
func planDisclosureSupportRefusal(err error) SupportLogPlanDisclosureRefusal {
	switch {
	case errors.Is(err, ErrComputeDisclosureIdInvalid):
		return SupportLogPlanDisclosureRefusalIdInvalid
	case errors.Is(err, ErrComputeDisclosurePolicyUnavailable):
		return SupportLogPlanDisclosureRefusalPolicyUnavailable
	case errors.Is(err, ErrComputeDisclosureNotCarried):
		return SupportLogPlanDisclosureRefusalNotCarried
	case errors.Is(err, ErrComputeDisclosureRefused):
		return SupportLogPlanDisclosureRefusalRefused
	}
	return SupportLogPlanDisclosureRefusalAcksUnreadable
}
