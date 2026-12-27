//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
)

var (
	// The approval mode must be reviewed again for the current actor or vault version.
	ErrSafetyApprovalSettingsChanged = errors.New("the automatic approval settings changed since you looked at them: look again, then choose")
	// The original vault committed the edit before the reviewing scope ended.
	ErrSafetyApprovalSettingsCommitted = errors.New("automatic approval settings were saved before the review ended")
	// A submitted edit's answer was lost. Read the original scope again to reconcile it.
	ErrSafetyApprovalSettingsUnconfirmed = errors.New("the submitted automatic approval settings could not be confirmed")
)

// Binds a proposed approval mode to the native owner and the reviewed vault version.
type SafetyApprovalSettingsReview struct {
	owner        *Sidecar
	source       safetyApprovalSource
	scope        safetyApprovalScope
	store        *MemberHarnessConfig
	place        *memberHarnessConfigPlace
	predecessor  safetyApprovalConfigVersion
	preference   string
	target       string
	policy       *safetyApprovalPolicyReview
	locale       string
	acknowledged bool
}

// Carries the stored preference, proposed mode and any signed disclosure for confirmation.
type SafetyApprovalSettingsReviewView struct {
	SafetyApprovalSettings
	TargetMode string                 `json:"target_mode"`
	Disclosure *ComputeDisclosureView `json:"disclosure,omitempty"`
}

// Returns the stored preference and, for Auto, the exact signed disclosure selected for the review.
func (self *SafetyApprovalSettingsReview) View() SafetyApprovalSettingsReviewView {
	view := SafetyApprovalSettingsReviewView{
		SafetyApprovalSettings: SafetyApprovalSettings{Preference: self.preference, Acknowledged: self.acknowledged},
		TargetMode:             self.target,
	}
	if self.policy != nil {
		view.Disclosure = NewComputeDisclosureView(self.policy.disclosure, self.locale)
		view.DisclosureVersion = view.Disclosure.Version
		view.Disclosure.Scope = ComputeDisclosureScopePerson
		if self.acknowledged {
			view.Disclosure.Acknowledged = view.DisclosureVersion
			view.Disclosure.Covered = true
		}
	}
	return view
}

// Reads the expected member's native vault for a proposed mode change.
// Auto includes the current signed disclosure. Ask can be reviewed independently of the compute policy.
func (self *Sidecar) ReviewSafetyApprovalSettings(ctx context.Context, expectedNetworkId, expectedMemberId Id, mode, locale string) (*SafetyApprovalSettingsReview, error) {
	return self.reviewSafetyApprovalSettingsFrom(ctx, self.replicaSafetyApprovalSource(), expectedNetworkId, expectedMemberId, mode, locale)
}

// ReviewSafetyApprovalSettings over source: an app's own member replica, or what ur daemon's own review names.
func (self *Sidecar) reviewSafetyApprovalSettingsFrom(ctx context.Context, source safetyApprovalSource, expectedNetworkId, expectedMemberId Id,
	mode, locale string) (*SafetyApprovalSettingsReview, error) {
	if expectedNetworkId == (Id{}) || expectedMemberId == (Id{}) || (mode != safetyApprovalModeAsk && mode != safetyApprovalModeAuto) {
		return nil, fmt.Errorf("%w: network and member IDs and an ask or auto mode are required", ErrHarnessConfigEdit)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scope, err := source.take()
	if err != nil {
		return nil, err
	}
	if scope.identity.NetworkId != expectedNetworkId {
		return nil, ErrSafetyApprovalSettingsChanged
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	place, _, err := store.place()
	if err != nil {
		return nil, err
	}
	if !scope.owns(place) {
		return nil, ErrHarnessConfigUnavailable
	}
	if place.memberId != expectedMemberId {
		return nil, ErrSafetyApprovalSettingsChanged
	}
	if !place.authority.ApprovalCapable(place.sidecarId) {
		return nil, fmt.Errorf("%w: this device is not approval-capable", ErrHarnessConfigRefused)
	}

	readCtx, cancel := self.safetyApprovalOperationContext(ctx, scope)
	defer cancel()
	review := &SafetyApprovalSettingsReview{owner: self, source: source, scope: scope, store: store, place: place, target: mode}
	if err := self.CheckSafetyApprovalSettingsReviewCurrent(readCtx, review); err != nil {
		return nil, err
	}
	if mode == safetyApprovalModeAuto {
		review.policy, err = self.safetyApprovalPolicyReview()
		if err != nil {
			return nil, err
		}
		review.locale = review.policy.disclosure.Text(locale).Locale
	}

	config, readErr := store.readAt(readCtx, place)
	if readErr == nil {
		readErr = review.recordConfig(config)
	}
	if err := self.CheckSafetyApprovalSettingsReviewCurrent(readCtx, review); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	return review, nil
}

// Checks the native scope and signed Auto policy before the review is published.
// The conditional write checks the vault predecessor again when the person confirms.
func (self *Sidecar) CheckSafetyApprovalSettingsReviewCurrent(ctx context.Context, review *SafetyApprovalSettingsReview) error {
	if review == nil || review.owner != self {
		return ErrSafetyApprovalSettingsChanged
	}
	if review.source.observe != nil {
		if err := review.source.observe(review.scope); err != nil {
			return err
		}
	}
	return self.withSafetyApprovalWriteBinding(ctx, review.scope, review.source.check, review.withCurrentPolicy, nil)
}

// Where a review takes its scope from and how it checks it.
type safetyApprovalSource struct {
	take    func() (safetyApprovalScope, error)
	observe func(safetyApprovalScope) error
	check   func(safetyApprovalScope) error
}

// An app's own member replica, refused where this Sidecar runs none.
func (self *Sidecar) replicaSafetyApprovalSource() safetyApprovalSource {
	return safetyApprovalSource{take: self.safetyApprovalScope, check: self.checkSafetyApprovalScope}
}

// Records the preference and disclosure acknowledgment of one authorized vault read.
func (self *SafetyApprovalSettingsReview) recordConfig(config *MemberHarnessConfigRead) error {
	if config.Source == MemberHarnessConfigSourceUnreadable || config.Gap != "" {
		return ErrHarnessConfigUnreadable
	}
	preference, err := safetyApprovalMode(config)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessConfigUnreadable, err)
	}
	self.predecessor = safetyApprovalVersionOf(config)
	self.preference = preference
	self.acknowledged = self.policy != nil && safetyApprovalAcknowledged(config, self.policy.disclosure.Version())
	return nil
}

// Applies the reviewed mode to its original actor's vault, in a browser Auto together with the acknowledgment of the
// reviewed disclosure and the passkey's proof of both. It reports whether
// the write committed, including when the scope expired before publication. withOwner may guard a local signature
// or, when given nil, verify the opening SDK sign-in and owner without doing any network work.
func (self *Sidecar) SetSafetyApprovalSettingsIfCurrent(ctx context.Context, args *MemberHarnessConfigUpdateArgs, review *SafetyApprovalSettingsReview, withOwner func(func() error) error) (bool, error) {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return false, err
	}
	if review == nil || review.owner != self {
		return false, ErrSafetyApprovalSettingsChanged
	}
	// a choice made before this one lands first, and what it wrote is not what the person reviewed
	endTurn, err := self.approvalsModeTurn(ctx)
	if err != nil {
		return false, err
	}
	defer endTurn()
	withReview := review.withCurrentPolicy
	if withOwner != nil {
		withReview = func(use func() error) error {
			return review.withCurrentPolicy(func() error { return withOwner(use) })
		}
	}
	changeMode := safetyApprovalModeChange(review.target, review.store.turnsApprovalsOn)
	turnsOnInBrowser := review.policy != nil && !review.store.turnsApprovalsOn
	if turnsOnInBrowser {
		changeMode = safetyApprovalTurnOnChange(review.policy.disclosure.Version())
	}
	return self.updateSafetyApprovalSettingsAt(ctx, review.scope, review.store, review.place, review.source.observe,
		review.source.check, withReview, review.target,
		func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
			// The CAS holds this read's path head, even when an ignored version stands above the authorized file.
			if review.predecessor != safetyApprovalVersionOf(config) {
				return nil, ErrSafetyApprovalSettingsChanged
			}
			if review.policy != nil && !turnsOnInBrowser && !safetyApprovalAcknowledged(config, review.policy.disclosure.Version()) {
				return nil, fmt.Errorf("%w: %s", ErrDisclosureRequired, safetyApprovalDisclosureId)
			}
			return changeMode(config)
		})
}

// Checks the signed Auto policy before a local review step. Ask does not have a policy dependency.
func (self *SafetyApprovalSettingsReview) withCurrentPolicy(use func() error) error {
	if self.policy != nil {
		if err := self.policy.checkCurrent(); err != nil {
			return err
		}
	}
	if use != nil {
		return use()
	}
	return nil
}

// The path CAS head and the exact authorized configuration read beneath it.
type safetyApprovalConfigVersion struct {
	base    uint64
	version uint64
	writer  Id
	source  MemberHarnessConfigSource
	digest  [sha256.Size]byte
}

// Captures the vault path head and the authorized configuration's version, writer, source and digest.
func safetyApprovalVersionOf(config *MemberHarnessConfigRead) safetyApprovalConfigVersion {
	return safetyApprovalConfigVersion{
		base: config.base, version: config.Version, writer: config.WriterSidecarId,
		source: config.Source, digest: sha256.Sum256(config.data),
	}
}

// The verified policy and its exact disclosure, retained for an Auto review.
type safetyApprovalPolicyReview struct {
	gate       *ComputePolicyGate
	policy     *ComputePolicy
	disclosure *ComputeDisclosure
}

// Captures the current verified policy and its Auto disclosure when the disclosure asks for acknowledgment.
func (self *Sidecar) safetyApprovalPolicyReview() (*safetyApprovalPolicyReview, error) {
	registry, err := self.ComputeDisclosureRegistry()
	if err != nil {
		return nil, err
	}
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	snapshot, err := registry.current()
	if err != nil {
		return nil, err
	}
	disclosure, err := snapshot.disclosure(safetyApprovalDisclosureId)
	if err != nil {
		return nil, err
	}
	if !disclosure.Asks {
		return nil, ErrComputeDisclosurePolicyUnavailable
	}
	review := &safetyApprovalPolicyReview{gate: gate, policy: snapshot.policy, disclosure: disclosure}
	if err := review.checkCurrent(); err != nil {
		return nil, err
	}
	return review, nil
}

// Checks the in-memory policy while the enrollment lock may be held. The registry has already loaded the policy.
func (self *safetyApprovalPolicyReview) checkCurrent() error {
	store := self.gate.store
	now := store.clock.Now()
	state := store.snapshot()
	if state.newest != self.policy || state.highestSeen != self.policy.Version {
		return ErrDisclosureChanged
	}
	if now.Before(state.clockFloor) {
		now = state.clockFloor
	}
	if !now.Before(self.gate.policyNotAfter(self.policy, state.acceptedMs)) {
		return ErrComputePolicyNotCurrent
	}
	return nil
}
