//go:build !ios_extension && !sidecar_http

// A sponsor's local review of an enclave's egress (§11.8). The typed review
// binds the selected mode and any resolved exit to one current incarnation.
// The gate retains its own separate kind 5 or kind 20 approval.
package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Current daemon input state and verified host identity. Only an exit choice
// resolves to a device or a tag. The member supplies neither an input flag
// nor an unverified routing destination.
type EnclaveEgressObservation struct {
	NetworkId     Id
	Target        EnclaveLifecycleTarget
	View          *protocol.EnclaveView
	Choice        string
	ExitSidecarId Id
	ExitTagId     Id
	InputKnown    bool
	TookTainted   bool
}

// A launch host with a device-local filer and verified current observations.
type EnclaveEgressHost interface {
	DeviceEgress() *EnclaveEgress
	ObserveEnclaveEgress(ctx context.Context, target EnclaveLifecycleTarget, choice string) (*EnclaveEgressObservation, error)
	// What target's running incarnation says of itself now. Never nil: one that doesn't answer has said nothing.
	AskEnclaveEgress(ctx context.Context, target EnclaveLifecycleTarget) *EnclaveEgressAnswer
}

// Display facts only. A kind 5 warning and a kind 20 decision cannot be
// substituted for one another.
type EnclaveEgressReview struct {
	Target         EnclaveLifecycleTarget `json:"target"`
	NetworkId      Id                     `json:"network_id"`
	MemberId       Id                     `json:"member_id"`
	DeviceId       Id                     `json:"device_id"`
	ConfigVersion  uint64                 `json:"config_version"`
	ConfigChain    string                 `json:"config_chain"`
	Version        uint64                 `json:"version"`
	Base           uint64                 `json:"base"`
	Name           string                 `json:"name"`
	Role           string                 `json:"role"`
	Provider       string                 `json:"provider"`
	Shape          string                 `json:"shape"`
	Label          string                 `json:"label,omitempty"`
	HourNanoUsd    int64                  `json:"hour_nano_usd"`
	Current        EnclaveEgressMode      `json:"current"`
	BridgeMode     EnclaveEgressMode      `json:"bridge_mode"`
	BridgeExit     string                 `json:"bridge_exit,omitempty"`
	Choice         string                 `json:"choice"`
	Mode           EnclaveEgressMode      `json:"mode"`
	ExitSidecarId  Id                     `json:"exit_sidecar_id"`
	ExitTagId      Id                     `json:"exit_tag_id"`
	RequireDefault bool                   `json:"require_default"`
	TookTainted    bool                   `json:"took_tainted"`
	Warning        string                 `json:"warning,omitempty"`
}

// Only installed on the sponsor's device with an existing bridge filer.
type EnclaveEgressChoices struct {
	launch    *EnclaveLauncher
	egress    *EnclaveEgress
	host      EnclaveEgressHost
	installed func() (*EnclaveLauncher, error)
	// Registers kind 5's lookup where no bridge's filer holds it, again after one that did has gone. Nil in a test.
	lookup func() func()
	// Waits for the person's answer to a change's request, Sidecar.awaitApproval outside a test.
	awaitApproval func(ctx context.Context, approvalId Id, ask func(ctx context.Context, approvalId Id, requestSha256 string) error) error
	// Takes back the request of a change that nobody waits for any more, nil where the device can't.
	withdraw func(approvalId Id) error
}

// Registers the lookups an egress choice's two acts need before device's gate reserves a use of either: kind 20's, and
// kind 5's where the device's bridge registered none, as an app that hosts no bridge. The answer removes both.
func registerEnclaveEgressLookups(device *Sidecar, egress *EnclaveEgress, filer *BridgeFiler) func() {
	removeDirect := egress.Register()
	removeChange := device.registerEffectLookup(SidecarActionEgressChange, filer.LookupEgress, true)
	return func() {
		if removeChange != nil {
			removeChange()
		}
		removeDirect()
	}
}

// Why a choice waits for the incarnation's word, and why direct waits for another choice first.
var (
	errEnclaveEgressNoReport   = fmt.Errorf("%w: the daemon has no current input report", ErrEnclaveEgressRefused)
	errEnclaveEgressAfterInput = fmt.Errorf("%w: the enclave took untrusted input while offline. Review an eligible bridge mode with its signed warning before requesting direct separately", ErrEnclaveEgressRefused)
)

// Nothing is proposed when the device does not have verified host evidence.
func (self *Sidecar) EnclaveEgressChoices() (*EnclaveEgressChoices, error) {
	launch, err := self.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	if launch.egress == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return launch.egress, nil
}

// An exit must be named. A tag cannot be substituted for a device, or a
// previously resolved exit carried into a different mode.
func (self *EnclaveEgressReview) destination(facts *EnclaveEgressObservation) error {
	if facts.Choice != self.Choice {
		return ErrEnclaveSettingsConflict
	}
	self.Mode = EnclaveEgressMode(self.Choice)
	switch self.Mode {
	case EnclaveEgressNone, EnclaveEgressAuto, EnclaveEgressDirect:
		if facts.ExitSidecarId != (Id{}) || facts.ExitTagId != (Id{}) {
			return ErrEnclaveEgressRefused
		}
	default:
		if self.Choice == "exits" || self.Choice == "tag:" || (facts.ExitSidecarId == (Id{})) == (facts.ExitTagId == (Id{})) ||
			strings.HasPrefix(self.Choice, "tag:") != (facts.ExitTagId != (Id{})) {
			return ErrEnclaveEgressRefused
		}
		self.Mode = EnclaveEgressExits
		self.ExitSidecarId, self.ExitTagId = facts.ExitSidecarId, facts.ExitTagId
	}
	return nil
}

// A device or network override takes precedence over the sponsor's tag.
// Direct may not turn off a required default, nor open an enclave that such
// an override holds at none. The indexer takes neither auto nor direct, which
// its daemon never opens. On moving off direct what the settings file then
// says takes effect first, before the new row is filed, including its none
// restriction: the review states that mode, so the check after our own write
// finds the same one.
func (self *EnclaveEgressReview) policy(specs []*BridgeLedgerEgress, file *EnclaveSettingsFile, facts *EnclaveEgressObservation) error {
	id := self.Target.EnclaveId
	spec := enclaveEgressSpecOf(specs, id, self.Target.SidecarId)
	if spec != nil && spec.Subject != EnclaveIdTagAtom(id) && self.Mode != EnclaveEgressDirect {
		return enclaveEgressOverridden(spec)
	}
	indexer := self.Role == "indexer"
	if indexer && (self.Mode == EnclaveEgressAuto || self.Mode == EnclaveEgressDirect) {
		return fmt.Errorf("%w: the network's indexer enclave leaves by an exit of the network alone; choose one, or none", ErrEnclaveEgressRefused)
	}
	effective := enclaveEgressStateIn(specs, id, self.Target.SidecarId, file)
	underlying := effective
	if effective.Mode == EnclaveEgressDirect {
		off := *file
		off.Egress, off.EgressOffEffectKey = "", ""
		if self.Mode != EnclaveEgressDirect {
			off.Egress = string(self.Mode)
		}
		underlying = enclaveEgressStateIn(specs, id, self.Target.SidecarId, &off)
	}
	self.Current, self.BridgeMode, self.BridgeExit = effective.Mode, underlying.Mode, underlying.Exit
	if indexer && spec == nil {
		// its daemon reads no settings file, and stays at none until a row names an exit
		self.Current = EnclaveEgressNone
	}
	self.RequireDefault = effective.RequireDefaultEgress
	if self.RequireDefault && self.Mode != EnclaveEgressExits {
		return fmt.Errorf("%w: the current policy requires default egress through exits", ErrEnclaveEgressRefused)
	}
	if self.Mode == EnclaveEgressDirect {
		if err := enclaveEgressDirectBar(specs, id, self.Target.SidecarId); err != nil {
			return err
		}
	}
	if self.BridgeMode == EnclaveEgressNone && self.Mode != EnclaveEgressNone {
		if !facts.InputKnown {
			return errEnclaveEgressNoReport
		}
		if facts.TookTainted {
			if self.Mode == EnclaveEgressDirect {
				return errEnclaveEgressAfterInput
			}
			self.TookTainted = true
			self.Warning = "This enclave received untrusted input while internet access was off. Changing the mode can let it send that data out."
		}
	}
	if self.Mode == EnclaveEgressDirect {
		// read on the sponsor's own computer, so it names the machine that it speaks of
		self.Warning = "Direct reaches the internet from the enclave's own address. Its provider can observe connection metadata. This requires a separate signed approval."
	}
	return nil
}

// The enclave that a choice is about, as this device's verified state has it.
type enclaveEgressSubject struct {
	read   *EnclaveSettingsRead
	target EnclaveLifecycleTarget
	actor  *EnclaveLaunchReview
	state  *ConfigState
}

// The enclave id, with its newest admitted incarnation. Refused for a member who isn't its sponsor and an incarnation that
// doesn't stand.
func (self *EnclaveEgressChoices) subject(ctx context.Context, id Id) (*enclaveEgressSubject, error) {
	read, err := self.launch.store.Read(ctx, id)
	if err != nil {
		return nil, err
	}
	file := read.File
	target, bootstrap, err := enclaveKeeperTarget(file, self.launch.store.settings)
	if err != nil {
		return nil, err
	}
	selected, err := self.launch.store.ResolveName(ctx, file.Name)
	if err != nil {
		return nil, err
	}
	if selected != id || target.EnclaveId != id {
		return nil, ErrEnclaveSettingsConflict
	}
	actor := &EnclaveLaunchReview{Role: file.Role}
	if err := self.launch.actor(actor); err != nil {
		return nil, err
	}
	state, err := self.launch.state()
	if err != nil {
		return nil, err
	}
	if state == nil || actor.NetworkId != state.NetworkId() || !bytes.Equal(actor.NetworkId.Bytes(), bootstrap.GetNetworkId()) ||
		state.Suspended(target.SidecarId) || state.Parked(target.SidecarId) {
		return nil, ErrSidecarGateDenied
	}
	row, standing := state.standingSidecar(target.SidecarId, self.launch.device.clock.Now().UnixMilli())
	admission, admitted := ConfigRowEnclaveAdmission(row)
	if !standing || !admitted || admission.EnclaveTagId != EnclaveIdTagAtom(id) || admission.Agents != (file.Role == "agents") ||
		admission.Agents && admission.MemberId != actor.MemberId {
		return nil, ErrSidecarGateDenied
	}
	return &enclaveEgressSubject{read: read, target: target, actor: actor, state: state}, nil
}

// Resolve the actor and guest from signed rows and require the exact running
// incarnation. A stale or unreachable host is never proof of a clean input.
func (self *EnclaveEgressChoices) Plan(ctx context.Context, id Id, choice string) (*EnclaveEgressReview, error) {
	if !enclaveLaunchWord(choice) || id == (Id{}) {
		return nil, ErrEnclaveEgressRefused
	}
	subject, err := self.subject(ctx, id)
	if err != nil {
		return nil, err
	}
	read, file, target, actor, state := subject.read, subject.read.File, subject.target, subject.actor, subject.state
	pin := state.Pin()
	facts, err := self.host.ObserveEnclaveEgress(ctx, target, choice)
	if err != nil {
		return nil, err
	}
	if facts == nil || facts.NetworkId != actor.NetworkId || facts.Target != target {
		return nil, ErrEnclaveSettingsConflict
	}
	summary := &EnclaveSummary{EnclaveId: id, Incarnation: target.Incarnation, Role: file.Role, Provider: file.Provider, Shape: file.Shape, Label: file.Label}
	hash := EnclaveBootstrapSha256(file.Incarnation(target.Incarnation).Bootstrap)
	if err := summary.apply(&EnclaveInspection{View: facts.View}, hash[:]); err != nil {
		return nil, err
	}
	if summary.State != "running" || summary.Unreachable {
		return nil, ErrEnclaveSettingsUnavailable
	}
	review := &EnclaveEgressReview{
		Target: target, NetworkId: actor.NetworkId, MemberId: actor.MemberId, DeviceId: actor.DeviceId,
		ConfigVersion: pin.Version, ConfigChain: hex.EncodeToString(pin.Chain), Version: read.Version, Base: read.base,
		Name: file.Name, Role: file.Role, Provider: file.Provider, Shape: file.Shape, Label: file.Label, HourNanoUsd: summary.HourNanoUsd, Choice: choice,
	}
	if err := review.destination(facts); err != nil {
		return nil, err
	}
	specs, err := self.egress.args.Filer.EgressSpecs(ctx)
	if err != nil {
		return nil, err
	}
	if err := review.policy(specs, file, facts); err != nil {
		return nil, err
	}
	latest, err := self.launch.state()
	if err != nil {
		return nil, err
	}
	installed, err := self.installed()
	if err != nil {
		return nil, err
	}
	if installed != self.launch || latest == nil || latest.Pin().Version != pin.Version || !bytes.Equal(latest.Pin().Chain, pin.Chain) {
		return nil, ErrEnclaveSettingsConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return review, nil
}

// Only our own conditional change off direct may advance the sponsor's
// version between review and filing. All other facts must still agree.
func (self *EnclaveEgressChoices) recheck(ctx context.Context, review EnclaveEgressReview, narrowed *EnclaveSettingsRead) error {
	current, err := self.Plan(ctx, review.Target.EnclaveId, review.Choice)
	if err != nil {
		return err
	}
	if narrowed != nil {
		if review.Current != EnclaveEgressDirect || narrowed.EnclaveId != review.Target.EnclaveId ||
			narrowed.WriterSidecarId != review.DeviceId || narrowed.Version <= review.Version {
			return ErrEnclaveSettingsConflict
		}
		if review.Mode == EnclaveEgressNone && current.BridgeMode == EnclaveEgressNone {
			// the move off direct closed the enclave in its file before the statement that says so is filed
			review.BridgeMode, review.BridgeExit = EnclaveEgressNone, ""
		}
		review.Version, review.Base, review.Current = narrowed.Version, narrowed.base, review.BridgeMode
	}
	if *current != review {
		return ErrEnclaveSettingsConflict
	}
	return nil
}

// Every command requires a fresh local confirmation. The device gate then
// handles exactly one approval kind, never an automatic sequence of acts.
func (self *EnclaveEgressChoices) Confirm(ctx context.Context, review EnclaveEgressReview, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarGateDenied
	}
	if err := self.recheck(ctx, review, nil); err != nil {
		return err
	}
	if self.lookup != nil {
		self.lookup()
	}
	target := review.Target
	if review.Mode == EnclaveEgressDirect {
		request := &EnclaveEgressDirectRequest{EnclaveId: target.EnclaveId, IncarnationId: target.SidecarId, Incarnation: target.Incarnation,
			Name: review.Name, Shape: review.Shape, Provider: review.Provider, Label: review.Label, PricePerHour: uint64(review.HourNanoUsd)}
		return self.egress.direct(ctx, request, func(ctx context.Context) error { return self.recheck(ctx, review, nil) })
	}
	request := &EnclaveEgressRequest{EnclaveId: target.EnclaveId, Mode: review.Mode, TookTainted: review.TookTainted,
		ExitTagId: review.ExitTagId, RequireDefaultEgress: review.RequireDefault}
	if review.ExitSidecarId != (Id{}) {
		request.ExitSidecarIds = []Id{review.ExitSidecarId}
	}
	_, err := self.egress.set(ctx, &BridgeFileOrigin{Act: origin}, request, func(ctx context.Context, narrowed *EnclaveSettingsRead) error {
		return self.recheck(ctx, review, narrowed)
	})
	return err
}

// Both front ends reject a substituted destination or an omitted warning
// before asking the person to confirm. The live policy stays device-local.
func (self *EnclaveEgressReview) Matches(name string, id Id, choice string) bool {
	if self == nil || id == (Id{}) || self.Target.EnclaveId != id || self.Target.SidecarId == (Id{}) || self.Target.Incarnation == 0 ||
		self.Name != name || self.Choice != choice || !enclaveLaunchWord(choice) || self.Current == "" || self.BridgeMode == "" ||
		self.NetworkId == (Id{}) || self.MemberId == (Id{}) || self.DeviceId == (Id{}) ||
		(self.Mode == EnclaveEgressDirect || self.TookTainted) && self.Warning == "" ||
		self.TookTainted && (self.BridgeMode != EnclaveEgressNone || self.Mode == EnclaveEgressNone || self.Mode == EnclaveEgressDirect) {
		return false
	}
	check := &EnclaveEgressReview{Choice: choice}
	return check.destination(&EnclaveEgressObservation{Choice: choice, ExitTagId: self.ExitTagId, ExitSidecarId: self.ExitSidecarId}) == nil &&
		check.Mode == self.Mode
}
