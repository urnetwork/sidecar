//go:build !ios_extension && !sidecar_http

// Appointing a keeper changes just one field of the sponsor's settings (§11.7).
// In particular, turning it off needs no contact with the old device or provider.
package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
)

// A current observation from the device host, already verified for this network.
// Device enrollment or an address is insufficient evidence of availability.
type EnclaveKeeperDevice struct {
	NetworkId Id
	DeviceId  Id
	AlwaysOn  bool
	Daemon    bool
	Indexer   bool
}

// Optional on the local launch host. Recheck availability on each request.
type EnclaveKeeperVerifier interface {
	ObserveEnclaveKeeper(ctx context.Context, networkId Id, deviceId Id) (*EnclaveKeeperDevice, error)
}

// What is left of the enclave's reserved month, zero where it has none. The host reads its network's ledger and
// changes nothing there.
type EnclaveKeeperLedger interface {
	EnclaveCommitment(ctx context.Context, networkId Id, enclaveId Id) (nanoUsd int64, known bool)
}

// A person's review covers both devices, the signed configuration and the
// sponsor's current file. No provisioning details leave the member's device.
type EnclaveKeeperReview struct {
	NetworkId     Id     `json:"network_id"`
	MemberId      Id     `json:"member_id"`
	DeviceId      Id     `json:"device_id"`
	EnclaveId     Id     `json:"enclave_id"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	Incarnation   uint64 `json:"incarnation"`
	ConfigVersion uint64 `json:"config_version"`
	ConfigChain   string `json:"config_chain"`
	Version       uint64 `json:"version"`
	Base          uint64 `json:"base"`
	Current       string `json:"current"`
	Choice        string `json:"choice"`
	Eligible      bool   `json:"eligible"`
	// Why the device can't be the keeper and what to do about it, where Eligible is false.
	Refusal           string `json:"refusal,omitempty"`
	Terms             string `json:"terms"`
	ReserveDefault    bool   `json:"reserve_default"`
	CommitmentKnown   bool   `json:"commitment_known"`
	CommitmentNanoUsd int64  `json:"commitment_nano_usd"`
	// 30 days at the price the enclave runs at, shown where its next start reserves them; 0 where it isn't known.
	MonthNanoUsd int64 `json:"month_nano_usd,omitempty"`
}

// Only a confirmed explicit choice can be saved.
var ErrEnclaveKeeperUnavailable = errors.New("that device can't keep the enclave")

// What a person is told of a device that can't be the keeper: why, and what to do.
const (
	enclaveKeeperUnknownDevice = "Your network has no such device in use. `ur devices` lists them with their ids."
	enclaveKeeperHeldDevice    = "The device is suspended. Choose another, or have it restored first."
	enclaveKeeperNoPerson      = "An enclave or a tagged device can't keep an enclave. Choose a computer of your own."
	enclaveKeeperOtherMember   = "The device is another member's. Choose one of your own."
	enclaveKeeperNoAdmin       = "The network's indexer needs an Owner's or an Admin's device as its keeper. Choose one of those."
	enclaveKeeperNoSigner      = "The device may not admit a machine: it is read-only, paired or not approved yet. Approve it, or choose another."
	enclaveKeeperUnread        = "Whether the device is always on can't be read now. Try again once this one is connected."
	enclaveKeeperHereNotOn     = "Nothing keeps this device's daemon running. On a computer, run `ur install-daemon`, then choose it again."
	enclaveKeeperThereNotOn    = "Nothing here shows that the device is always on. On that computer, run `ur install-daemon` and then this command, or make it an indexer with `ur indexer add`."
)

// The refusal with its reason, as the command and the apps say it.
func (self *EnclaveKeeperReview) refused() error {
	if self.Refusal == "" {
		return ErrEnclaveKeeperUnavailable
	}
	return fmt.Errorf("%w. %s", ErrEnclaveKeeperUnavailable, self.Refusal)
}

// The current device, its settings and a fresh lookup of the installed host.
type EnclaveKeeperSettings struct {
	local     *EnclaveLauncher
	installed func() (*EnclaveLauncher, error)
}

// A missing host cannot prevent review or withdrawal of a stale appointment.
func (self *Sidecar) EnclaveKeeperSettings() (*EnclaveKeeperSettings, error) {
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	return &EnclaveKeeperSettings{
		local:     &EnclaveLauncher{device: self, store: store, state: self.verifiedConfigState},
		installed: self.EnclaveLauncher,
	}, nil
}

// An absent command argument must never be interpreted as a withdrawal.
func enclaveKeeperChoice(choice string) (Id, error) {
	if choice == "off" {
		return Id{}, nil
	}
	id, err := ParseId(choice)
	if err != nil || id == (Id{}) {
		return Id{}, ErrEnclaveSettingsInvalid
	}
	return id, nil
}

// The same current signer rules apply whether the person is assigning this
// device or another. The keeper reads the enclave's settings file, which only
// its member's own devices can. A network indexer's keeper has to be an
// Owner's or Admin's as well.
// Answers why the device is refused, empty for one that may keep the enclave.
func (self *EnclaveKeeperSettings) refusal(state *ConfigState, deviceId Id, actor *EnclaveLaunchReview) string {
	if state.Parked(deviceId) || state.Suspended(deviceId) {
		return enclaveKeeperHeldDevice
	}
	row, ok := state.standingSidecar(deviceId, self.local.device.clock.Now().UnixMilli())
	if !ok {
		return enclaveKeeperUnknownDevice
	}
	memberId, member := configRowMember(row)
	if !member || configRowEnclave(row) {
		return enclaveKeeperNoPerson
	}
	if memberId != actor.MemberId {
		return enclaveKeeperOtherMember
	}
	if actor.Role == "indexer" && !configRoleAdmitsMembers(state.Member(memberId).GetRole()) {
		return enclaveKeeperNoAdmin
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return enclaveKeeperUnread
	}
	if !acl.ConfigSigner(deviceId, memberId) {
		return enclaveKeeperNoSigner
	}
	return ""
}

// Whether the installed host shows the device to be always on, as refusal answers. Both the evidence and the host are
// this moment's: a host that was replaced while it looked shows nothing.
func (self *EnclaveKeeperSettings) availability(ctx context.Context, actor *EnclaveLaunchReview, deviceId Id) string {
	launch, err := self.installed()
	if err != nil || launch == nil {
		return enclaveKeeperUnread
	}
	host, ok := launch.host.(EnclaveKeeperVerifier)
	if !ok {
		return enclaveKeeperUnread
	}
	evidence, err := host.ObserveEnclaveKeeper(ctx, actor.NetworkId, deviceId)
	if err != nil || evidence == nil || evidence.NetworkId != actor.NetworkId || evidence.DeviceId != deviceId {
		return enclaveKeeperUnread
	}
	if current, err := self.installed(); err != nil || current != launch {
		return enclaveKeeperUnread
	}
	switch {
	case evidence.AlwaysOn && (evidence.Daemon || evidence.Indexer):
		return ""
	case deviceId == actor.DeviceId:
		return enclaveKeeperHereNotOn
	}
	return enclaveKeeperThereNotOn
}

// These terms concern a future restart. They grant no right to start now or
// to restart a stopped enclave.
func (self *EnclaveKeeperSettings) terms(next Id, indexer bool) string {
	if next == (Id{}) {
		return "Unattended restarts are off."
	}
	const keychain = " Its keychain stays open while it watches."
	if indexer {
		return fmt.Sprintf("If the provider loses this computer, or the balance stopped it and is topped up, the keeper starts a new one by itself, at most %d times a week. Owners and Admins are told each time. It cannot undo a stop."+keychain, self.local.store.settings.KeeperNewMachineMaxPerWeek)
	}
	return "The keeper may restart after a provider-confirmed loss or a suspension top-up. It cannot undo a stop." + keychain + " Only a previously used chip or an A2 machine is eligible."
}

// Resolve the name and the eligible signer from current data even on a
// confirmation. A disconnected or unverified proposed keeper remains visible
// for review but cannot be assigned.
func (self *EnclaveKeeperSettings) review(ctx context.Context, enclaveId Id, choice string) (*EnclaveKeeperReview, *EnclaveSettingsRead, error) {
	next, err := enclaveKeeperChoice(choice)
	if err != nil || enclaveId == (Id{}) {
		return nil, nil, ErrEnclaveSettingsInvalid
	}
	choice = ToolIdTextOf(choice)
	read, err := self.local.store.Read(ctx, enclaveId)
	if err != nil {
		return nil, nil, err
	}
	file := read.File
	if file == nil || len(file.Incarnations) == 0 {
		return nil, nil, ErrEnclaveSettingsUnavailable
	}
	id, err := self.local.store.ResolveName(ctx, file.Name)
	if err != nil {
		return nil, nil, err
	}
	if id != enclaveId {
		return nil, nil, ErrEnclaveSettingsConflict
	}
	state, err := self.local.state()
	if err != nil {
		return nil, nil, err
	}
	if state == nil {
		return nil, nil, ErrSidecarGateDenied
	}
	actor := &EnclaveLaunchReview{Role: file.Role}
	if err := self.local.actor(actor); err != nil {
		return nil, nil, err
	}
	if state.NetworkId() != actor.NetworkId || self.refusal(state, actor.DeviceId, actor) != "" {
		return nil, nil, ErrSidecarGateDenied
	}
	pin := state.Pin()
	indexer := file.Role == "indexer"
	review := &EnclaveKeeperReview{
		NetworkId: actor.NetworkId, MemberId: actor.MemberId, DeviceId: actor.DeviceId, EnclaveId: enclaveId,
		Name: file.Name, Role: file.Role, Incarnation: file.Incarnations[len(file.Incarnations)-1].Incarnation,
		ConfigVersion: pin.Version, ConfigChain: hex.EncodeToString(pin.Chain), Version: read.Version, Base: read.base,
		Current: "off", Choice: choice, Eligible: next == (Id{}), Terms: self.terms(next, indexer),
		ReserveDefault: ComputeEnclaveReserveOn(nil, indexer, next != (Id{})),
	}
	if file.Keeper != nil {
		review.Current = file.Keeper.String()
	}
	if next != (Id{}) {
		if review.Refusal = self.refusal(state, next, actor); review.Refusal == "" {
			review.Refusal = self.availability(ctx, actor, next)
		}
		review.Eligible = review.Refusal == ""
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	latest, err := self.local.state()
	if err != nil {
		return nil, nil, err
	}
	if latest == nil || latest.Pin().Version != pin.Version || !bytes.Equal(latest.Pin().Chain, pin.Chain) {
		return nil, nil, ErrEnclaveSettingsConflict
	}
	return review, read, nil
}

// Review only. A stale current keeper does not have to prove eligibility.
func (self *EnclaveKeeperSettings) Plan(ctx context.Context, enclaveId Id, choice string) (*EnclaveKeeperReview, error) {
	review, _, err := self.review(ctx, enclaveId, choice)
	if err != nil {
		return nil, err
	}
	self.spending(ctx, review)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return review, nil
}

// Adds what the enclave has reserved, and what a month of it costs where its next start reserves one. The person only
// reads them, so a ledger or a broker that doesn't answer in time leaves them out and holds up no change.
func (self *EnclaveKeeperSettings) spending(ctx context.Context, review *EnclaveKeeperReview) {
	launch, err := self.installed()
	if err != nil || launch == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, self.local.store.settings.KeeperSpendingTimeout)
	defer cancel()
	if ledger, ok := launch.host.(EnclaveKeeperLedger); ok {
		if amount, known := ledger.EnclaveCommitment(ctx, review.NetworkId, review.EnclaveId); known && amount >= 0 {
			review.CommitmentKnown, review.CommitmentNanoUsd = true, amount
		}
	}
	if inspector, ok := launch.host.(EnclaveInspector); ok && review.ReserveDefault {
		if inspection, err := inspector.InspectEnclave(ctx, review.EnclaveId, review.Incarnation); err == nil && inspection != nil {
			if month, err := DefaultComputeEnclaveMonthSettings().Quote(int64(inspection.View.GetPricePerHour())); err == nil {
				review.MonthNanoUsd = month
			}
		}
	}
}

// Save only this field by conditional version. The existing commitment is
// informational and may change independently, including while offline.
func (self *EnclaveKeeperSettings) Confirm(ctx context.Context, review EnclaveKeeperReview, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarGateDenied
	}
	if !review.Eligible {
		return review.refused()
	}
	current, read, err := self.review(ctx, review.EnclaveId, review.Choice)
	if err != nil {
		return err
	}
	if !current.Eligible {
		return current.refused()
	}
	current.CommitmentKnown, current.CommitmentNanoUsd, current.MonthNanoUsd = review.CommitmentKnown, review.CommitmentNanoUsd, review.MonthNanoUsd
	if *current != review {
		return ErrEnclaveSettingsConflict
	}
	if review.Current == review.Choice {
		return nil
	}
	next, err := enclaveKeeperChoice(review.Choice)
	if err != nil {
		return err
	}
	file := *read.File
	file.Keeper = nil
	if next != (Id{}) {
		file.Keeper = &next
	}
	_, err = self.local.store.Write(ctx, read, &file)
	return err
}

// The CLI and SDK both verify a displayed review before accepting it as a
// proposal. The underlying device checks the current facts again on use.
func (self *EnclaveKeeperReview) Matches(name string, id Id, choice string) bool {
	if self == nil || id == (Id{}) || self.EnclaveId != id || self.Name != name || !ToolIdSame(self.Choice, choice) ||
		self.NetworkId == (Id{}) || self.MemberId == (Id{}) || self.DeviceId == (Id{}) || self.Incarnation == 0 ||
		self.Terms == "" || self.CommitmentNanoUsd < 0 || !self.CommitmentKnown && self.CommitmentNanoUsd != 0 ||
		self.MonthNanoUsd < 0 || self.Eligible && self.Refusal != "" {
		return false
	}
	if _, err := enclaveKeeperChoice(self.Current); err != nil {
		return false
	}
	next, err := enclaveKeeperChoice(choice)
	_, known := enclaveSettingsRole(self.Role)
	return known && err == nil && self.ReserveDefault == ComputeEnclaveReserveOn(nil, self.Role == "indexer", next != (Id{}))
}
