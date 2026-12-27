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

// The host's local ledger view. No refresh or charge is requested for a review.
type EnclaveKeeperLedger interface {
	EnclaveCommitment(networkId Id, enclaveId Id) (nanoUsd int64, known bool)
}

// A person's review covers both devices, the signed configuration and the
// sponsor's current file. No provisioning details leave the member's device.
type EnclaveKeeperReview struct {
	NetworkId         Id     `json:"network_id"`
	MemberId          Id     `json:"member_id"`
	DeviceId          Id     `json:"device_id"`
	EnclaveId         Id     `json:"enclave_id"`
	Name              string `json:"name"`
	Role              string `json:"role"`
	Incarnation       uint64 `json:"incarnation"`
	ConfigVersion     uint64 `json:"config_version"`
	ConfigChain       string `json:"config_chain"`
	Version           uint64 `json:"version"`
	Base              uint64 `json:"base"`
	Current           string `json:"current"`
	Choice            string `json:"choice"`
	Eligible          bool   `json:"eligible"`
	Terms             string `json:"terms"`
	ReserveDefault    bool   `json:"reserve_default"`
	CommitmentKnown   bool   `json:"commitment_known"`
	CommitmentNanoUsd int64  `json:"commitment_nano_usd"`
}

// Only a confirmed explicit choice can be saved.
var ErrEnclaveKeeperUnavailable = errors.New("the keeper needs a verified always-on daemon or indexer on an eligible device")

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
	if err != nil || id == (Id{}) || choice != id.String() {
		return Id{}, ErrEnclaveSettingsInvalid
	}
	return id, nil
}

// The same current signer rules apply whether the person is assigning this
// device or another. The keeper reads the enclave's settings file, which only
// its member's own devices can. A network indexer's keeper has to be an
// Owner's or Admin's as well.
func (self *EnclaveKeeperSettings) admitted(state *ConfigState, deviceId Id, actor *EnclaveLaunchReview) bool {
	if state.Parked(deviceId) || state.Suspended(deviceId) {
		return false
	}
	row, ok := state.standingSidecar(deviceId, self.local.device.clock.Now().UnixMilli())
	memberId, member := configRowMember(row)
	if !ok || !member || configRowEnclave(row) {
		return false
	}
	acl, err := state.Acl()
	if err != nil || acl == nil || !acl.ConfigSigner(deviceId, memberId) {
		return false
	}
	return memberId == actor.MemberId && (actor.Role != "indexer" || configRoleAdmitsMembers(state.Member(memberId).GetRole()))
}

// These terms concern a future restart. They grant no right to start now or
// to restart a stopped enclave.
func (self *EnclaveKeeperSettings) terms(next Id, indexer bool) string {
	if next == (Id{}) {
		return "Unattended restarts are off."
	}
	if indexer {
		return fmt.Sprintf("If the provider loses this computer, or the balance stopped it and is topped up, the keeper starts a new one by itself, at most %d times a week. Owners and Admins are told each time. It cannot undo a stop.", self.local.store.settings.KeeperNewMachineMaxPerWeek)
	}
	terms := "The keeper may restart after a provider-confirmed loss or a suspension top-up. It cannot undo a stop. "
	return terms + "Only a previously used chip or an A2 machine is eligible."
}

// Resolve the name and the eligible signer from current data even on a
// confirmation. A disconnected or unverified proposed keeper remains visible
// for review but cannot be assigned.
func (self *EnclaveKeeperSettings) review(ctx context.Context, enclaveId Id, choice string) (*EnclaveKeeperReview, *EnclaveSettingsRead, error) {
	next, err := enclaveKeeperChoice(choice)
	if err != nil || enclaveId == (Id{}) {
		return nil, nil, ErrEnclaveSettingsInvalid
	}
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
	if state.NetworkId() != actor.NetworkId || !self.admitted(state, actor.DeviceId, actor) {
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
	launch, err := self.installed()
	if err == nil && launch != nil {
		if ledger, ok := launch.host.(EnclaveKeeperLedger); ok {
			if amount, known := ledger.EnclaveCommitment(actor.NetworkId, enclaveId); known && amount >= 0 {
				review.CommitmentKnown, review.CommitmentNanoUsd = true, amount
			}
		}
		if next != (Id{}) && self.admitted(state, next, actor) {
			if host, ok := launch.host.(EnclaveKeeperVerifier); ok {
				evidence, err := host.ObserveEnclaveKeeper(ctx, actor.NetworkId, next)
				if err == nil && evidence != nil && evidence.NetworkId == actor.NetworkId && evidence.DeviceId == next &&
					evidence.AlwaysOn && (evidence.Daemon || evidence.Indexer) {
					current, err := self.installed()
					review.Eligible = err == nil && current == launch
				}
			}
		}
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
	return review, err
}

// Save only this field by conditional version. The existing commitment is
// informational and may change independently, including while offline.
func (self *EnclaveKeeperSettings) Confirm(ctx context.Context, review EnclaveKeeperReview, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarGateDenied
	}
	if !review.Eligible {
		return ErrEnclaveKeeperUnavailable
	}
	current, read, err := self.review(ctx, review.EnclaveId, review.Choice)
	if err != nil {
		return err
	}
	if !current.Eligible {
		return ErrEnclaveKeeperUnavailable
	}
	current.CommitmentKnown, current.CommitmentNanoUsd = review.CommitmentKnown, review.CommitmentNanoUsd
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
	if self == nil || id == (Id{}) || self.EnclaveId != id || self.Name != name || self.Choice != choice ||
		self.NetworkId == (Id{}) || self.MemberId == (Id{}) || self.DeviceId == (Id{}) || self.Incarnation == 0 ||
		self.Terms == "" || self.CommitmentNanoUsd < 0 || !self.CommitmentKnown && self.CommitmentNanoUsd != 0 {
		return false
	}
	if _, err := enclaveKeeperChoice(self.Current); err != nil {
		return false
	}
	next, err := enclaveKeeperChoice(choice)
	_, known := enclaveSettingsRole(self.Role)
	return known && err == nil && self.ReserveDefault == ComputeEnclaveReserveOn(nil, self.Role == "indexer", next != (Id{}))
}
