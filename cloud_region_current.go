//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// QD-2178. The device asking to see a comparison must remain a
// personal member device on the same signed configuration and policy.
package sidecar

import (
	"bytes"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// This is a read check only. No caller acquires create permission.
type cloudRegionScope struct {
	identity *SidecarIdentity
	member   Id
	chain    string
	version  uint64
	policy   uint64
	label    ComputeLabel
}

// Check a measured-image policy for the machine family, independently
// of the service name and region printed by an adapter. This names what
// is required of a future launch, never an already verified machine.
func cloudRegionLabel(policy *ComputePolicy, cloud, machine string, now time.Time) ComputeLabel {
	if policy == nil || policy.Version == 0 || policy.NotAfterMs <= now.UnixMilli() {
		return ""
	}
	provider := policy.Provider(cloud)
	if provider == nil {
		return ""
	}
	family := CloudEnclaveMachine(cloud, machine)
	if family == "sev-snp" {
		family = "snp"
	}
	label := cloudMachineLabel(provider.Label, cloud, machine)
	if _, _, ok := cloudRegionDisclosure(cloud, machine, label); !ok || !slices.Contains(provider.Cpus, family) {
		return ""
	}
	for _, profile := range provider.Profiles {
		if profile != nil && profile.Cpu == family && profile.Id != "" && !policy.ProfileRevoked(profile.Id) &&
			profile.PayloadRootSha256 != "" && profile.GpuCount == 0 && profile.ExpiresMs > now.UnixMilli() {
			return label
		}
	}
	return ""
}

// The label a machine of cloud has under its policy row's, which is the row's best machine's: A1 is TDX's alone, since
// the cloud vouches for what an SEV-SNP machine boots (DESIGN-COMPUTE §11.3's Label row).
func cloudMachineLabel(row ComputeLabel, cloud string, machineType string) ComputeLabel {
	if row == ComputeLabelA1 && CloudEnclaveMachine(cloud, machineType) == "sev-snp" {
		return ComputeLabelAp
	}
	return row
}

// A regional endpoint identifies a service, not a chip location. A
// narrower signed residence rule cannot be proved from this listing.
// Refuse unknown wire fields on older builds for the same reason.
func cloudRegionAllows(rows *protocol.AclComputeRows, shape string, label ComputeLabel) bool {
	if rows == nil {
		return label.Meets(ComputeLabelAp)
	}
	if len(rows.ProtoReflect().GetUnknown()) > 0 {
		return false
	}
	if projected, ok := any(rows).(interface{ GetResidency() string }); ok && projected.GetResidency() != "" {
		return false
	}
	floor := rows.GetEnclaveAssuranceFloor()
	if _, known := protocol.ComputeAssurance_name[int32(floor)]; !known {
		return false
	}
	return label.Meets(computePolicyLabel(floor, ComputeLabelAp)) &&
		(rows.GetEnclaveShapes() == nil || slices.Contains(rows.GetEnclaveShapes(), shape))
}

// Keep all authorities local. Only pins and the display label survive
// until the last measurement. Nothing is carried into another visit.
func (self *CloudWizard) regionScope(question CloudPlanArgs) *cloudRegionScope {
	if self == nil || self.args == nil || self.settings == nil || self.args.Sidecar == nil || self.args.Enclaves == nil ||
		self.args.Enclaves.args == nil || self.args.Enclaves.args.Policy == nil || self.args.Now == nil {
		return nil
	}
	offer := self.settings.Clouds[question.Cloud]
	if offer == nil {
		return nil
	}
	local := self.args.Sidecar
	id := local.currentIdentity()
	now := self.args.Now()
	if id == nil || id.NetworkId == (Id{}) || id.SidecarId == (Id{}) || id.ClientId == (Id{}) || id.Generation <= 0 || len(id.IdentityPublicKey) != bridge.SigningPublicKeyByteCount {
		return nil
	}
	state, err := local.verifiedConfigState()
	if err != nil || state == nil || state.NetworkId() != id.NetworkId || !state.AuthFeatureOn(AuthFeatureEnclaves|AuthFeatureComputePolicy) ||
		state.Parked(id.SidecarId) || state.Suspended(id.SidecarId) {
		return nil
	}
	row, active := state.standingSidecar(id.SidecarId, now.UnixMilli())
	member, ordinary := configRowMember(row)
	key := bridge.SigningKeyHash(id.IdentityPublicKey)
	if !active || !ordinary || !configRowMemberDevice(row) || configRowEnclave(row) || member == (Id{}) ||
		row.GetIdentityAlg() != configIdentityAlgDouble || !bytes.Equal(row.GetIdentityKeySha256(), key[:]) {
		return nil
	}
	policy, err := self.args.Enclaves.args.Policy()
	if err != nil {
		return nil
	}
	label := cloudRegionLabel(policy, question.Cloud, offer.ShapeMachineTypes[question.Shape], now)
	acl, err := state.Acl()
	if label == "" || err != nil || acl == nil || !cloudRegionAllows(acl.ComputeRows(), question.Shape, label) {
		return nil
	}
	pin := state.Pin()
	return &cloudRegionScope{identity: id.clone(), member: member, chain: string(pin.GetChain()), version: pin.GetVersion(), policy: policy.Version, label: label}
}

// Reject replacement devices, rotated keys, new policies and changed
// authorization even where a new visit could still display the row.
func (self *cloudRegionScope) matches(other *cloudRegionScope) bool {
	return self != nil && other != nil && self.identity != nil && other.identity != nil && self.identity.equal(other.identity) &&
		self.member == other.member && self.chain == other.chain && self.version == other.version &&
		self.policy == other.policy && self.label == other.label
}
