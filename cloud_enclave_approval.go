//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The wizard's kind 19 request (QD-1535, QD-1964 and QD-2027).
// The member-vault record carries the exact bytes to resume. Only the
// gate and the creator's matching local receipt can authorize them.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Zero on the own-cloud card means the adapter has no estimate.
// A malformed or overflowing estimate must never become unavailable.
func cloudEnclaveEstimate(price *CloudPrice) (uint64, error) {
	if price == nil {
		return 0, nil
	}
	if err := price.check(); err != nil {
		return 0, err
	}
	if price.hourNanoUsd() == 0 {
		return 0, cloudRefusal(CloudCodeInvalid, "invalid hourly estimate for the cloud enclave")
	}
	return price.hourNanoUsd(), nil
}

// The gate's refusal where the price alone differs between what the person approved and what the machine costs now.
var errCloudEnclavePrice = fmt.Errorf("%w: %w", ErrSidecarGateDenied,
	cloudRefusal(CloudCodeInvalid, "the machine's price is no longer the one that was approved, so nothing starts under that approval"))

// The stack's immutable instructions. Step progress, the admission card,
// earlier invite count and returned resource names vary across retries.
func cloudEnclaveInstruction(device *Sidecar, record *CloudStackRecord) (*cloudCreateInstruction, error) {
	bound := &CloudStackRecord{
		Version: record.Version, StackId: record.StackId, Cloud: record.Cloud, Kind: record.Kind, Name: record.Name, Shape: record.Shape,
		Region: record.Region, MachineType: record.MachineType, DataDiskGiB: record.DataDiskGiB, Services: record.Services,
		Store: record.Store, CreatorSidecarId: record.CreatorSidecarId, EnclaveId: record.EnclaveId,
		Bootstrap: record.Bootstrap, Nonce: record.Nonce, EnclaveAction: record.EnclaveAction, Incarnation: record.Incarnation,
	}
	data, err := json.Marshal(bound)
	if err != nil {
		return nil, err
	}
	return &cloudCreateInstruction{device: device, canonical: bytes.Clone(record.EnclaveAction), stack: sha256.Sum256(data)}, nil
}

// The signed action, newly sealed for a fresh stack alone. A retried or
// resumed stack must open the same action, including its private identity
// and role. A new price before VM creation requires a new review, which a
// create nothing was made for yet asks for here, in the old request's place.
func (self *cloudCreateRun) reviewEnclave(ctx context.Context, record *CloudStackRecord) (*StoredCanonicalAction, error) {
	wizard := self.wizard
	provider := wizard.args.Enclaves
	device := wizard.args.Sidecar
	identity := device.currentIdentity()
	if !wizard.enclaveSteps(record) || identity == nil || provider.args.Sidecar != device || identity.SidecarId != record.CreatorSidecarId || *record.EnclaveId == (Id{}) {
		return nil, ErrSidecarGateDenied
	}
	if record.Resources != nil && (record.Resources.Cloud != record.Cloud || record.Resources.Region != record.Region || record.Resources.StackId != record.StackId) {
		return nil, ErrCloudEnclaveInvalid
	}
	id := "enclave:" + record.Cloud
	reopens := wizard.reopensStore(record)
	verdict, err := wizard.enclaveDisclosure(ctx, id)
	if err != nil && !reopens {
		return nil, err
	}
	// what the person acknowledged as they made the enclave lies in the storage that is to open again
	if !reopens && (verdict == nil || verdict.Id != id || !verdict.Asks || verdict.Scope != ComputeDisclosureScopePerson || verdict.Version == 0 || !verdict.Covered || verdict.Acknowledged < verdict.Version) {
		if verdict != nil && verdict.Id == id && !verdict.Covered {
			return nil, verdict.Required("")
		}
		return nil, ErrDisclosureRequired
	}
	policy, err := provider.args.Policy()
	if err != nil {
		return nil, err
	}
	rules, err := NewEnclaveProviderRules(policy, record.Cloud, provider.clock.Now())
	if err != nil || rules.Entry == nil || len(rules.Images) == 0 {
		return nil, ErrCloudEnclaveEvidence
	}
	bootstrap, err := ParseEnclaveBootstrap(record.Bootstrap, provider.settings.Formats)
	if err != nil || bootstrap.GetCloud() != record.Cloud || bootstrap.GetRole() != cloudEnclaveRole(record.Kind) ||
		bootstrap.GetIncarnation() != record.incarnation() || !bytes.Equal(bootstrap.GetEnclaveId(), record.EnclaveId.Bytes()) ||
		!bytes.Equal(bootstrap.GetNetworkId(), identity.NetworkId.Bytes()) || !bytes.Equal(bootstrap.GetSidecarId(), record.CreatorSidecarId.Bytes()) {
		return nil, ErrCloudEnclaveInvalid
	}
	current := false
	for _, image := range rules.Images {
		if image.Version == bootstrap.GetImageVersion() && bytes.Equal(image.PayloadRootSha256, bootstrap.GetPayloadRootSha256()) {
			current = true
			break
		}
	}
	if !current {
		return nil, ErrCloudEnclaveEvidence
	}
	planArgs := &CloudPlanArgs{Cloud: record.Cloud, Kind: record.Kind, Shape: record.Shape, Region: record.Region, DataDiskGiB: record.DataDiskGiB}
	if _, err := wizard.checkOffer(planArgs); err != nil {
		return nil, err
	}
	fields := &protocol.EnclaveFields{
		EnclaveId: record.EnclaveId.Bytes(), Incarnation: record.incarnation(), Provider: record.Cloud, Region: record.Region, Shape: record.Shape,
		Label: string(cloudMachineLabel(rules.Entry.Label, record.Cloud, record.MachineType)),
	}
	if cloudStepIndex(record.Step) < cloudStepIndex(CloudStepCreate) {
		plan, err := wizard.Plan(ctx, planArgs)
		if err != nil {
			return nil, err
		}
		if plan.MachineType != record.MachineType || plan.DataDiskGiB != record.DataDiskGiB {
			return nil, ErrSidecarGateDenied
		}
		fields.PricePerHour, err = cloudEnclaveEstimate(plan.Price)
		if err != nil {
			return nil, err
		}
	}
	clear := &protocol.CanonicalAction{Kind: uint32(SidecarActionEnclaveCreate), Enclave: fields, EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO)}
	detail := &protocol.CanonicalActionDetail5{Name: cloudEnclaveCardName(record), Role: uint32(cloudEnclaveRole(record.Kind))}
	if len(record.EnclaveAction) == 0 {
		if record.Step != CloudStepNone || record.InviteCount != 0 || (record.Resources != nil && record.Prior == nil) {
			return nil, ErrSidecarGateDenied
		}
		return device.SealActionDetail5(ctx, clear, detail)
	}
	stored, err := ParseStoredCanonicalAction(record.EnclaveAction)
	if err != nil {
		return nil, err
	}
	if cloudStepIndex(record.Step) >= cloudStepIndex(CloudStepCreate) {
		// A provider's later prices do not rewrite a completed VM purchase.
		fields.PricePerHour = stored.Action.GetEnclave().GetPricePerHour()
	} else if record.Cloud == CloudGcp && fields.PricePerHour == 0 && stored.Action.GetEnclave().GetPricePerHour() != 0 {
		// Google's catalog is read through a sign-in alone (cloud_gcp_rate.go). A price that cannot be read is no new
		// price to review, but nor is the approved one still known to hold.
		return nil, cloudRefusal(CloudCodeSignIn, "the price this enclave was approved at cannot be checked: sign in to Google Cloud again")
	}
	pricePerHour := fields.PricePerHour
	fields.PricePerHour = stored.Action.GetEnclave().GetPricePerHour()
	if stored.Action.GetKind() != clear.GetKind() || stored.Action.GetEgressMode() != clear.GetEgressMode() ||
		!proto.Equal(stored.Action.GetEnclave(), fields) || fields.Region == "" {
		return nil, ErrSidecarGateDenied
	}
	opened, err := device.OpenActionDetail5(stored)
	if err != nil || !proto.Equal(opened, detail) {
		return nil, ErrSidecarGateDenied
	}
	if fields.PricePerHour == pricePerHour {
		return stored, nil
	}
	if pricePerHour == 0 || record.Prior != nil || record.Step != CloudStepNone || record.InviteCount != 0 {
		return nil, errCloudEnclavePrice
	}
	fields.PricePerHour, record.ApprovalId = pricePerHour, nil
	return device.SealActionDetail5(ctx, clear, detail)
}

// What the approval calls record's enclave: the name the person gave it (§16.3), then the stack and machine it is made of.
// The decision covers this text, so it does not carry over to another name.
func cloudEnclaveCardName(record *CloudStackRecord) string {
	machine := fmt.Sprintf("stack %s (%s, %d GiB)", record.StackId, record.MachineType, record.DataDiskGiB)
	if record.Name == "" {
		return machine
	}
	return record.Name + ", " + machine
}

// Persist the request before the first claim on the gate. A crash or
// pending decision must not cause a new enclave id, nonce or disclosure.
func (self *cloudCreateRun) approveEnclave(ctx context.Context, read *CloudStackRead) (*CloudStackRead, string, error) {
	wizard := self.wizard
	if wizard.args.Enclaves == nil {
		return read, "", cloudRefusal(CloudCodeEvidence, "this device cannot verify a cloud enclave")
	}
	record := cloneCloudStackRecord(read.Record)
	if err := self.makeEnclaveBootstrap(ctx, record); err != nil {
		return read, "", err
	}
	stored, err := self.reviewEnclave(ctx, record)
	if record.awaitsNext() && cloudRequestStale(err) {
		return read, "", errCloudRequestStale
	}
	if err != nil {
		return read, "", err
	}
	device := wizard.args.Sidecar
	record.EnclaveAction = bytes.Clone(stored.Bytes)
	persisted, err := wizard.keepPartial(ctx, read, record)
	if err != nil {
		return read, "", err
	}
	read = persisted
	if wizard.reopensStore(record) {
		// its card would lie in the storage that is closed: the person's yes at the opening stands in its place
		return read, "", nil
	}
	action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskNormal, nil, nil)
	if err != nil {
		return read, "", err
	}
	instruction, err := cloudEnclaveInstruction(device, record)
	if err != nil {
		return read, "", err
	}
	action.Effect = instruction
	err = device.Authorize(ctx, action, nil)
	pending := &ApprovalPendingError{}
	if errors.As(err, &pending) {
		partial := cloneCloudStackRecord(read.Record)
		partial.ApprovalId = &pending.ApprovalId
		waiting, err := wizard.keepPartial(ctx, read, partial)
		if err != nil {
			return read, "", err
		}
		return waiting, "approval", nil
	}
	if err != nil {
		return read, "", err
	}
	outcome := action.Outcome
	if outcome == nil || outcome.State != ApprovalOutcomeDone || outcome.Err != nil || !bytes.Equal(outcome.EffectRef, instruction.stack[:]) {
		return read, "", ErrSidecarGateDenied
	}
	self.effectKey = enclaveWireKey(outcome.effectKey)
	found, err := device.cloudCreateLookup(ctx, stored.Bytes, outcome.effectKey)
	if err != nil || !bytes.Equal(found.EffectRef, instruction.stack[:]) {
		return read, "", ErrSidecarGateDenied
	}
	if read.Record.Step == CloudStepNone && read.Record.ApprovalId != nil {
		ready := cloneCloudStackRecord(read.Record)
		ready.ApprovalId = nil
		written, err := wizard.keepPartial(ctx, read, ready)
		if err != nil {
			return read, "", err
		}
		read = written
	}
	return read, "", nil
}
