//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

// ErrCloudIndexerSerial means a cloud VM's serial identity is missing or does
// not match the sidecar's signed enrollment binding and this network's anchor.
var ErrCloudIndexerSerial = errors.New("the cloud indexer's serial identity could not be verified")

var (
	// ErrCloudIndexerAdmissionDenied is the retained terminal refusal for this exact VM identity.
	ErrCloudIndexerAdmissionDenied = errors.New("the cloud indexer's admission was denied")
	// ErrCloudIndexerAdmissionDecided means the local approval no longer awaits a decision.
	// It is not proof that the signed admission reached the verified config.
	ErrCloudIndexerAdmissionDecided = errors.New("the cloud indexer's admission already has a local decision")
	// api gave no answer for the VM's identity, which says nothing of the VM: the next look asks again.
	errCloudIdentityUnread = errors.New("the cloud indexer's identity could not be read now")
)

// Prepares a same-member approval for the native wizard's plain VM (D-CORE-26).
// The caller must read the values from that VM's authenticated cloud serial endpoint.
// A person confirms the returned approval through the usual approval surface.
// This step neither signs an admission nor grants authority over the VM.
func (self *Sidecar) OpenCloudIndexerAdmission(ctx context.Context, serialId Id, serialNumber string) (Id, error) {
	if serialId == (Id{}) || len(serialNumber) != sidecarSafetyNumberDigitCount {
		return Id{}, ErrCloudIndexerSerial
	}
	for i := range len(serialNumber) {
		if serialNumber[i] < '0' || '9' < serialNumber[i] {
			return Id{}, ErrCloudIndexerSerial
		}
	}
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil || authority.Pin() == nil {
		return Id{}, ErrSidecarActNoAuthority
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok || !self.consentedFor(authority, own.MemberId) || serialId == identity.SidecarId {
		return Id{}, ErrSidecarApprovalAuthority
	}
	if authority.Admission(serialId) != nil {
		return Id{}, ErrSidecarApprovalAuthority
	}

	record, err := self.sidecarApi.GetIdentity(ctx, serialId, 0)
	if err != nil {
		if bundleReadUnanswered(err) {
			return Id{}, fmt.Errorf("%w: %w", errCloudIdentityUnread, err)
		}
		return Id{}, err
	}
	if record.Status != "active" || record.IdentityAlg != configIdentityAlgDouble {
		return Id{}, ErrCloudIndexerSerial
	}
	binding, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil || binding.NetworkId != identity.NetworkId || binding.SidecarId != serialId ||
		!bytes.Equal(record.IdentityPublicKey, binding.IdentityPublicKey) {
		return Id{}, ErrCloudIndexerSerial
	}
	genesisSha256, err := self.followedGenesis()
	if err != nil {
		return Id{}, err
	}
	number, err := SafetyNumber(genesisSha256, binding.IdentityKeySha256())
	if err != nil || number != serialNumber {
		return Id{}, ErrCloudIndexerSerial
	}
	// Recheck against the live authority before the lookup's result is used.
	current, live := self.currentIdentity(), self.authority()
	if current == nil || current.SidecarId != identity.SidecarId || current.NetworkId != identity.NetworkId ||
		live == nil || !self.consentedFor(live, own.MemberId) || live.Admission(serialId) != nil {
		return Id{}, ErrSidecarApprovalAuthority
	}
	request := &SidecarAdmissionRequest{
		SidecarId: serialId, MemberId: own.MemberId, IdentityPublicKey: binding.IdentityPublicKey,
	}
	approvalId, err := self.OpenAdmission(request)
	if err != nil {
		return Id{}, err
	}
	return self.cloudIndexerPendingAdmission(approvalId, request)
}

// The ordinary admission store deduplicates on identity even after a decision.
// Report the retained outcome on replay rather than offering a stale handle.
func (self *Sidecar) cloudIndexerPendingAdmission(approvalId Id, request *SidecarAdmissionRequest) (Id, error) {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return Id{}, err
	}
	for _, item := range record.Items {
		if item.ItemId != approvalId {
			continue
		}
		// The ordinary item's ID alone does not bind membership or capabilities.
		if item.Kind != SidecarApprovalAdmission || item.SidecarId == nil || *item.SidecarId != request.SidecarId ||
			item.MemberId == nil || *item.MemberId != request.MemberId || !bytes.Equal(item.IdentityPublicKey, request.IdentityPublicKey) ||
			item.Capabilities != 0 || item.Browser != nil {
			return Id{}, ErrSidecarApprovalAuthority
		}
		if !item.Decided {
			return approvalId, nil
		}
		if item.Decision == SidecarDecisionDeny {
			return Id{}, ErrCloudIndexerAdmissionDenied
		}
		return Id{}, ErrCloudIndexerAdmissionDecided
	}
	return Id{}, ErrSidecarApprovalUnknown
}
