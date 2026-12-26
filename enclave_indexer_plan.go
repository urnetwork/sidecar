//go:build !ios_extension && !sidecar_http

// The member's grant or withdrawal (§11.10). An app or CLI shows a plan
// containing only the selected mailbox, current reader and disclosure.
// Withdrawal reads the member's own settings without contacting the indexer.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
)

// A public review never includes a vault key or any message. A withdrawal
// names the stored decision, even if there is no longer a running reader.
type EnclaveMailboxPlan struct {
	NetworkId         Id                    `json:"network_id"`
	MemberId          Id                    `json:"member_id"`
	MailboxId         Id                    `json:"mailbox_id"`
	SidecarId         Id                    `json:"sidecar_id"`
	Consent           EnclaveIndexerConsent `json:"consent"`
	DisclosureVersion uint32                `json:"disclosure_version,omitempty"`
	NeedsDisclosure   bool                  `json:"needs_disclosure,omitempty"`
	Revoke            bool                  `json:"revoke,omitempty"`
}

// Expose the review without the private source used to verify the write.
func (self *EnclaveMailboxReview) plan() EnclaveMailboxPlan {
	return EnclaveMailboxPlan{
		NetworkId: self.networkId, MemberId: self.MemberId, MailboxId: self.MailboxId, SidecarId: self.SidecarId,
		Consent: self.Consent, DisclosureVersion: self.disclosureVersion, NeedsDisclosure: self.needsDisclosure,
	}
}

// Review a proposed grant against the current admission or read the exact
// decision to withdraw. A harness process cannot even initiate verification.
func (self *EnclaveIndexerGrant) Plan(ctx context.Context, revoke bool, harnessAncestor bool) (*EnclaveMailboxPlan, error) {
	if harnessAncestor {
		return nil, ErrHarnessConfigRefused
	}
	if !revoke {
		review, err := self.review(ctx, true)
		if err != nil {
			return nil, err
		}
		plan := review.plan()
		return &plan, nil
	}
	if self == nil || self.Config == nil || self.State == nil {
		return nil, ErrEnclaveIndexerGrant
	}
	place, _, err := self.Config.place()
	if err != nil {
		return nil, err
	}
	if place == nil || !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrHarnessConfigRefused
	}
	state, err := self.State()
	if err != nil {
		return nil, err
	}
	read, err := self.Config.Read(ctx)
	if err != nil {
		return nil, err
	}
	if state == nil || read.Gap != "" || read.VaultId != place.vaultId {
		return nil, ErrEnclaveIndexerGrant
	}
	raw, ok := read.Key("compute", "indexer_grant")
	var held EnclaveIndexerConsent
	if !ok {
		access, err := self.access()
		if err != nil {
			return nil, err
		}
		indexer, found := access.state.EnclaveIndexer(access.now, 0, nil)
		if !found || access.state.NetworkId() != state.NetworkId() {
			return nil, ErrEnclaveIndexerGrant
		}
		if len(access.readers(indexer.EnclaveId)) == 0 && self.covered(ctx, access, false) == nil {
			return nil, ErrEnclaveIndexerGrant
		}
		return &EnclaveMailboxPlan{NetworkId: state.NetworkId(), MemberId: place.memberId, MailboxId: access.mailboxId,
			Consent: EnclaveIndexerConsent{EnclaveId: indexer.EnclaveId}, Revoke: true}, nil
	}
	if json.Unmarshal(raw, &held) != nil || held.EnclaveId == (Id{}) || held.Provider == "" {
		return nil, ErrEnclaveIndexerGrant
	}
	return &EnclaveMailboxPlan{NetworkId: state.NetworkId(), MemberId: place.memberId, Consent: held, Revoke: true}, nil
}

// A confirmation cannot survive a changed role, reader, disclosure, member or
// network. The actual grant uses a fresh private review, never the caller's.
func (self *EnclaveIndexerGrant) Confirm(ctx context.Context, plan EnclaveMailboxPlan, actor *MemberHarnessConfigUpdateArgs) error {
	if err := checkHarnessConfigConfirmation(actor); err != nil {
		return err
	}
	if plan.Revoke {
		current, err := self.Plan(ctx, true, false)
		if err != nil {
			return err
		}
		if *current != plan {
			return ErrEnclaveIndexerGrant
		}
		return self.Revoke(ctx, plan.Consent, actor)
	}
	review, err := self.Review(ctx)
	if err != nil {
		return err
	}
	plan.NeedsDisclosure = false
	if review.plan() != plan {
		return ErrEnclaveIndexerGrant
	}
	return self.writeGrant(ctx, review, actor)
}

// Only the member device's own verifier may identify a reader. Its methods
// must not trust a broker or another member's previous verification.
type EnclaveIndexerVerification struct {
	Services MailIndexerServices
	Receives func(Id) bool
	Verify   func(ctx context.Context, enclaveId Id, sidecarId Id) (EnclaveIndexerConsent, error)
}

// The device's current verifier. All calls run outside the lock.
type enclaveMailboxComponent struct {
	stateLock    sync.Mutex
	verification *EnclaveIndexerVerification
}

// Keep per-device verification separate from the host's provider account.
const enclaveMailboxComponentName = "enclave-mailbox"

// Install the device component, which by default permits withdrawal alone.
func init() {
	registerComputeComponent(enclaveMailboxComponentName, func(sidecar *Sidecar) (*enclaveMailboxComponent, error) {
		return &enclaveMailboxComponent{}, nil
	}, nil)
}

// Binds the local evidence verifier, signed services and receipt judgment.
func (self *Sidecar) InstallEnclaveIndexerVerification(verification EnclaveIndexerVerification) (func(), error) {
	if verification.Verify == nil || verification.Services == nil || verification.Receives == nil {
		return nil, ErrEnclaveIndexerGrant
	}
	component, err := sidecarComputeComponent[enclaveMailboxComponent](self, enclaveMailboxComponentName)
	if err != nil {
		return nil, err
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if component.verification != nil {
		return nil, errors.New("this device already verifies its indexer")
	}
	component.verification = &verification
	return func() {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		if component.verification == &verification {
			component.verification = nil
		}
	}, nil
}

// Whether an enclave may be given the network's mail from this device: the setting is on, and this device can check
// such a reader itself.
func (self *Sidecar) enclaveMailOpen() bool {
	if self.settings == nil || self.settings.Enclave == nil || !self.settings.Enclave.IndexerMail {
		return false
	}
	component, err := sidecarComputeComponent[enclaveMailboxComponent](self, enclaveMailboxComponentName)
	if err != nil {
		return false
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	return component.verification != nil
}

// An offline withdrawal still reads the member's own local decision. The
// absence of a verifier or disclosure service never permits a new reader.
func (self *Sidecar) EnclaveIndexerGrant() (*EnclaveIndexerGrant, error) {
	config, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	component, err := sidecarComputeComponent[enclaveMailboxComponent](self, enclaveMailboxComponentName)
	if err != nil {
		return nil, err
	}
	grant := &EnclaveIndexerGrant{Seats: self.enclaveIndexerSeats(), Config: config, State: self.verifiedConfigState, Clock: self.clock}
	component.stateLock.Lock()
	verification := component.verification
	component.stateLock.Unlock()
	if verification == nil {
		return grant, nil
	}
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return grant, nil
	}
	grant.Check, grant.Services, grant.Receives, grant.Verify = check.Check, verification.Services, verification.Receives, verification.Verify
	grant.Tier = self.enclaveTierAllowed
	return grant, nil
}
