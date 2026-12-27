//go:build !ios_extension && !sidecar_http

// A member's decision about indexing their own stored mail (§11.10).
// The grant is portable between their devices, the verification is not.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A grant stored under compute.indexer_grant in the member's harness config.
// A move to a different provider or label always needs a new grant.
type EnclaveIndexerConsent struct {
	EnclaveId Id     `json:"enclave_id"`
	Provider  string `json:"provider"`
	Label     string `json:"label"`
}

// The review binds the member, mailbox and current incarnation in addition
// to the facts retained across a restart.
type EnclaveMailboxReview struct {
	Consent   EnclaveIndexerConsent
	MemberId  Id
	MailboxId Id
	SidecarId Id
	// The exact personal decision source on this device. Neither field is persisted in the grant.
	vaultId           Id
	networkId         Id
	disclosureVersion uint32
	// the disclosure that covers the reader: the tiers' page, or in a policy from before it the provider's own
	coveredBy       string
	needsDisclosure bool
}

// The member's local grant. Verify is the device's own fresh verification
// of the indexer's role, provider and label for this admitted subject.
// Check is ComputeDisclosureCheck.Check. Neither may rely on the caller's
// copy of a review or another member's previous result.
type EnclaveIndexerGrant struct {
	Seats    *EnclaveIndexerSeats
	Config   *MemberHarnessConfig
	Clock    Clock
	State    func() (*ConfigState, error)
	Services MailIndexerServices
	Receives func(Id) bool
	Verify   func(ctx context.Context, enclaveId Id, sidecarId Id) (EnclaveIndexerConsent, error)
	Check    func(ctx context.Context, disclosureId string) (*ComputeDisclosureVerdict, error)
	// Whether the enclave's tier is on and the tiers' page accepted (Sidecar.enclaveTierAllowed); nil asks nothing.
	Tier func(ctx context.Context, provider string, label ComputeLabel) (ModelTier, error)
	// EnclaveSettings.IndexerReviewTryCount. Zero is one try.
	Tries int
}

// An absent, stale, unverified or unacknowledged grant permits no seating.
var ErrEnclaveIndexerGrant = errors.New("review the network's mail indexer and grant it access to your mailbox")

// The member's own mailbox and a current, verified search indexer.
// No caller supplies a repo, and remote verification runs without locks.
func (self *EnclaveIndexerGrant) Review(ctx context.Context) (*EnclaveMailboxReview, error) {
	return self.review(ctx, false)
}

// Only a read-only preview may show a pending disclosure. A grant and every
// later mailbox use recheck the exact current version independently.
// Anybody's statement may move the log while the indexer is asked, so the
// whole check is made anew at the newest state, at most Tries times.
func (self *EnclaveIndexerGrant) review(ctx context.Context, preview bool) (*EnclaveMailboxReview, error) {
	for try := 1; ; try += 1 {
		review, err := self.reviewOnce(ctx, preview)
		if !errors.Is(err, ErrEnclaveSettingsConflict) || self.Tries <= try || ctx.Err() != nil {
			return review, err
		}
	}
}

// One whole check at one state: ErrEnclaveSettingsConflict where the log moved while the indexer was asked.
func (self *EnclaveIndexerGrant) reviewOnce(ctx context.Context, preview bool) (*EnclaveMailboxReview, error) {
	if self == nil || self.Config == nil || self.Clock == nil || self.State == nil || self.Services == nil ||
		self.Verify == nil || self.Check == nil {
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
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, ErrEnclaveIndexerGrant
	}
	now := self.Clock.Now().UnixMilli()
	actor, standing := state.standingSidecar(place.sidecarId, now)
	memberId, member := configRowMember(actor)
	if !standing || !member || memberId != place.memberId || configRowEnclave(actor) {
		return nil, ErrEnclaveIndexerGrant
	}
	indexer, ok := state.EnclaveIndexer(now, 0, self.Receives)
	if !ok || !indexer.HasRunning {
		return nil, ErrEnclaveIndexerGrant
	}
	acl, err := state.Acl()
	if err != nil || !acl.ConsentedFor(place.sidecarId, memberId) || !acl.ApprovalCapable(place.sidecarId) || acl.Suspended(place.sidecarId) ||
		acl.Suspended(memberId) || acl.Suspended(indexer.Running) {
		return nil, ErrEnclaveIndexerGrant
	}
	offered, opened := self.Services(indexer.Indexer())
	if !opened || !slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_SEARCH) {
		return nil, ErrEnclaveIndexerGrant
	}
	mailboxId, _, found := mailRepoOfKind(acl, protocol.RepoKind_REPO_KIND_MAILBOX, func(repo *protocol.AclRepo) bool {
		return mailRepoOwnedBy(repo, memberId)
	})
	if !found || mailboxId == place.vaultId {
		return nil, ErrEnclaveIndexerGrant
	}
	consent, err := self.Verify(ctx, indexer.EnclaveId, indexer.Running)
	if err != nil {
		return nil, err
	}
	if consent.EnclaveId != indexer.EnclaveId || consent.Provider == "" || (consent.Provider == EnclaveProviderCathedral) != (consent.Label == "") {
		return nil, ErrEnclaveIndexerGrant
	}
	if self.Tier != nil {
		// no mail goes to an enclave whose tier is off, a grant from before that included
		if _, err := self.Tier(ctx, consent.Provider, ComputeLabel(consent.Label)); err != nil {
			return nil, err
		}
	}
	disclosureId := "enclave:" + consent.Provider
	verdict, err := self.Check(ctx, disclosureId)
	if err != nil {
		return nil, err
	}
	if verdict == nil || verdict.Id != disclosureId || !verdict.Asks || verdict.Version == 0 || verdict.Scope != ComputeDisclosureScopePerson ||
		(consent.Provider == EnclaveProviderCathedral && verdict.Version < 2) {
		return nil, ErrEnclaveIndexerGrant
	}
	needsDisclosure := !verdict.Covered || verdict.Acknowledged < verdict.Version
	coveredBy, coveredVersion := disclosureId, verdict.Version
	if verdict.Page != nil {
		if !verdict.Covered {
			return nil, verdict.Required("")
		}
		// the version accepted, which the grace of a newer one may still cover
		coveredBy, coveredVersion = verdict.Page.Id, verdict.Page.Acknowledged
	}
	if needsDisclosure && !preview {
		return nil, ErrEnclaveIndexerGrant
	}
	latest, err := self.State()
	if err != nil {
		return nil, err
	}
	if latest == nil || latest.n != state.n || latest.chain != state.chain {
		return nil, ErrEnclaveSettingsConflict
	}
	if _, standing := latest.standingSidecar(indexer.Running, self.Clock.Now().UnixMilli()); !standing {
		return nil, ErrEnclaveIndexerGrant
	}
	return &EnclaveMailboxReview{
		Consent: consent, MemberId: memberId, MailboxId: mailboxId, SidecarId: indexer.Running,
		vaultId: place.vaultId, networkId: state.NetworkId(), disclosureVersion: coveredVersion, coveredBy: coveredBy, needsDisclosure: needsDisclosure,
	}, nil
}

// A config write can retry over a newer version. The member's personal
// disclosure acknowledgment must still be in that same file.
func (self *EnclaveMailboxReview) acknowledged(read *MemberHarnessConfigRead) bool {
	acks := readComputeDisclosureAcks(read)
	return read.VaultId == self.vaultId && acks.Gap == "" && acks.Versions[self.coveredBy] >= self.disclosureVersion
}

// Rechecks the exact review after the member confirms on this device.
// Refuse a harness ancestor before resolving a mailbox or calling Verify.
func (self *EnclaveIndexerGrant) Grant(ctx context.Context, review EnclaveMailboxReview, actor *MemberHarnessConfigUpdateArgs) error {
	if err := checkHarnessConfigConfirmation(actor); err != nil {
		return err
	}
	current, err := self.Review(ctx)
	if err != nil {
		return err
	}
	if *current != review {
		return ErrEnclaveIndexerGrant
	}
	return self.writeGrant(ctx, current, actor)
}

// The caller authenticated the person and rechecked this exact review.
// Keep the acknowledgment check inside each compare-and-set attempt.
func (self *EnclaveIndexerGrant) writeGrant(ctx context.Context, current *EnclaveMailboxReview, actor *MemberHarnessConfigUpdateArgs) error {
	value, err := json.Marshal(current.Consent)
	if err != nil {
		return err
	}
	_, err = self.Config.Update(ctx, actor, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if !current.acknowledged(read) {
			return nil, ErrEnclaveIndexerGrant
		}
		return []*MemberHarnessConfigEdit{{Path: []string{"compute", "indexer_grant"}, Value: value}}, nil
	})
	if err != nil {
		return err
	}
	return self.seat(ctx, current)
}

// Reads the saved decision only after verifying this incarnation. A different
// device of the same member may repeat that verification after a restart.
func (self *EnclaveIndexerGrant) Mailbox(ctx context.Context) (*EnclaveMailboxReview, error) {
	current, err := self.Review(ctx)
	if err != nil {
		return nil, err
	}
	read, err := self.Config.Read(ctx)
	if err != nil {
		return nil, err
	}
	raw, ok := read.Key("compute", "indexer_grant")
	var saved EnclaveIndexerConsent
	if !ok || !current.acknowledged(read) || json.Unmarshal(raw, &saved) != nil || saved != current.Consent {
		return nil, ErrEnclaveIndexerGrant
	}
	return current, nil
}

// Withdraws the decision locally even if the provider is offline. A retry
// for an old disclosure cannot silently revoke a subsequent different grant.
func (self *EnclaveIndexerGrant) Revoke(ctx context.Context, reviewed EnclaveIndexerConsent, actor *MemberHarnessConfigUpdateArgs) error {
	if err := checkHarnessConfigConfirmation(actor); err != nil {
		return err
	}
	if self == nil || self.Config == nil || reviewed.EnclaveId == (Id{}) {
		return ErrEnclaveIndexerGrant
	}
	_, err := self.Config.Update(ctx, actor, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		raw, ok := read.Key("compute", "indexer_grant")
		if !ok {
			return nil, nil
		}
		var held EnclaveIndexerConsent
		if json.Unmarshal(raw, &held) != nil || reviewed != held {
			return nil, ErrEnclaveIndexerGrant
		}
		return []*MemberHarnessConfigEdit{{Path: []string{"compute", "indexer_grant"}}}, nil
	})
	if err != nil {
		return err
	}
	return self.unseat(ctx, reviewed.EnclaveId)
}
