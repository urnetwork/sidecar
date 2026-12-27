//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	BrowserAdmissionPage       = "page"
	BrowserAdmissionMemberPage = "member_page"
	BrowserAdmissionBurner     = "burner"
)

var ErrBrowserAdmissionConfirmation = errors.New("compare the browser safety number and confirm the displayed admission on the consented device")

// The terms and safety number shown on the consenting device, scoped to its network and member.
type BrowserAdmissionPreview struct {
	Terms        BrowserAdmissionTerms `json:"terms"`
	SafetyNumber string                `json:"safety_number"`
	NetworkId    Id                    `json:"network_id"`
	MemberId     Id                    `json:"member_id"`
	// The member's closed browsers that this also signs out, nil for none: the person reads them before the yes, and
	// ConfirmBrowserAdmission signs out exactly these (identity_signs_out.go).
	SignsOut *SidecarSignsOut `json:"signs_out,omitempty"`
}

// Encodes the mode, mailbox and expiry in the order used to derive the approval item's id.
func (terms *BrowserAdmissionTerms) identityBytes() []byte {
	value := append([]byte(terms.Mode), terms.MailboxId.Bytes()...)
	return binary.BigEndian.AppendUint64(value, uint64(terms.NotAfterMs))
}

// Context key for the terms the person confirmed on the consenting device.
type browserAdmissionConfirmation struct{}

// Only a live mailbox owned by the authenticated member is available for the burner's one explicit share.
func (authority *ConfigAuthority) BrowserMailbox(memberId, mailboxId Id) *protocol.AclRepo {
	state := authority.client.State()
	if state == nil {
		return nil
	}
	repo := state.Repo(mailboxId)
	if repo == nil || repo.GetKind() != protocol.RepoKind_REPO_KIND_MAILBOX || !bytes.Equal(repo.GetOwnerMemberId(), memberId.Bytes()) || !aclRepoRowStands(repo) {
		return nil
	}
	return repo
}

// Looks up a live mailbox owned by the member sharing it with a burner.
type browserMailboxAuthority interface {
	BrowserMailbox(Id, Id) *protocol.AclRepo
}

// A competing admission or a refused act must never release the contingent OwnerConfirm or EvsShare.
// The sealed dependency survives both an interrupted post and the follower catching up after restart.
func (self *Sidecar) checkBrowserAdmissionDependency(ctx context.Context, dependency *browserAdmissionDependency) error {
	authority := self.authority()
	if authority == nil {
		return ErrSidecarActPending
	}
	admitted := authority.Admission(dependency.target)
	if admitted == nil {
		if follower, ok := authority.(interface{ CatchUp(context.Context) error }); ok {
			if err := follower.CatchUp(ctx); err != nil {
				return err
			}
			admitted = authority.Admission(dependency.target)
		}
	}
	if admitted == nil || admitted.Row == nil {
		return ErrSidecarActPending
	}
	if admitted.Row.GetRevokedAt() != 0 || !bytes.Equal(admitted.Row.GetAdmissionSha256(), dependency.digest[:]) {
		return ErrSidecarActRefused
	}
	return nil
}

// Each ephemeral identity has one mailbox grant, with the expiry the person first approved.
// The sealed approval item survives a restart between landing the admission and landing the share.
func (record *sidecarAlarmRecord) browserItem(target, member Id, key []byte) *sidecarApprovalRecord {
	for _, item := range record.Items {
		if item.Browser != nil && item.SidecarId != nil && *item.SidecarId == target && item.MemberId != nil &&
			*item.MemberId == member && bytes.Equal(item.IdentityPublicKey, key) && item.Decision != SidecarDecisionDeny {
			return item
		}
	}
	return nil
}

// Reads the saved approval item for this member, browser sidecar and identity key.
func (self *Sidecar) previousBrowserApproval(target, member Id, key []byte) (*sidecarApprovalRecord, error) {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return nil, err
	}
	return record.browserItem(target, member, key), nil
}

// Resolves the browser's binding and allowed terms, preserving the original mailbox and expiry on burner retries.
func (self *Sidecar) browserAdmissionRequest(ctx context.Context, target Id, terms BrowserAdmissionTerms) (*SidecarAdmissionRequest, string, error) {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil || authority.Pin() == nil {
		return nil, "", ErrSidecarActNoAuthority
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok || !self.consentedFor(authority, own.MemberId) || target == identity.SidecarId {
		return nil, "", ErrSidecarApprovalAuthority
	}
	caps := uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	bindingMode := terms.Mode
	switch terms.Mode {
	case BrowserAdmissionPage, BrowserAdmissionMemberPage:
		if terms.MailboxId != (Id{}) || terms.NotAfterMs != 0 {
			return nil, "", ErrSidecarApiArgs
		}
		if terms.Mode == BrowserAdmissionMemberPage {
			// Api checks the same top-level browser binding for both tiers of browser authority.
			// The member-only capability is selected by the consenting device's confirmed act, and says what the device
			// is whatever its binding says of it.
			bindingMode = BrowserAdmissionPage
			caps = configCapabilityBrowser
		}
	case BrowserAdmissionBurner:
		mail, ok := authority.(browserMailboxAuthority)
		if terms.NotAfterMs <= self.clock.Now().UnixMilli() || terms.MailboxId == (Id{}) || !ok || mail.BrowserMailbox(own.MemberId, terms.MailboxId) == nil {
			return nil, "", ErrSidecarApprovalAuthority
		}
		caps = 0 // The ephemeral ceiling includes its own ReaderKey and the explicitly shared mailbox.
	default:
		return nil, "", ErrSidecarApiArgs
	}
	binding, err := self.sidecarApi.browserAdmissionBinding(ctx, identity.NetworkId, target, bindingMode)
	if err != nil {
		return nil, "", err
	}
	if previous, err := self.previousBrowserApproval(target, own.MemberId, binding.IdentityPublicKey); err != nil {
		return nil, "", err
	} else if previous != nil {
		retained := previous.Browser
		if retained.Mode != terms.Mode {
			return nil, "", ErrSidecarApprovalAuthority
		}
		if terms.Mode == BrowserAdmissionBurner {
			if retained.MailboxId != terms.MailboxId || retained.NotAfterMs > terms.NotAfterMs || retained.NotAfterMs <= self.clock.Now().UnixMilli() {
				return nil, "", ErrSidecarApprovalAuthority
			}
			terms = *retained
		}
	}
	if terms.Mode != BrowserAdmissionBurner {
		if admitted := authority.Admission(target); admitted != nil && (admitted.Row == nil ||
			admitted.Row.GetRevokedAt() != 0 || admitted.MemberId != own.MemberId || admitted.Ephemeral ||
			len(admitted.TagIds) != 0 || admitted.Row.GetCapabilities() != caps ||
			!bytes.Equal(admitted.IdentityKey, binding.IdentityPublicKey)) {
			return nil, "", ErrSidecarApprovalAuthority
		}
	}
	genesisSha256, err := self.followedGenesis()
	if err != nil {
		return nil, "", err
	}
	number, err := SafetyNumber(genesisSha256, binding.IdentityKeySha256())
	if err != nil {
		return nil, "", err
	}
	return &SidecarAdmissionRequest{SidecarId: target, MemberId: own.MemberId, IdentityPublicKey: binding.IdentityPublicKey,
		Capabilities: caps, browser: &terms}, number, nil
}

// Verifies the current binding and computes the safety number from the signer's own genesis anchor.
func (self *Sidecar) PreviewBrowserAdmission(ctx context.Context, target Id, terms BrowserAdmissionTerms) (*BrowserAdmissionPreview, error) {
	request, number, err := self.browserAdmissionRequest(ctx, target, terms)
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	return &BrowserAdmissionPreview{Terms: *request.browser, SafetyNumber: number, NetworkId: identity.NetworkId, MemberId: request.MemberId,
		SignsOut: self.browserSignsOut(ctx, target, request.MemberId, request.browser)}, nil
}

// Rechecks the displayed network, member, safety number and terms before completing the admission.
func (self *Sidecar) ConfirmBrowserAdmission(ctx context.Context, target Id, preview BrowserAdmissionPreview, check SidecarPresenceCheck) (err error) {
	terms := preview.Terms
	alreadyConfirmed := false
	if terms.Mode == BrowserAdmissionMemberPage {
		defer func() {
			if !alreadyConfirmed {
				self.logMemberPageAdmission(err, ctx.Err() != nil)
			}
		}()
	}
	request, actual, err := self.browserAdmissionRequest(ctx, target, terms)
	if err != nil {
		return err
	}
	identity := self.currentIdentity()
	if identity == nil || identity.NetworkId != preview.NetworkId || request.MemberId != preview.MemberId ||
		actual != preview.SafetyNumber || *request.browser != terms {
		return ErrBrowserAdmissionConfirmation
	}
	authority := self.authority()
	if authority == nil {
		return ErrSidecarActNoAuthority
	}
	ctx = self.letsInDevice(WithSignsOutShown(ctx, preview.SignsOut.Ids()), sidecarLetIn{deviceId: target, number: actual}, nil)
	existing := authority.Admission(target)
	wasAdmitted := existing != nil
	if existing == nil {
		previous, err := self.previousBrowserApproval(target, request.MemberId, request.IdentityPublicKey)
		if err != nil {
			return err
		}
		if previous != nil && previous.Decided && previous.Decision == SidecarDecisionApprove {
			// A previous decision already signed this act. A lost response or a daemon
			// restart before the follower was installed can leave its bytes waiting.
			if err := self.PostPendingStatements(ctx); err != nil && !errors.Is(err, ErrSidecarActPending) {
				return err
			}
			if follower, ok := authority.(interface{ CatchUp(context.Context) error }); ok {
				if err := follower.CatchUp(ctx); err != nil {
					return err
				}
			}
			existing = authority.Admission(target)
			if existing == nil {
				return ErrSidecarActPending
			}
		}
	}
	if existing != nil {
		if existing.Row == nil || existing.Row.GetRevokedAt() != 0 || existing.MemberId != request.MemberId ||
			len(existing.TagIds) != 0 || existing.Row.GetCapabilities() != request.Capabilities || existing.Row.GetNotAfter() != terms.NotAfterMs ||
			!bytes.Equal(existing.IdentityKey, request.IdentityPublicKey) {
			return ErrSidecarApprovalAuthority
		}
		if terms.Mode == BrowserAdmissionBurner {
			if !existing.Ephemeral {
				return ErrSidecarApprovalAuthority
			}
			return self.completeBrowserBurner(ctx, request, existing.Row, check)
		}
		if existing.Ephemeral {
			return ErrSidecarApprovalAuthority
		}
		if existing.Row.GetOwnerConfirmedAt() != 0 && authority.Consented(target, request.MemberId) {
			// A retry can finish the pending post above, even with nothing left to sign here.
			alreadyConfirmed = wasAdmitted
			return nil
		}
		return self.runAdmissionAct(ctx, SidecarActConfirmed, check, request.MemberId, &target, bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: target.Bytes()}, nil)
	}
	item, err := self.OpenAdmission(request)
	if err != nil {
		return err
	}
	return self.DecideApproval(context.WithValue(ctx, browserAdmissionConfirmation{}, &terms), item, SidecarDecisionApprove, SidecarActConfirmed, check)
}

// Matches the landed burner admission to the saved approval and finishes the mailbox share if it is still missing.
func (self *Sidecar) completeBrowserBurner(ctx context.Context, request *SidecarAdmissionRequest, row *bridge.SidecarRow, check SidecarPresenceCheck) error {
	item, err := self.previousBrowserApproval(request.SidecarId, request.MemberId, request.IdentityPublicKey)
	if err != nil {
		return err
	}
	identity := self.currentIdentity()
	if item == nil || *item.Browser != *request.browser || identity == nil ||
		!slices.ContainsFunc(row.GetAdmissionSigners(), func(signer []byte) bool { return bytes.Equal(signer, identity.SidecarId.Bytes()) }) {
		return ErrSidecarApprovalAuthority
	}
	authority, ok := self.authority().(browserMailboxAuthority)
	if !ok {
		return ErrSidecarApprovalAuthority
	}
	repo := authority.BrowserMailbox(request.MemberId, request.browser.MailboxId)
	if repo == nil {
		return ErrSidecarApprovalAuthority
	}
	for _, revoked := range repo.GetRevokes() {
		if bytes.Equal(revoked.GetSubject(), request.SidecarId.Bytes()) {
			return ErrSidecarApprovalAuthority
		}
	}
	for _, share := range repo.GetShares() {
		if bytes.Equal(share.GetSubject(), request.SidecarId.Bytes()) {
			if share.GetExpires() != request.browser.NotAfterMs || !bytes.Equal(share.GetSigner(), identity.SidecarId.Bytes()) {
				return ErrSidecarApprovalAuthority
			}
			return nil
		}
	}
	// Reuse the original signature while its acknowledgement is outstanding.
	pending, err := self.pendingStatements()
	if err != nil {
		return err
	}
	for _, statement := range pending {
		var signed bridge.Signed
		var share protocol.EvsShare
		if proto.Unmarshal(statement.signed, &signed) == nil && bridge.SignedType(signed.GetType()) == bridge.SignedType_SIGNED_EVS_SHARE &&
			proto.Unmarshal(signed.GetBody(), &share) == nil && bytes.Equal(share.GetRepoId(), request.browser.MailboxId.Bytes()) &&
			bytes.Equal(share.GetSubject(), request.SidecarId.Bytes()) && share.GetExpires() == request.browser.NotAfterMs {
			_, err := self.postPendingInOrder(ctx, statement)
			return err
		}
	}
	// The commit may have been interrupted while writing its second local record.
	return self.runOneStatement(ctx, SidecarActConfirmed, check, bridge.SignedType_SIGNED_EVS_SHARE, request.burnerShare())
}

// Builds the expiring share for the approved mailbox and browser sidecar.
func (request *SidecarAdmissionRequest) burnerShare() *protocol.EvsShare {
	return &protocol.EvsShare{RepoId: request.browser.MailboxId.Bytes(), Subject: request.SidecarId.Bytes(), Expires: request.browser.NotAfterMs}
}

// Submits the ephemeral admission and its dependent mailbox share in one act.
func (self *Sidecar) admitBrowserBurner(ctx context.Context, request *SidecarAdmissionRequest, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	terms := request.browser
	act.browserTarget = &request.SidecarId
	if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{NetworkId: act.identity.NetworkId.Bytes(),
		SidecarId: request.SidecarId.Bytes(), IdentityPublicKey: request.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble,
		MemberId: request.MemberId.Bytes(), Ephemeral: true, NotAfter: terms.NotAfterMs}); err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_EVS_SHARE, request.burnerShare()); err != nil {
		return err
	}
	_, err = act.Run(ctx, check)
	return err
}

// A browser's opt-in eligibility lookup. An older API can ignore the query, so only a positive reply
// naming the requested mode can be used to open an admission. The signed binding is checked locally.
func (self *SidecarApi) browserAdmissionBinding(ctx context.Context, networkId, target Id, mode string) (*SidecarIdentityBinding, error) {
	if mode != BrowserAdmissionPage && mode != BrowserAdmissionBurner || target == (Id{}) {
		return nil, ErrSidecarApiArgs
	}
	reply := &sidecarIdentityReply{}
	const route = "GET /sidecar/identity/<sidecar_id>"
	err := self.sendJson(ctx, &sidecarApiRequest{route: route, operation: "identity", method: "GET", bearer: true,
		url: self.settings.ApiUrl + "/sidecar/identity/" + target.String() + "?browser_admission=" + mode}, nil, reply)
	if err != nil {
		return nil, err
	}
	if reply.BrowserAdmission != mode || reply.SidecarId == nil || *reply.SidecarId != target || reply.Status != "active" || reply.IdentityAlg != configIdentityAlgDouble {
		return nil, ErrSidecarApiReply
	}
	binding, err := VerifySidecarIdentityBinding(reply.Binding)
	if err != nil || binding.NetworkId != networkId || binding.SidecarId != target || !bytes.Equal(reply.IdentityPublicKey, binding.IdentityPublicKey) {
		return nil, ErrSidecarApiReply
	}
	return binding, nil
}
