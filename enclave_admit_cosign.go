//go:build !ios_extension && !sidecar_http

// The cosign of an agents' enclave's admission where self_admit is off (DESIGN-COMPUTE §11.4; Appendix D's §7.9 row;
// QD-1533): the open PROPOSAL_KIND_ENCLAVE proposal its sponsor's device filed (EnclaveAdmitter.Admit), which one cosign
// by an Owner's, Admin's or IT admin's device completes.
//
//	card     PreviewEnclaveAdmitProposal reads the proposal's row at the newest verified state (PendingProposal): only an
//	         open proposal of the enclave kind carrying a SidecarAdmit with capability bit 3 is one, any other, a closed
//	         or an expired one answering ErrEnclaveAdmitProposalUnknown. It names what a cosign admits from the log's
//	         bytes alone, ids and times, never text anyone typed: the incarnation, its identity key's hash, its sponsor,
//	         the enclave's own tag and the admission's not_after, who proposed it and when it expires; and Text, the
//	         card's words, which say the incarnation becomes one of the sponsor's devices, reaching what theirs reach
//	         and holding none of their authority (§11.4's One of the sponsor's devices)
//	cosign   CosignEnclaveAdmitProposal reads the row again, so a proposal that closed or expired since signs nothing,
//	         and signs AuthorityCosign{proposal_id} as an act on a person's confirmation alone (D-CORE-13), under its
//	         presence check where the log covers it. This device must be approval-capable (untagged, so no
//	         incarnation, neither read_only nor ephemeral, and agreed to by its person), never the incarnation it admits
//	         and never a signer already (ErrEnclaveAdmitCosigner); whether its member's role admits, an Owner's, Admin's
//	         or IT admin's, is the verifier's rule (config_authority.go), which then judges the admission whole by the
//	         enclave rule, and this device does not judge it a second way
//
// A person reads the waiting admission among the changes that wait for signatures (TeamAccessProposal, the change
// TeamAccessChangeEnclaveAdmit) and signs it there: CosignTeamProposal holds the signature to what they read and comes
// here, for ur, the daemon's callers, the page and the phones alike. Nothing here creates, derives or unwraps a key, and
// nothing linearizes but the act's own signing. Safe for concurrent use: everything is read per call.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No open enclave admission proposal has that id at the newest verified state: it closed, expired, proposes
	// something else or was never seen. Nothing was signed.
	ErrEnclaveAdmitProposalUnknown = errors.New("no open enclave admission proposal has that id")
	// This device may not cosign the admission: it is no approval-capable device, it is the incarnation the proposal
	// admits, or it signed the proposal already. Nothing was signed.
	ErrEnclaveAdmitCosigner = errors.New("this device may not cosign the enclave admission")
)

// An open enclave admission proposal as an Owner's, Admin's or IT admin's device shows it before its person decides.
type EnclaveAdmitProposal struct {
	// §7.9's 32-byte proposal_id, which the cosign names.
	ProposalId []byte
	// The incarnation's sidecar, and the hash of the identity key its evidence bound (bridge.SigningKeyHash, the
	// 32 bytes EnclavePublicKeys and its row hold; QD-1736).
	SidecarId               Id
	IdentityPublicKeySha256 []byte
	// The sponsor: the member the admission names, whose device the incarnation becomes.
	SponsorMemberId Id
	// tag:enclave-<id>'s atom, the enclave's own tag, which every grant to the enclave names.
	EnclaveTagId Id
	// The admission's not_after: its image profile's expires.
	NotAfter time.Time
	// Who signed so far, the sponsor's device first: each a sidecar_id's 16 bytes.
	Signers [][]byte
	// The entry that carried the proposal, and when it expires with no cosign.
	ProposedAt       uint64
	ProposalNotAfter time.Time
	// Set from the log, never by the caller: this device's cosign needs its presence check.
	Presence bool
	// The card's words, built around the ids above.
	Text string
}

// The card of the open enclave admission proposal proposalId names. ErrEnclaveAdmitProposalUnknown for any other id;
// ErrSidecarDevicesPrecondition while Locked or Unenrolled; ErrSidecarActNoAuthority while no verified state is
// installed. Signs nothing.
func (self *Sidecar) PreviewEnclaveAdmitProposal(proposalId []byte) (*EnclaveAdmitProposal, error) {
	identity, err := self.devicesReady()
	if err != nil {
		return nil, err
	}
	authority := self.authority()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return deriveEnclaveAdmitProposal(authority, identity, proposalId)
}

// The card at authority's newest state.
func deriveEnclaveAdmitProposal(authority SidecarAuthority, identity *SidecarIdentity, proposalId []byte) (*EnclaveAdmitProposal, error) {
	proposals, ok := authority.(SidecarAuthorityProposals)
	if !ok || len(proposalId) != sha256.Size {
		return nil, ErrEnclaveAdmitProposalUnknown
	}
	row := proposals.PendingProposal(proposalId)
	if row == nil || bridge.ProposalKind(row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE ||
		bridge.SignedType(row.GetStatementType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		return nil, ErrEnclaveAdmitProposalUnknown
	}
	admit := &protocol.SidecarAdmit{}
	if err := proto.Unmarshal(row.GetStatement(), admit); err != nil {
		return nil, fmt.Errorf("%w: its admission does not parse", ErrEnclaveAdmitProposalUnknown)
	}
	admission, err := configSidecarAdmission(admit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveAdmitProposalUnknown, err)
	}
	enclave, ok, err := configEnclaveAdmission(admission, admit.GetCapabilities())
	if err != nil || !ok || !enclave.Agents {
		return nil, fmt.Errorf("%w: it admits no agents' enclave", ErrEnclaveAdmitProposalUnknown)
	}
	identityKeySha256 := bridge.SigningKeyHash(admit.GetIdentityPublicKey())
	card := &EnclaveAdmitProposal{
		ProposalId:              bytes.Clone(row.GetProposalId()),
		SidecarId:               admission.sidecarId,
		IdentityPublicKeySha256: identityKeySha256[:],
		SponsorMemberId:         enclave.MemberId,
		EnclaveTagId:            enclave.EnclaveTagId,
		NotAfter:                time.UnixMilli(admit.GetNotAfter()),
		ProposedAt:              row.GetProposedAt(),
		ProposalNotAfter:        time.UnixMilli(row.GetNotAfterMs()),
	}
	for _, signer := range row.GetSigners() {
		card.Signers = append(card.Signers, bytes.Clone(signer.GetSigner()))
	}
	card.Presence = authority.PresenceRequired(deviceRevokeStatement(identity.SidecarId, bridge.SignedType_SIGNED_AUTHORITY_COSIGN,
		&protocol.AuthorityCosign{ProposalId: bytes.Clone(card.ProposalId)}))
	proposer := "no device"
	if 0 < len(card.Signers) {
		proposer = hex.EncodeToString(card.Signers[0])
	}
	card.Text = fmt.Sprintf("Admit sidecar %s, an agents' enclave of member %s under its tag %s, until %s, as one of the member's devices: "+
		"it reads and writes what their devices reach and holds none of their authority. Its identity key's hash is %s. "+
		"The member's device %s proposed it; this cosign by an Owner's, Admin's or IT admin's device admits it, before %s",
		hex.EncodeToString(card.SidecarId.Bytes()), hex.EncodeToString(card.SponsorMemberId.Bytes()), hex.EncodeToString(card.EnclaveTagId.Bytes()),
		card.NotAfter.UTC().Format(time.RFC3339), hex.EncodeToString(card.IdentityPublicKeySha256), proposer,
		card.ProposalNotAfter.UTC().Format(time.RFC3339))
	return card, nil
}

// Signs this device's AuthorityCosign of the open enclave admission proposal proposalId names, and answers its entry.
// origin says who asked: anything but a person's confirmation is ErrSidecarActMode with nothing signed (D-CORE-13).
// check is the presence check as an act takes it, nil only where the log does not cover the cosign, else
// ErrSidecarActPresence with nothing signed. ErrEnclaveAdmitProposalUnknown for a proposal that is not open;
// ErrEnclaveAdmitCosigner for a device that may not cosign it; ErrSidecarActPending means the cosign is signed and its
// post goes again.
func (self *Sidecar) CosignEnclaveAdmitProposal(ctx context.Context, proposalId []byte, origin SidecarActOrigin, check SidecarPresenceCheck) (*bridge.AuthPin, error) {
	result, err := self.cosignEnclaveAdmit(ctx, proposalId, origin, check, nil)
	if err != nil {
		return nil, err
	}
	if result.Pending {
		return nil, ErrSidecarActPending
	}
	return result.Entry, nil
}

// CosignEnclaveAdmitProposal's act. ready is the caller's own check, nil for none, read once more with the proposal's
// after the presence check: what a person was shown may have changed while they were asked.
func (self *Sidecar) cosignEnclaveAdmit(ctx context.Context, proposalId []byte, origin SidecarActOrigin, check SidecarPresenceCheck, ready func() error) (*SidecarRoleResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	card, err := self.enclaveAdmitToCosign(proposalId)
	if err != nil {
		return nil, err
	}
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	act.ready = func() error {
		if _, err := self.enclaveAdmitToCosign(proposalId); err != nil {
			return err
		}
		if ready == nil {
			return nil
		}
		return ready()
	}
	if err := act.Add(bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{ProposalId: bytes.Clone(card.ProposalId)}); err != nil {
		return nil, err
	}
	testHookBarrier("enclave.admit.cosign.before", card.SidecarId.String())
	result, err := self.runRoleAct(ctx, act, check)
	testHookBarrier("enclave.admit.cosign.after", card.SidecarId.String())
	return result, err
}

// The open proposal proposalId names, where this device may cosign it. ErrEnclaveAdmitCosigner where it may not.
func (self *Sidecar) enclaveAdmitToCosign(proposalId []byte) (*EnclaveAdmitProposal, error) {
	identity, err := self.devicesReady()
	if err != nil {
		return nil, err
	}
	authority := self.authority()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	card, err := deriveEnclaveAdmitProposal(authority, identity, proposalId)
	if err != nil {
		return nil, err
	}
	if own, capable := self.approvalCapableAdmission(authority); !capable || !self.consentedFor(authority, own.MemberId) || card.SidecarId == identity.SidecarId ||
		slices.ContainsFunc(card.Signers, func(signer []byte) bool { return bytes.Equal(signer, identity.SidecarId.Bytes()) }) {
		return nil, ErrEnclaveAdmitCosigner
	}
	return card, nil
}
