// The other admins' side of a change to the Team's people that more than one of them signs (§7.9's several row; owner
// decision 110; D-CORE-13): an open proposal of an AdminSet, a MemberAdmit or a MemberRevoke, and this device's cosign
// of it, what `ur approve <proposal_id>` confirmed on /dev/tty and the app's Team screen reach, never MCP or a hook.
// identity_revoke_cosign.go is the same for a device's revocation.
//
//	read    MemberProposals lists the open ones at the newest verified state, each with whose roles it changes there and
//	        to what, who signed, how many it still needs, when it expires, and whether this device may sign it. An
//	        AdminSet names all four of its lists, so what it does depends on the state it lands on: the moves are read
//	        at this one, and Effect digests them. ReadMemberProposals adds the shared inboxes and the Team's record,
//	        whose keys the removal or role change may take along, as the cosigner's own device finds them
//	        (config_inbox_keys.go)
//	cosign  CosignMemberProposal reads the proposal again and signs only while its Effect is the one the person was
//	        shown; one that closed, expired or came to do something else signs nothing, be it while the person took the
//	        presence check. Under one such check where the log covers it. A cosign of an AdminSet that is kept for want of
//	        an answer goes again only while the admins stand as they did then (recheckAdminSet)
//	seats   a change that needs a paid seat where the Team has none free any more is not signed: ReadMemberProposals
//	        names the refusal, CosignMemberProposal answers it, and the change stays open until it expires, so the same
//	        approval goes through once a seat is bought (config_member_seats.go)
//	who     a device of another Owner or Admin, as every verifier counts them, that its person agreed to (§16.6's
//	        approval_capable): never the member it changes, and never one whose member signed already

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No open proposal about the Team's people has that id: it landed, expired, proposes something else or was never seen.
	ErrMemberProposalUnknown = errors.New("no open change to the team's people has that id: it landed, it expired, or this device has not read it yet")
	// The proposal does something else at the newest state than the person was shown.
	ErrMemberProposalChanged = errors.New("the change would do something else now: read it again")
	// This device's member is the one it changes, signed it already, or is no Owner or Admin.
	ErrMemberProposalSigner = errors.New("another Owner's or Admin's device signs this change")
)

// An open change to the Team's people, as one state reads it.
type MemberProposal struct {
	// §7.9's 32-byte proposal_id.
	ProposalId []byte
	// Whose role it changes at this state, and to what; an unspecified NewRole removes the member. In member id order.
	Moves []MemberRoleMove
	// The Owners and Admins it leaves, and how many of them sign an authority statement from then on.
	AdminCount     int
	AdminThreshold int
	// The members whose signatures count so far, the counted signatures it takes, and whether one more completes it.
	SignedBy   []Id
	Signatures int
	// A recovery key signed it, so §7.9's window holds it for 72 hours past its last such signature.
	Windowed bool
	// The entry that carried it, and when it expires unsigned.
	ProposedAt uint64
	NotAfter   time.Time
	// This device may sign it, and does so under its presence check.
	MaySign  bool
	Presence bool
	// The shared inboxes, and the Team's record, that may lose their keys once it lands, and the repos that may lose what
	// was moved into them, as this device sees them; ReadMemberProposals' alone. Shown and never held: whoever proposed it
	// was, and went on all the same.
	Inboxes []*InboxKeys
	// The refusal of a change that takes a paid seat where the Team has none free, as api counts them; nil where it needs
	// none, or api gave no count. ReadMemberProposals' alone.
	Seats *QuotaRefusal
	// Lowercase hex of what it does at this state, which CosignMemberProposal takes back.
	Effect string
	// The member a MemberRevoke removes.
	removes *Id
}

// Whether one more counted signature completes it.
func (self *MemberProposal) Completes() bool {
	return self.Signatures <= len(self.SignedBy)+1 && !self.Windowed
}

// What this state's open proposals about members do, for signerId's device, in proposal id order.
func (self *ConfigState) memberProposals(signerId Id) []*MemberProposal {
	proposals := []*MemberProposal{}
	for _, proposalId := range self.proposalIds() {
		proposal := self.proposals[proposalId]
		if !proposal.open(self.timeMs) || bridge.ProposalKind(proposal.row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY {
			continue
		}
		view := &MemberProposal{
			ProposalId: bytes.Clone(proposalId[:]),
			Windowed:   proposal.windowed(),
			ProposedAt: proposal.row.GetProposedAt(),
			NotAfter:   time.UnixMilli(proposal.row.GetNotAfterMs()),
		}
		threshold := self.threshold
		switch body := proposal.statement.body.(type) {
		case *protocol.AdminSet:
			moves, err := self.adminSetMoves(body)
			if err != nil {
				continue
			}
			view.Moves, threshold = moves, body.GetThreshold()
		case *protocol.MemberAdmit:
			memberId, err := IdFromBytes(body.GetMemberId())
			if err != nil {
				continue
			}
			view.Moves = []MemberRoleMove{{MemberId: memberId, Role: self.members[memberId].GetRole(), NewRole: body.GetRole()}}
		case *bridge.MemberRevoke:
			memberId, err := IdFromBytes(body.GetMemberId())
			if err != nil {
				continue
			}
			view.Moves = []MemberRoleMove{{MemberId: memberId, Role: self.members[memberId].GetRole()}}
			view.removes = &memberId
		default:
			continue
		}
		view.AdminCount, view.AdminThreshold = self.adminsAfter(view.Moves, threshold)
		targets, _ := configStatementTargets(self, proposal.statement)
		view.Signatures, _ = self.Threshold()
		view.SignedBy = self.countedAt(proposal.statement.signers, targets, self.timeMs)
		memberId, counts := self.countedMember(ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: signerId}, targets, self.timeMs)
		view.MaySign = counts && self.approvalCapable(signerId) && !slices.Contains(view.SignedBy, memberId)
		view.Effect = view.effect(proposal.statement.signedType)
		proposals = append(proposals, view)
	}
	return proposals
}

// The Owners and Admins moves leave at this state, and the k an authority statement takes from then on under threshold
// (Threshold's rule).
func (self *ConfigState) adminsAfter(moves []MemberRoleMove, threshold uint32) (count int, k int) {
	_, count = self.Threshold()
	for _, move := range moves {
		if configRoleAdmitsMembers(move.Role) {
			count -= 1
		}
		if configRoleAdmitsMembers(move.NewRole) {
			count += 1
		}
	}
	return count, configThreshold(count, threshold)
}

// What the proposal does, digested: its type, each move, and the threshold it leaves. Who signed so far is no part of it.
func (self *MemberProposal) effect(signedType bridge.SignedType) string {
	record := binary.BigEndian.AppendUint32(nil, uint32(signedType))
	record = binary.BigEndian.AppendUint32(record, uint32(self.AdminThreshold))
	for _, move := range self.Moves {
		record = append(record, move.MemberId.Bytes()...)
		record = binary.BigEndian.AppendUint32(record, uint32(move.Role))
		record = binary.BigEndian.AppendUint32(record, uint32(move.NewRole))
	}
	digest := sha256.Sum256(record)
	return hex.EncodeToString(digest[:])
}

// The open changes to the Team's people at the newest verified state, for a person to read. Signs nothing.
func (self *Sidecar) MemberProposals() ([]*MemberProposal, error) {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	proposals := state.memberProposals(identity.SidecarId)
	for _, proposal := range proposals {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AuthorityCosign{ProposalId: proposal.ProposalId})
		if err != nil {
			return nil, err
		}
		proposal.Presence = authority.PresenceRequired(&SidecarStatement{
			SignerId: identity.SidecarId, Type: bridge.SignedType_SIGNED_AUTHORITY_COSIGN, Body: body,
		})
	}
	return proposals, nil
}

// MemberProposals with each one's Inboxes, for the person who decides whether to sign it: this device looks once for
// the key of each inbox it goes on reading, for inboxKeyLook in all. One whose key it could not find by then reads as
// waiting, so that a key server out of reach never keeps a change from the admin who is asked to sign it. The merged repos
// are looked at within the same time. Each names in Seats what refuses it for want of a paid seat.
func (self *Sidecar) ReadMemberProposals(ctx context.Context) ([]*MemberProposal, error) {
	proposals, err := self.MemberProposals()
	if err != nil {
		return nil, err
	}
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	lookCtx, cancel := context.WithTimeout(ctx, self.inboxKeySettings().inboxKeyLook)
	defer cancel()
	for _, proposal := range proposals {
		inboxes := state.inboxesLosingMoves(proposal, identity.SidecarId)
		self.lookForInboxKeys(lookCtx, inboxes)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// those not looked at within the time are among them, as the log alone tells them
		moved, _ := self.movedReposAfter(lookCtx, state, state.movedEndOf(proposal))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		proposal.Inboxes = append(inboxesNotHere(inboxes), moved...)
		proposal.Seats = self.teamSeatsRefusal(ctx, proposal.Moves)
	}
	return proposals, nil
}

// One of MemberProposals by its id; ErrMemberProposalUnknown for any other.
func (self *Sidecar) MemberProposal(proposalId []byte) (*MemberProposal, error) {
	proposals, err := self.MemberProposals()
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(proposals, func(proposal *MemberProposal) bool { return bytes.Equal(proposal.ProposalId, proposalId) })
	if index < 0 {
		return nil, ErrMemberProposalUnknown
	}
	return proposals[index], nil
}

// One cosign as a person confirmed it.
type MemberCosignArgs struct {
	ProposalId []byte
	// The Effect of the proposal the person was shown.
	Effect string
	Origin SidecarActOrigin
	// Runs the presence check the log asks for, nil for none.
	Check SidecarPresenceCheck
}

// What a cosign did.
type MemberCosign struct {
	// The proposal as signed, re-read at the newest state.
	Proposal *MemberProposal
	// The cosign's entry, nil while its post's answer is lost.
	Entry *bridge.AuthPin
	// Signed and kept: the same bytes go again.
	Pending bool
}

// Signs this device's AuthorityCosign of an open change to the Team's people. Refused through MCP, a hook or an
// unconfirmed call (D-CORE-13); a covered cosign with no presence check is ErrSidecarActPresence, and one on a device
// that can't read the log to its end ErrMemberRoleBehind, nothing signed. Nor is anything signed of a change that needs a
// paid seat where none is free, a *TeamSeatsError.
func (self *Sidecar) CosignMemberProposal(ctx context.Context, args *MemberCosignArgs) (*MemberCosign, error) {
	if args == nil || args.Origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	proposal, err := self.MemberProposal(args.ProposalId)
	if err != nil {
		return nil, err
	}
	if proposal.Effect != args.Effect {
		return nil, ErrMemberProposalChanged
	}
	authority := self.authority()
	if !proposal.MaySign || authority == nil {
		return nil, ErrMemberProposalSigner
	}
	if refusal := self.teamSeatsRefusal(ctx, proposal.Moves); refusal != nil {
		return nil, &TeamSeatsError{Refusal: refusal}
	}
	act, err := self.newAct(args.Origin)
	if err != nil {
		return nil, err
	}
	if err := act.Add(bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{ProposalId: proposal.ProposalId}); err != nil {
		return nil, err
	}
	// the act's own reading of the log decides the check, whatever the proposal said
	if _, covered, err := act.CountersignedBytes(); err != nil {
		return nil, err
	} else if covered && args.Check == nil {
		return nil, ErrSidecarActPresence
	}
	cosign := &MemberCosign{Proposal: proposal}
	act.ready = func() error {
		// what it does now is told by the log's end, which this device may not have read yet
		if _, err := self.newestMemberState(ctx); err != nil {
			return err
		}
		newest, err := self.MemberProposal(args.ProposalId)
		if err != nil {
			return err
		}
		if newest.Effect != args.Effect {
			return ErrMemberProposalChanged
		}
		if !newest.MaySign {
			return ErrMemberProposalSigner
		}
		// a seat that was free as the person read the change may be taken by now
		if refusal := self.teamSeatsRefusal(ctx, newest.Moves); refusal != nil {
			return &TeamSeatsError{Refusal: refusal}
		}
		// whether this signature completes it is told by who had signed by now
		proposal, cosign.Proposal = newest, newest
		return nil
	}
	proposalIdHex := hex.EncodeToString(proposal.ProposalId)
	testHookBarrier("config.member_cosign.sign.before", proposalIdHex)
	pins, runErr := act.Run(ctx, args.Check)
	testHookBarrier("config.member_cosign.sign.after", proposalIdHex)
	switch {
	case errors.Is(runErr, ErrSidecarActPending):
		cosign.Pending = true
	case runErr != nil:
		return nil, runErr
	}
	if 0 < len(pins) && pins[0] != nil {
		cosign.Entry = pins[0]
	}
	if proposal.removes != nil {
		if cosign.Entry != nil && proposal.Completes() {
			self.runMemberRevokeEffects(ctx, *proposal.removes, cosign.Entry)
		} else {
			// the effects wait for the entry this device sees complete it
			self.watchMemberRevoke(authority, *proposal.removes, proposal.ProposalId, proposal.NotAfter.UnixMilli())
		}
		return cosign, runErr
	}
	if cosign.Entry != nil && proposal.Completes() && slices.ContainsFunc(proposal.Moves, func(move MemberRoleMove) bool { return configRoleInAdminSet(move.Role) }) {
		// the block's head may be signed by one who signs the config no longer (QD-1205)
		self.saveBridgeBlockAfter(ctx, cosign.Entry)
	}
	return cosign, runErr
}
