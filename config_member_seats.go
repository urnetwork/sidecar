// The Team's paid seats where a member's role comes to take one (DESIGN.md 7.5, 20.9). An Auditor and a Billing admin
// take none and every other member one, so a change of roles that needs more seats than the Team has free is refused, as
// a join past the seats waits: by the same count, under the same key and in the same words.
//
//	device  a role's plan, the list of open changes, a role change and a cosign, those of the Team access view as well
//	        (identity_role_change.go), ask api for the seats (GET /sidecar/limits
//	        with team_seats) before anything is signed, and the two that sign ask again after the person's presence
//	        check, so a seat bought or taken since counts. Without an answer the device goes on, since api judges the
//	        statement too
//	api     refuses the statement, the proposal and each cosign of it at the log's tip with the QuotaRefusal (server's
//	        model.CheckTeamSeatStatement). The device then drops what it signed, as it drops what fails at the tip: kept, it
//	        would land by itself with a seat that somebody bought for another person
//	person  the refusal reads as the limit's sentence (LimitSentence), in ur and in the app, which has it from a daemon
//	        under the limit's key (daemonRpcReasonOf)
//	leave   an Auditor or a Billing admin who left the group that the role follows becomes a Member by a RoleLeave
//	        (config_role_follow.go). It takes a role away, with nobody's press, so no seat holds it up: the Team may be
//	        over its seats then
//	over    a Team over its seats keeps everyone, and no change of roles makes it larger. A role lowered, and one changed
//	        for another that takes a seat too, needs none

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The limit_key of a refusal for want of a paid seat (limitKeyWords).
const QuotaLimitKeyTeamSeats = "team_seats"

// Whether a member of the role takes a paid seat (§20.4): every role but Auditor and Billing admin, and no role none.
func MemberRoleTakesSeat(role bridge.MemberRole) bool {
	switch role {
	case bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED, bridge.MemberRole_MEMBER_ROLE_AUDITOR, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN:
		return false
	}
	return true
}

// How many more members hold a seat once moves land than before them.
func memberSeatsTaken(moves []MemberRoleMove) int64 {
	taken := int64(0)
	for _, move := range moves {
		if MemberRoleTakesSeat(move.NewRole) {
			taken += 1
		}
		if MemberRoleTakesSeat(move.Role) {
			taken -= 1
		}
	}
	return taken
}

// The changes of members' roles that a statement taken at this state makes: its own, or those of the proposal it makes
// or cosigns, whether they land with it or with a later signature. None for a statement that gives nobody a role.
func (self *ConfigState) StatementRoleMoves(signedBytes []byte) ([]MemberRoleMove, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, fmt.Errorf("a statement that is no Signed: %w", err)
	}
	signedType, body := bridge.SignedType(signed.GetType()), signed.GetBody()
	switch signedType {
	case bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
		cosign := &protocol.AuthorityCosign{}
		if err := proto.Unmarshal(body, cosign); err != nil {
			return nil, fmt.Errorf("a cosign's body: %w", err)
		}
		return self.ProposalRoleMoves(cosign.GetProposalId())
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL:
		proposal := &protocol.AuthorityProposal{}
		if err := proto.Unmarshal(body, proposal); err != nil {
			return nil, fmt.Errorf("a proposal's body: %w", err)
		}
		signedType, body = bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement()
	}
	var statement proto.Message
	switch signedType {
	case bridge.SignedType_SIGNED_ADMIN_SET:
		statement = &protocol.AdminSet{}
	case bridge.SignedType_SIGNED_MEMBER_ADMIT:
		statement = &protocol.MemberAdmit{}
	default:
		return nil, nil
	}
	if err := proto.Unmarshal(body, statement); err != nil {
		return nil, fmt.Errorf("a role change's body: %w", err)
	}
	return self.bodyRoleMoves(statement)
}

// The changes of members' roles that the proposal of that id makes once it lands: none for one that this state does not
// hold, or that gives nobody a role.
func (self *ConfigState) ProposalRoleMoves(proposalId []byte) ([]MemberRoleMove, error) {
	if len(proposalId) != sha256.Size {
		return nil, nil
	}
	proposal := self.proposals[[sha256.Size]byte(proposalId)]
	if proposal == nil || proposal.statement == nil {
		return nil, nil
	}
	return self.bodyRoleMoves(proposal.statement.body)
}

// The changes an AdminSet or a MemberAdmit makes at this state, none for any other body.
func (self *ConfigState) bodyRoleMoves(body proto.Message) ([]MemberRoleMove, error) {
	switch body := body.(type) {
	case *protocol.AdminSet:
		return self.adminSetMoves(body)
	case *protocol.MemberAdmit:
		memberId, err := IdFromBytes(body.GetMemberId())
		if err != nil {
			return nil, err
		}
		return []MemberRoleMove{{MemberId: memberId, Role: self.members[memberId].GetRole(), NewRole: body.GetRole()}}, nil
	}
	return nil, nil
}

// A change of members' roles that the Team has too few free seats for: a seat is bought first. Its text is the refused
// join's, for the person.
type TeamSeatsError struct {
	Refusal *QuotaRefusal
}

// The limit's sentence.
func (self *TeamSeatsError) Error() string {
	return LimitSentence(self.Refusal)
}

// A TeamSeatsError's refusal as a plan and a waiting change carry it to an app or ur.
type TeamSeatsAnswer struct {
	LimitKey string `json:"limit_key"`
	Limit    int64  `json:"limit"`
	Used     int64  `json:"used"`
	// The limit's sentence, for the person.
	Notice string `json:"notice"`
}

// refusal's answer, nil for none.
func TeamSeatsAnswerOf(refusal *QuotaRefusal) *TeamSeatsAnswer {
	if refusal == nil {
		return nil
	}
	return &TeamSeatsAnswer{LimitKey: refusal.LimitKey, Limit: refusal.Limit, Used: refusal.Used, Notice: LimitSentence(refusal)}
}

// The error that it stands for, nil for none.
func (self *TeamSeatsAnswer) err() error {
	if self == nil {
		return nil
	}
	return &TeamSeatsError{Refusal: &QuotaRefusal{LimitKey: self.LimitKey, Limit: self.Limit, Used: self.Used, Upgrade: true}}
}

// The refusal for want of a paid seat that err carries, this device's own or api's; nil for any other error.
func TeamSeatsRefusalOf(err error) *QuotaRefusal {
	var own *TeamSeatsError
	if errors.As(err, &own) {
		return own.Refusal
	}
	var apiErr *SidecarApiError
	if errors.As(err, &apiErr) && apiErr.refusesSeats() {
		return apiErr.QuotaRefusal
	}
	return nil
}

// Whether api refused a statement for want of a paid seat, as final as a refusal at the log's tip.
func (self *SidecarApiError) refusesSeats() bool {
	return self.QuotaRefusal != nil && self.QuotaRefusal.LimitKey == QuotaLimitKeyTeamSeats
}

// The refusal of moves as api counts the Team's seats now; nil where they fit, where the Team is held to no number, and
// where api gives no answer in time.
func (self *Sidecar) teamSeatsRefusal(ctx context.Context, moves []MemberRoleMove) *QuotaRefusal {
	if memberSeatsTaken(moves) <= 0 {
		return nil
	}
	return self.lookTeamSeats(ctx).refusal(moves)
}

// The Team's seats as api counts them now, nil where the Team is held to no number and where api gives no answer in time.
func (self *Sidecar) lookTeamSeats(ctx context.Context) *sidecarTeamSeats {
	if self.sidecarApi == nil {
		return nil
	}
	lookCtx, cancel := context.WithTimeout(ctx, self.inboxKeySettings().teamSeatsLook)
	defer cancel()
	seats, err := self.sidecarApi.teamSeats(lookCtx)
	if err != nil {
		return nil
	}
	return seats
}

// The refusal of moves that need more seats than are free, nil where they fit; none of a nil receiver, no count.
func (self *sidecarTeamSeats) refusal(moves []MemberRoleMove) *QuotaRefusal {
	taken := memberSeatsTaken(moves)
	if self == nil || taken <= 0 || self.Used+taken <= self.Limit {
		return nil
	}
	return &QuotaRefusal{LimitKey: QuotaLimitKeyTeamSeats, Limit: self.Limit, Used: self.Used, Upgrade: true}
}
