// What this device's identity key signs of an AdminSet, whoever asks, an app, `ur` or the daemon (DESIGN §7.9's AdminSet
// and several rows). An AdminSet names every admin and how many of them sign, so the last one to land is the one in
// force, and the log has no statement that withdraws one that waits. So this device
//
//	newest     cosigns only the set proposed last of those open: ErrSidecarRoleSuperseded for any other
//	threshold  signs none under which every Owner and Admin has to sign, three or more of them: the member an authority
//	           statement is about never counts, so none could be removed again. ErrSidecarRoleThreshold
//
// Every verifier takes such a statement, so this is the honest device's rule and not the log's: another build can still
// sign an older set until it lapses.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A later change of the admins' roles waits for signatures.
	ErrSidecarRoleSuperseded = errors.New("a later change of the admins' roles waits: sign that one")
	// The set would ask as many signatures as there are Owners and Admins.
	ErrSidecarRoleThreshold = errors.New("the change would need every admin's signature from then on, so none could be removed again")
)

// Refuses, before any key is read, an AdminSet, a proposal of one or a cosign of one by the file header's rules. Any
// other statement passes, and so does a cosign of a proposal the state does not hold, which no verifier takes.
func (self *Sidecar) checkAdminSetSign(signedType bridge.SignedType, body []byte) error {
	adminSet := &protocol.AdminSet{}
	switch signedType {
	case bridge.SignedType_SIGNED_ADMIN_SET:
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL:
		proposal := &protocol.AuthorityProposal{}
		if err := proto.Unmarshal(body, proposal); err != nil {
			return fmt.Errorf("%w: a proposal that does not parse", ErrSidecarSignRefused)
		}
		if bridge.SignedType(proposal.GetStatementType()) != bridge.SignedType_SIGNED_ADMIN_SET {
			return nil
		}
		body = proposal.GetStatement()
	case bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
		cosign := &protocol.AuthorityCosign{}
		if err := proto.Unmarshal(body, cosign); err != nil {
			return fmt.Errorf("%w: a cosign that does not parse", ErrSidecarSignRefused)
		}
		proposals, ok := self.authority().(SidecarAuthorityProposals)
		if !ok {
			return nil
		}
		row := proposals.PendingProposal(cosign.GetProposalId())
		if bridge.SignedType(row.GetStatementType()) != bridge.SignedType_SIGNED_ADMIN_SET {
			return nil
		}
		// which set is the newest only the whole state says
		state, err := self.memberRevokeState()
		if err != nil {
			return err
		}
		if held := state.proposals[[sha256.Size]byte(cosign.GetProposalId())]; held == nil || configAdminSetSuperseded(state, held, self.statementTime().UnixMilli()) {
			return ErrSidecarRoleSuperseded
		}
		body = row.GetStatement()
	default:
		return nil
	}
	if err := proto.Unmarshal(body, adminSet); err != nil {
		return fmt.Errorf("%w: an AdminSet that does not parse", ErrSidecarSignRefused)
	}
	if configAdminSetLocks(adminSet) {
		return ErrSidecarRoleThreshold
	}
	return nil
}

// Whether another AdminSet that is open at nowMs was proposed after held.
func configAdminSetSuperseded(state *ConfigState, held *configProposal, nowMs int64) bool {
	for _, other := range state.proposals {
		if other.statement.signedType == bridge.SignedType_SIGNED_ADMIN_SET && held.row.GetProposedAt() < other.row.GetProposedAt() &&
			other.open(max(state.TimeMs(), nowMs)) {
			return true
		}
	}
	return false
}

// Whether every one of three or more Owners and Admins would have to sign under the set. One that does not parse locks
// nothing: no verifier takes it.
func configAdminSetLocks(adminSet *protocol.AdminSet) bool {
	roles, err := configAdminSetRoles(adminSet)
	if err != nil {
		return false
	}
	counted := configAdminCount(roles)
	return 2 < counted && counted <= configAdminSetThreshold(counted, adminSet.GetThreshold())
}

// The Owners and Admins among roles.
func configAdminCount(roles map[Id]bridge.MemberRole) int {
	counted := 0
	for _, role := range roles {
		if role == bridge.MemberRole_MEMBER_ROLE_OWNER || role == bridge.MemberRole_MEMBER_ROLE_ADMIN {
			counted += 1
		}
	}
	return counted
}

// The effective threshold a set of counted Owners and Admins gives, as ConfigState.Threshold reads one in force.
func configAdminSetThreshold(counted int, threshold uint32) int {
	switch {
	case counted <= 2:
		return 1
	case threshold == 0:
		return 2
	}
	return int(threshold)
}
