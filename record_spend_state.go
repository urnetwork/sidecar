//go:build !ios_extension

// What §16.6's spend check reads of P, the spender's current AuthPin (D-MCP-12, AD3, AD4): SpendState and the rule
// that governs an action there, SpendRule. Spendable (record_spend.go) is one pure function that the executing daemon,
// every server gate and every reader's GrantActivate check call, so all it knows of the network comes through here and
// it reads no local state or clock of its own.
//
// ConfigSpendState answers from §7.9's S(n), a ConfigState and its AclState, which both a daemon's log and a gate's
// rows-only log build (TEAM-M2-11), so a daemon and a gate answer alike from the same position:
//
//	pin              S(n)'s (n, A_n)
//	chain            A_k for every k the state retains (every position since its previous base, each kept base's
//	                 (n, A_n), and the genesis's A_0), §7.9's retain row
//	forked           what the caller knows: its log stopped at a fork or HeadCheck found one (AD3); a reader judging an
//	                 entry passes false, since a fork stops its log before any entry applies
//	approval capable §16.6's approval_capable(d, M) as the log can tell it: consented for M, untagged, not ephemeral,
//	                 read_only or suspended, no agents' enclave (AclState.ApprovalCapable); whether d's host renders and
//	                 signs is no log's
//	auto capable     DESIGN-COMPUTE §16.6's auto_capable(d, M) at S(n)'s time, for channel 4 (AclState.AutoCapable); a
//	                 ConfigSpendState alone answers no evidence list for auto, so it spends no channel-4 decision, as a
//	                 gate's and a reader's must not: the daemon's ConfigApprovalStates adds the list
//	                 (approval_compute_auto.go)
//	presence key     a KeyRow of purpose presence registered to M, not revoked, not void and before its not_after at
//	                 S(n)'s time (§7.9's presence row, config_keys.go)
//	governing rule   a grant action, one naming rule_id (QD-064's fields 8, 10, 11, 28 and 29): the requests rule
//	                 MatchAclRequest finds for it at S(n), its approvers resolved for the grant's subject and
//	                 destinations, who alone count toward k, its evidence the row's effective list (the format's
//	                 three channels where the row lists none), k its approvers, and §8.6's admin clause wherever
//	                 the grant touches another member's devices, a share or a publish anyone may reach (public,
//	                 accounts or open routes; QD-1506), which an Owner's or
//	                 Admin's decision meets whether or not the rule names it; any other action, which no requests
//	                 rule names (dns_set, dns_delete, bridge_expose): the requester's owner or sponsor (§8.6's
//	                 default, autogroup:self, autogroup:admin where none stands), k = 1, no admin clause, and the
//	                 document's evidenceDefault as the rows carry it, AclRows.evidence_default, which each base
//	                 compiles (QD-727), the format's three channels where the rows list none, as a state before its
//	                 first base does
//
// An Owner's or Admin's decision the governing rule does not name meets only the admin clause, where that applies,
// and is never one of the k, as the authorization log's quorum counts it (acl_grant.go's grantQuorum; owner decisions
// 349 and 471): SpendRule tells the two apart, Names for the members who count toward k and ClauseAdmin for the
// Owners and Admins whose decision meets the clause. So the daemon, a gate and a reader, each from rows alone, give
// one verdict for either kind of action and for any decision set (D-MCP-12), and a document that narrows
// evidenceDefault, to device alone, say, is held to at every one of them.
//
// AD4: neither type takes a run id, an agent id, a recipient or a preview, since a gate holds none of them.
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret. A ConfigSpendState is immutable and
// safe for concurrent use. On every leg but the ios_extension legs, the sidecar_http page Worker's included: root Id, no
// connect type.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the spend check reads of P (§16.6's spendable). Answers never change for one value, and a value is safe for
// concurrent use.
type SpendState interface {
	// P: the spender's current (n, A_n).
	Pin() *bridge.AuthPin
	// A_k at a version the spender retains, false where it retains none (§7.9's retain row).
	ChainAt(version uint64) ([sha256.Size]byte, bool)
	// Whether the spender knows this projection forked (AD3).
	Forked() bool
	// The identity key P admits for a sidecar, a revoked one's included, nil for none.
	IdentityKey(sidecarId Id) []byte
	// Whether the sidecar is an approval-capable device of the member at P: consented for it, untagged, not
	// ephemeral, read_only or suspended, and no agents' enclave (§16.6's approval_capable, D-MCP-14; DESIGN-COMPUTE
	// §16.6). Channel 4's signer is SpendAutoState's, which a state answers beside this or not at all.
	ApprovalCapable(sidecarId Id, memberId Id) bool
	// The presence key registered to the member under key_id, live at P, else nil. The caller must not change it.
	PresenceKey(keyId []byte, memberId Id) *bridge.KeyRow
	// The rule that governs action for spender at P at time now, or an error where a rule should govern and none takes
	// the action: no rule has its rule_id, the rule no longer takes it, or its subject is not the spender.
	Govern(action *StoredCanonicalAction, spender Id, now time.Time) (SpendRule, error)
}

// The rule that governs one action at P, as the spend check reads it (§16.6, §8.6). A member's decision spends under
// it where Names or ClauseAdmin holds, and counts toward k only where Names does (owner decision 471).
type SpendRule interface {
	// The governing evidence list: the matching requests rule's, else the document's evidenceDefault. A channel
	// outside it is refused, so an empty list refuses every channel.
	Evidence() []protocol.ApprovalChannel
	// k: how many distinct approvers the rule names a decision set needs, at least 1.
	ApproverCount() int
	// Whether the rule's approvers name the member at P, so its decision is one of the k: autogroup:admin or another
	// role autogroup it holds, a user or group listing it, or an owner slot (autogroup:self, autogroup:sponsor,
	// autogroup:dst-owner) naming it or standing in as autogroup:admin where no one owner or sponsor stands (D-ACL-23).
	Names(memberId Id) bool
	// Whether the member is an Owner or Admin whose decision meets §8.6's admin clause at P, named or not: false
	// wherever the rule asks no clause. Such a decision spends, and is one of the k only where Names holds too.
	ClauseAdmin(memberId Id) bool
	// Whether distinct approvers meet §8.6's admin clause, true where the rule asks none.
	AdminClauseMet(memberIds []Id) bool
}

// The format's evidence list where a rule's row or the rows' evidence_default lists none: every §16.6 channel (§8.8's
// AclRequestRule and AclRows).
var spendAllChannels = []protocol.ApprovalChannel{
	protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
	protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE,
	protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
}

// Why a state cannot answer for the spend check.
var ErrSpendStateInvalid = errors.New("spend state invalid")

// SpendState over §7.9's S(n), a daemon's or a gate's.
type ConfigSpendState struct {
	config *ConfigState
	acl    *AclState
	forked bool
}

// The spend state of config, with forked what the caller knows of a fork (AD3). Everything else is the state's own,
// the document's evidenceDefault included, which its rows carry (QD-727).
func NewConfigSpendState(config *ConfigState, forked bool) (*ConfigSpendState, error) {
	if config == nil {
		return nil, fmt.Errorf("%w: no state", ErrSpendStateInvalid)
	}
	acl, err := config.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSpendStateInvalid, err)
	}
	return &ConfigSpendState{config: config, acl: acl, forked: forked}, nil
}

// A list of ApprovalDecision.channel values as rows carry it: the format's three for none, else the listed values,
// one outside §16.6's three among them, which no decision that verifies carries. A new list.
func spendRowsEvidence(channels []uint32) []protocol.ApprovalChannel {
	if len(channels) == 0 {
		return slices.Clone(spendAllChannels)
	}
	evidence := make([]protocol.ApprovalChannel, 0, len(channels))
	for _, channel := range channels {
		evidence = append(evidence, protocol.ApprovalChannel(channel))
	}
	return evidence
}

// The state's (n, A_n).
func (self *ConfigSpendState) Pin() *bridge.AuthPin {
	return self.config.Pin()
}

// A_k from the chains the state keeps, a kept base's pin, or the genesis's A_0.
func (self *ConfigSpendState) ChainAt(version uint64) ([sha256.Size]byte, bool) {
	if chain, ok := self.config.chainAt(version); ok {
		return chain, true
	}
	for _, basePin := range self.config.basePins {
		if basePin.n == version && basePin.n <= self.config.n {
			return basePin.chain, true
		}
	}
	if version == 0 {
		return self.config.genesisChain, true
	}
	return [sha256.Size]byte{}, false
}

// What the caller said.
func (self *ConfigSpendState) Forked() bool {
	return self.forked
}

// The state's identity key of the sidecar.
func (self *ConfigSpendState) IdentityKey(sidecarId Id) []byte {
	return self.config.IdentityKey(sidecarId)
}

// AclState's approval-capable device, consented for this member.
func (self *ConfigSpendState) ApprovalCapable(sidecarId Id, memberId Id) bool {
	return self.acl.ApprovalCapable(sidecarId) && self.acl.ConsentedFor(sidecarId, memberId)
}

// AclState's auto_capable for this member at the state's time, as PresenceKey judges a key's not_after (SpendAutoState).
func (self *ConfigSpendState) AutoCapable(sidecarId Id, memberId Id) bool {
	return self.acl.AutoCapable(sidecarId, memberId, self.config.timeMs)
}

// The row of key_id when it is a presence key of the member, not revoked, not void and before its not_after at the
// state's time, as LiveKeys judges its signer's keys.
func (self *ConfigSpendState) PresenceKey(keyId []byte, memberId Id) *bridge.KeyRow {
	if len(keyId) == 0 {
		return nil
	}
	key := self.config.RegisteredKey(keyId)
	switch {
	case key == nil,
		key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
		!bytes.Equal(key.GetMemberId(), memberId.Bytes()),
		key.GetRevokedAt() != 0,
		key.GetNotAfter() <= self.config.timeMs,
		self.config.CascadeVoids(key.GetSigner(), key.GetAt()):
		return nil
	}
	return key
}

// A grant action's requests rule, else the default approvers. See the file header.
func (self *ConfigSpendState) Govern(action *StoredCanonicalAction, spender Id, now time.Time) (SpendRule, error) {
	if action == nil || action.Action == nil {
		return nil, fmt.Errorf("%w: no action", ErrAclRequestNoMatch)
	}
	if len(action.Action.GetRuleId()) == 0 {
		// no requests rule names the action: the requester's owner or sponsor approve (§8.6), on the document's
		// default channels as the rows carry them (QD-727)
		selfAtom := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)
		approvers := self.acl.ResolveApprovers([][]byte{selfAtom.Bytes()}, AclSidecarSubject(spender), nil, now)
		return &configSpendRule{
			acl:       self.acl,
			approvers: approvers,
			count:     1,
			evidence:  spendRowsEvidence(self.acl.Rows().GetEvidenceDefault()),
		}, nil
	}

	ask, err := ParseAclGrantAction(action.Action)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAclRequestNoMatch, err)
	}
	if ask.Subject != spender {
		return nil, fmt.Errorf("%w: a grant for another subject", ErrAclRequestNoMatch)
	}
	match, err := MatchAclRequest(self.acl, ask, now)
	if err != nil {
		return nil, err
	}
	adminOnly, touchedMemberIds := self.acl.grantTouches(ask, action.Action, now.UnixMilli())
	rule := &configSpendRule{
		acl:              self.acl,
		request:          match.Rule,
		ask:              ask,
		now:              now,
		approvers:        self.acl.grantApprovers(match.Rule, ask, now),
		count:            max(1, int(match.Rule.GetApprovers())),
		adminOnly:        adminOnly,
		touchedMemberIds: touchedMemberIds,
		// the rule's own list, never the document's default, which its compile already folded in (QD-396)
		evidence: spendRowsEvidence(match.Rule.GetEvidence()),
	}
	return rule, nil
}

// One governing rule at one AclState.
type configSpendRule struct {
	acl *AclState
	// the requests rule, its ask and the time it was matched at; nil for an action no requests rule names
	request *protocol.AclRequestRule
	ask     *AclGrantAsk
	now     time.Time

	// the approvers the rule names, who alone count toward k
	approvers *AclApprovers
	count     int
	// §8.6's admin clause for a grant: only an admin meets it, or it reaches these other members' devices
	adminOnly        bool
	touchedMemberIds []Id

	// the requests rule's list, else the rows' evidence_default
	evidence []protocol.ApprovalChannel
}

// The rule's list, or the document's default.
func (self *configSpendRule) Evidence() []protocol.ApprovalChannel {
	return self.evidence
}

// The rule's approvers, at least 1.
func (self *configSpendRule) ApproverCount() int {
	return self.count
}

// The rule's resolved approvers, as acl_grant.go's quorum counts them (QD-863).
func (self *configSpendRule) Names(memberId Id) bool {
	return self.acl.Approves(self.approvers, memberId)
}

// An Owner or Admin wherever §8.6's admin clause applies, as acl_grant.go's quorum takes one's decision for the
// clause whether or not the rule names it.
func (self *configSpendRule) ClauseAdmin(memberId Id) bool {
	return self.adminNeeded() && self.acl.memberAdmin(memberId)
}

// At least one admin among the approvers wherever the grant needs one, or the destinations' one owner approving as
// autogroup:dst-owner for reach to its own devices (owner decision 180).
func (self *configSpendRule) AdminClauseMet(memberIds []Id) bool {
	if self.ask.harnessRequest() {
		owner := self.acl.harnessRequestOwner(self.request, self.ask, self.now)
		return owner != (Id{}) && slices.Contains(memberIds, owner)
	}
	if !self.adminNeeded() {
		return true
	}
	if slices.ContainsFunc(memberIds, self.acl.memberAdmin) {
		return true
	}
	return !self.adminOnly && self.acl.dstOwnerApproved(self.request, self.ask, self.touchedMemberIds, memberIds, self.now)
}

// Whether the clause applies: a grant touching another member's devices, a share or a publish anyone may reach.
func (self *configSpendRule) adminNeeded() bool {
	return self.request != nil && (self.adminOnly || 0 < len(self.touchedMemberIds))
}
