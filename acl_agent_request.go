// A request for one agent on another person's device: version 10 of access_request. It asks for what version 8 does,
// narrowed to that agent, to a level and, where the requester may prompt it, to what their work may cost. Version 8
// keeps its bytes and its meaning and never carries these fields. Its grant's rule holds them too, for the device that
// has the agent. No reader takes such a grant before the network's agent_requests feature is on, as one that doesn't
// know the version takes none.
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// This build implements agent_requests: every reader takes version 10 and the rule's fields after the base that turns it
// on, the agent's device counts the guest's limit (harness_guest_budget.go), and their work has a fixed list of tools
// (harness_guest_tools.go). It adds no implicit rule: who may ask is a Team's to say (acl_team_start.hujson).
func init() {
	registerAuthFeature(AuthFeatureAgentRequests, nil)
}

// What a request for one agent asks for beyond the device it is on.
type aclAgentTerms struct {
	agentId Id
	level   protocol.AclAgentLevel
	// The most that paid calls for the requester may cost until the grant ends; 0 at the look level, which makes none.
	spendLimitNanoUsd uint64
}

// The terms these fields hold, nil for any that no request may ask for: no agent, a level this build does not name, a
// level that may prompt without a limit, or a limit where nothing can be spent.
func aclAgentTermsOf(agentId []byte, level protocol.AclAgentLevel, spendLimitNanoUsd uint64) *aclAgentTerms {
	id, err := IdFromBytes(agentId)
	if err != nil || id == (Id{}) {
		return nil
	}
	switch level {
	case protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK:
		if spendLimitNanoUsd != 0 {
			return nil
		}
	case protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT:
		if spendLimitNanoUsd == 0 || math.MaxInt64 < spendLimitNanoUsd {
			return nil
		}
	default:
		return nil
	}
	return &aclAgentTerms{agentId: id, level: level, spendLimitNanoUsd: spendLimitNanoUsd}
}

// The terms of a request for one agent, nil for any other action and for a malformed one.
func aclAgentRequestTerms(action *protocol.CanonicalAction) *aclAgentTerms {
	if action.GetVersion() != canonicalActionVersionAgentRequest || math.MaxInt32 < action.GetAgentLevel() {
		return nil
	}
	terms := aclAgentTermsOf(action.GetAgentId(), protocol.AclAgentLevel(action.GetAgentLevel()), action.GetSpendLimitNanoUsd())
	if terms == nil || !aclHarnessGrantFields(action, terms) {
		return nil
	}
	return terms
}

// Whether version asks to manage agents on another person's device: all of them, or one.
func canonicalActionAsksForAgents(version uint32) bool {
	return version == canonicalActionVersionHarnessGrant || version == canonicalActionVersionAgentRequest
}

// A live grant of one agent on a device to another member's device.
type aclAgentGrant struct {
	grantId   []byte
	expiresMs int64
	aclAgentTerms
}

// Every live grant of one agent on destination to source, in the order of agents and, for each, the one that gives the
// most first: the higher level, then the later end. A grant of every agent there is requestedHarnessGrant's alone.
func (self *AclState) requestedAgentGrants(source, destination AclSubject, now time.Time) []*aclAgentGrant {
	grants := []*aclAgentGrant{}
	self.eachRequestedGrant(source, destination, now, func(row *protocol.AclRule, terms *aclAgentTerms) bool {
		if terms != nil {
			grants = append(grants, &aclAgentGrant{grantId: bytes.Clone(row.GetRuleId()), expiresMs: row.GetExpires(), aclAgentTerms: *terms})
		}
		return true
	})
	slices.SortFunc(grants, func(a, b *aclAgentGrant) int {
		return cmp.Or(a.agentId.Cmp(b.agentId), cmp.Compare(b.level, a.level), cmp.Compare(b.expiresMs, a.expiresMs), bytes.Compare(a.grantId, b.grantId))
	})
	return grants
}

// The grant that lets source at agentId on destination, nil for none. With prior, that grant alone while it stands, so
// that work under way keeps its grant and its limit; without one, the one that gives the most.
func (self *AclState) requestedAgentGrant(source, destination AclSubject, agentId Id, now time.Time, prior []byte) *aclAgentGrant {
	grants := slices.DeleteFunc(self.requestedAgentGrants(source, destination, now), func(grant *aclAgentGrant) bool {
		return grant.agentId != agentId || len(prior) != 0 && !bytes.Equal(prior, grant.grantId)
	})
	if len(grants) == 0 {
		return nil
	}
	return grants[0]
}

// Stands where a grant's id does for a device that was given agents one by one, each under a grant of its own. No grant
// has it for an id, which is longer.
var aclGrantsOfSingleAgents = []byte("agents")

// By what source may manage agents on destination: the id of a grant of them all, else aclGrantsOfSingleAgents where one
// of a single agent stands, else nil. With prior, that answer alone while it holds, so that a live link never passes from
// one to the other.
func (self *AclState) requestedManagement(source, destination AclSubject, now time.Time, prior []byte) []byte {
	if !bytes.Equal(prior, aclGrantsOfSingleAgents) {
		if grantId := self.requestedHarnessGrant(source, destination, now, prior); grantId != nil || len(prior) != 0 {
			return grantId
		}
	}
	if len(self.requestedAgentGrants(source, destination, now)) == 0 {
		return nil
	}
	return aclGrantsOfSingleAgents
}

// The grant that keeps the way from source to destination open: one of every agent there, else the one of a single agent
// that ends last. What the way may be used for is asked at each use.
func (self *AclState) requestedReach(source, destination AclSubject, now time.Time) []byte {
	if grantId := self.requestedHarnessGrant(source, destination, now, nil); grantId != nil {
		return grantId
	}
	grants := self.requestedAgentGrants(source, destination, now)
	if len(grants) == 0 {
		return nil
	}
	return slices.MaxFunc(grants, func(a, b *aclAgentGrant) int { return cmp.Compare(a.expiresMs, b.expiresMs) }).grantId
}
