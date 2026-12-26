// A request for one agent on another person's device: version 10 of access_request. It asks for what version 8 does,
// narrowed to that agent, to a level and, where the requester may prompt it, to what their work may cost. Version 8
// keeps its bytes and its meaning and never carries these fields.
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"math"

	"github.com/urnetwork/sidecar/protocol"
)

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
