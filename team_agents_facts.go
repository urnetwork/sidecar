//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"encoding/hex"

	"github.com/urnetwork/sidecar/protocol"
)

// What a pending request asks, nil for one that isn't for a session.
func (self *Sidecar) TeamAgentRequestFacts(ctx context.Context, request *StoredApprovalRequest) *TeamAgentRequestFacts {
	if request == nil || request.Action == nil {
		return nil
	}
	action := request.Action.Action
	terms := aclAgentRequestTerms(action)
	if terms == nil {
		return nil
	}
	names := self.teamProjectNames(ctx)
	facts := &TeamAgentRequestFacts{AgentId: terms.agentId, DeviceId: recordIdOf(action.GetSubject()),
		TeamAgentGiven: TeamAgentGiven{Level: teamAgentLevelOf(terms.level), UntilMillis: action.GetExpiresMillis(), LimitNanoUsd: terms.spendLimitNanoUsd},
		Reason:         request.Request.GetSummary()}
	facts.DeviceName = names.devices[facts.DeviceId]
	if agent := self.sharedHarnessAgent(terms.agentId); agent != nil {
		if row, open := agent.manageListRow(); open {
			facts.AgentName, facts.HarnessName = self.teamAgentShownAs(terms.agentId, row.Name)
		}
	}
	facts.Copied = teamAgentCopied(facts.HarnessName)
	state, _ := self.verifiedConfigState()
	if state == nil {
		return facts
	}
	facts.MemberId = state.memberIdOf(facts.DeviceId)
	facts.MemberName = names.members[facts.MemberId]
	if facts.AgentName == "" {
		// asked on another of the person's devices: the name that the session's own device shows
		if device, ok := teamAgentRequestDevice(action); ok {
			ref := TeamAgentRef{DeviceId: device, AgentId: terms.agentId}
			facts.AgentName = self.shownSessionName(ref)
			if item := self.shownTeamAgents()[ref]; item != nil {
				facts.HarnessName = item.Announcement.GetWho().GetHarness()
			}
		}
	}
	facts.Copied = teamAgentCopied(facts.HarnessName)
	target, _ := teamAgentRequestDevice(action)
	if acl, err := state.Acl(); err == nil {
		now := clockOrReal(self.clock).Now()
		facts.Replaces = teamAgentGivenOf(acl.requestedAgentGrant(AclSidecarSubject(facts.DeviceId), AclSidecarSubject(target), terms.agentId, now, nil))
	}
	return facts
}

// A grant as its two people read it, nil for none.
func teamAgentGivenOf(grant *aclAgentGrant) *TeamAgentGiven {
	if grant == nil {
		return nil
	}
	return &TeamAgentGiven{GrantKey: hex.EncodeToString(grant.grantId), Level: teamAgentLevelOf(grant.level), UntilMillis: grant.expiresMs,
		LimitNanoUsd: grant.spendLimitNanoUsd}
}

// "" for a level this build doesn't name.
func teamAgentLevelOf(level protocol.AclAgentLevel) TeamAgentLevel {
	switch level {
	case protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK:
		return TeamAgentLevelLook
	case protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT:
		return TeamAgentLevelPrompt
	}
	return ""
}

// The session's lead agent of that id, open in a Harness of this Sidecar; nil for none and for a helper, which is shared
// with its session and never by itself.
func (self *Sidecar) sharedHarnessAgent(agentId Id) *harnessAgent {
	harness := self.builtHarness()
	if harness == nil {
		return nil
	}
	agent, ok := harness.agentOf(agentId)
	if !ok || agent.parent != nil {
		return nil
	}
	return agent
}
