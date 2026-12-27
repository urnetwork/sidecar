//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

// What the key origin's sheet says of access to a session that ends (repo_access_facts.go does it for a repository):
// whose, to which session on which device, and what they have now, from the statement's own bytes and this device's
// verified policy. A session's name is what its device shows, beside its id.

import (
	"bytes"
	"encoding/hex"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	HarnessSaveWordSessionAccessTakenBack = "session_access_taken_back"

	HarnessSaveFactSession = "session"
	harnessSaveWordSession = "session_"
)

// Adds the lines of a statement that ends an access to a session. Whether it is one that this device can say: any other
// grant's end is said by its type alone, which no browser is asked to confirm.
func (self *Sidecar) addSessionAccessFacts(facts *harnessSaveFacts, view *TeamAccessView, names map[Id]string, message proto.Message) bool {
	revoke, ok := message.(*bridge.GrantRevoke)
	state, err := self.verifiedConfigState()
	if !ok || err != nil || state == nil {
		return false
	}
	acl, err := state.Acl()
	if err != nil {
		return false
	}
	now := clockOrReal(self.clock).Now()
	for i := range acl.rules {
		row := acl.rules[i].row
		if !bytes.Equal(row.GetRuleId(), revoke.GetGrantId()) || len(row.GetAgentId()) == 0 || len(row.GetTargets()) != 1 {
			continue
		}
		source, ok := acl.grantSubject(&acl.rules[i])
		device, err := IdFromBytes(row.GetTargets()[0].GetSidecarId())
		agentId, agentErr := IdFromBytes(row.GetAgentId())
		if !ok || err != nil || agentErr != nil {
			return false
		}
		grant := acl.requestedAgentGrant(AclSidecarSubject(source), AclSidecarSubject(device), agentId, now, row.GetRuleId())
		memberId := state.memberIdOf(source)
		if grant == nil || memberId == (Id{}) {
			return false
		}
		facts.part(HarnessSaveWordSessionAccessTakenBack, "somebody's access to a session ends")
		facts.network(HarnessSaveFactSession, self.shownSessionName(TeamAgentRef{DeviceId: device, AgentId: agentId}), agentId)
		facts.devices(ApprovalLineDevice, names, device).person(view, memberId)
		level := string(teamAgentLevelOf(grant.level))
		facts.word(HarnessSaveFactAccess, HarnessSaveFactAccess, harnessSaveWordSession+level, level)
		facts.until(grant.expiresMs)
		return true
	}
	return false
}

// The name of a session as its device shows it to the team, "" for one that isn't shown.
func (self *Sidecar) shownSessionName(ref TeamAgentRef) string {
	client := self.Directory()
	if client == nil {
		return ""
	}
	items, err := client.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRun, ActiveOnly: true})
	if err != nil {
		return ""
	}
	for _, item := range items {
		if item.SignerSidecarId == ref.DeviceId && hex.EncodeToString(item.Announcement.GetWho().GetAgentId()) == hex.EncodeToString(ref.AgentId[:]) {
			return item.Announcement.GetWhat().GetTitle()
		}
	}
	return ""
}
