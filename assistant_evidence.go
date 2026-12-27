//go:build !sidecar_http && !ios_extension

// What the sockets service holds an assistants' host to (assistant_address.go).

package sidecar

import (
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the network's verified rows say of a device that asks for its host.
type AssistantEvidence struct {
	host string
}

// The evidence for device at now, nil for one that may not serve. No other source counts: neither the caller's word nor
// its membership alone.
func (self *AclGateSnapshot) AssistantEvidence(network Id, device Id, now time.Time) *AssistantEvidence {
	if self == nil || self.Config == nil || self.Acl == nil || network == (Id{}) || device == (Id{}) || self.Config.NetworkId() != network {
		return nil
	}
	facts := &AssistantServeFacts{Network: true}
	if row := self.Config.SidecarRow(device); row != nil {
		const refused = bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY | bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED
		memberId, err := IdFromBytes(row.GetMemberId())
		facts.Enclave = self.Acl.assistantEnclave(device)
		facts.MemberDevice = err == nil && row.GetRevokedAt() == 0 && row.GetCapabilities()&uint32(refused) == 0 && self.Acl.EvsMember(device, memberId, now)
	}
	scope, err := assistantScope(self.Config, device)
	if err != nil {
		return nil
	}
	host := AssistantHost(network, device, scope)
	if facts.Enclave && self.Acl.harnessEnclaveMember(AclSidecarSubject(device), now) != (Id{}) {
		// the person's yes stands in the log. Whether it has internet access now, the computer itself holds to
		facts.Enclave, facts.MemberDevice, facts.Cloud, facts.Internet = false, true, true, true
		facts.Granted = self.Acl.assistantGrant(device, host, now) != nil
	}
	if facts.Refusal() != AssistantServes {
		return nil
	}
	return &AssistantEvidence{host: host}
}

// The label of the Team scope that device holds, "" for none. One that is a tag's or another member's, and two at once,
// name no host for it.
func assistantScope(config *ConfigState, device Id) (string, error) {
	scope, scoped := config.TeamScopeForDevice(device)
	if !scoped {
		return "", nil
	}
	memberId, err := IdFromBytes(config.SidecarRow(device).GetMemberId())
	if err != nil || scope.Label == "" || scope.MemberId != memberId || scope.TagId != (Id{}) || strings.Contains(scope.Label, ".") {
		return "", ErrAssistantScope
	}
	return scope.Label, nil
}

// Whether the network's config lists device as a computer in the cloud.
func (self *AclState) assistantEnclave(device Id) bool {
	row := self.sidecarState(device)
	return row != nil && configRowEnclave(row.facts.Row)
}

// Whether the device may take host.
func (self *AssistantEvidence) Holds(host string) bool {
	return self != nil && host != "" && host == self.host
}
