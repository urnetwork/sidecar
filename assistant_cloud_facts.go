//go:build !ios_extension && !sidecar_http

// A person's cloud computer as a server of assistants outside URnetwork (owner decision 1613): what it knows of itself, and
// how the person's other devices ask it. It is an agents' enclave, which holds no member's keys and shows no page, so its
// switch isn't on itself:
//
//	turn on   from any device of the person's, over the link by which they manage it: the computer files a request for its own
//	          address, and their yes stands in the network's log (acl_assistant_publish.go). Nothing serves before it
//	turn off  from there too: the address goes, the grant is revoked, and every assistant of this computer is out at once.
//	          Taking the grant back under Lasting approvals does the same
//	stop      its next start is another computer to the network, so it starts turned off
//
// The four methods are the daemon's own (DaemonMethodAssistants*), beside those for its public names (assistant_cloud_answer.go),
// with the same callers: the person at another device of theirs, never an agent, a program, a link with a login or anything
// inside the agents' container.

package sidecar

import (
	"context"
)

// The switch on a person's cloud computer (assistantCloud).
type assistantsCloudHere interface {
	status() *AssistantServerStatus
	turnOn(ctx context.Context) (refused string, err error)
	turnOff(ctx context.Context) (refused string, err error)
	connect() (refused string, err error)
}

// Fills facts for this device where it is a person's cloud computer. Another enclave stays one.
func (self *Assistants) cloudFacts(facts *AssistantServeFacts, sidecarId Id) {
	state, err := self.aclState()
	if err != nil {
		facts.Network = false
		return
	}
	if state.harnessEnclaveMember(AclSidecarSubject(sidecarId), self.sidecar.clock.Now()) == (Id{}) {
		return
	}
	facts.Enclave, facts.MemberDevice, facts.Cloud = false, true, true
	grantId, err := self.cloudGrant(sidecarId)
	if err != nil {
		facts.Network = false
		return
	}
	facts.Granted = grantId != nil
	internet, err := self.sidecar.EnclaveInternet()
	facts.Internet = err == nil && internet
}

// The access state this device acts on.
func (self *Assistants) aclState() (*AclState, error) {
	config, err := self.sidecar.configState()
	if err != nil {
		return nil, err
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil || follower.AclEngine() == nil {
		return config.Acl()
	}
	if state := follower.AclEngine().State(); state != nil {
		return state, nil
	}
	return config.Acl()
}

// The grant under which the cloud computer sidecarId serves, nil for none. An error is a state that doesn't say.
func (self *Assistants) cloudGrant(sidecarId Id) ([]byte, error) {
	config, err := self.sidecar.configState()
	if err != nil {
		return nil, err
	}
	state, err := self.aclState()
	if err != nil {
		return nil, err
	}
	scope, err := assistantScope(config, sidecarId)
	if err != nil {
		// its place in the Team gives it no address, so nothing it was allowed counts
		return nil, nil
	}
	return state.assistantGrant(sidecarId, AssistantHost(config.NetworkId(), sidecarId, scope), self.sidecar.clock.Now()), nil
}

// Whether sidecarId is a cloud computer of memberId's now.
func (self *Assistants) cloudOf(sidecarId Id, memberId Id) bool {
	state, err := self.aclState()
	return err == nil && memberId != (Id{}) && state.harnessEnclaveMember(AclSidecarSubject(sidecarId), self.sidecar.clock.Now()) == memberId
}
