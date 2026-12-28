//go:build !ios_extension && !sidecar_http && (js || (ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios)))

package sidecar

import "context"

// No other maker's harness runs beside this build, so there is no session of one to share.

func (self *Sidecar) noteSharedSession(client *AgentsClient, name AgentName, session *SharedSession) {
}

func (self *Sidecar) sharedSessionCopies(fit func(copied *sharedSessionCopy) bool) []*sharedSessionCopy {
	return nil
}

func (self *Sidecar) sharedSessionFrom(agentId Id) (folder string, known bool) {
	return "", false
}

func (self *Sidecar) copySharedSession(ctx context.Context, agentId Id) (Id, error) {
	return Id{}, ErrTeamAgentElsewhere
}
