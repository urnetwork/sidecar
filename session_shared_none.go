//go:build !ios_extension && !sidecar_http && (js || ios || android || sdk_mobile_bind)

package sidecar

import "context"

// No other maker's harness runs beside this build, so there is no session of one to share.

// Nothing: see the file's header.
func (self *Sidecar) noteSharedSession(client *AgentsClient, name AgentName, session *SharedSession) {
}

// None: see the file's header.
func (self *Sidecar) sharedSessionCopies(fit func(copied *sharedSessionCopy) bool) []*sharedSessionCopy {
	return nil
}

// None: see the file's header.
func (self *Sidecar) sharedSessionFrom(agentId Id) (folder string, known bool) {
	return "", false
}

// Refused: the session is elsewhere.
func (self *Sidecar) copySharedSession(ctx context.Context, agentId Id) (Id, error) {
	return Id{}, ErrTeamAgentElsewhere
}
