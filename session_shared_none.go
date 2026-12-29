//go:build !ios_extension && !sidecar_http && (js || (ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios)))

package sidecar

import "context"

// No other maker's harness runs beside this build, so there is no session of one to share.

// Does nothing: this build runs no other maker's harness, so it has no such session to note.
func (self *Sidecar) noteSharedSession(client *AgentsClient, name AgentName, session *SharedSession) {
}

// No copies: this build shares no other harness's sessions.
func (self *Sidecar) sharedSessionCopies(fit func(copied *sharedSessionCopy) bool) []*sharedSessionCopy {
	return nil
}

// Never knows a folder on this build.
func (self *Sidecar) sharedSessionFrom(agentId Id) (folder string, known bool) {
	return "", false
}

// Refused on this build, where there is no such session to copy.
func (self *Sidecar) copySharedSession(ctx context.Context, agentId Id) (Id, error) {
	return Id{}, ErrTeamAgentElsewhere
}
