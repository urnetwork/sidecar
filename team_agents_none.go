//go:build !ios_extension && !sidecar_http && js && !sidecar_page

package sidecar

// The team's sessions: what this person sees of them and does with them (team_agents_types.go has the values and the rules).
// A build that opens no link to another device offers none of it.

import (
	"context"

	"google.golang.org/protobuf/proto"
)

// The sessions that the team's people show, this person's own among them, by whose they are. ErrTeamAgentsNone where the
// network has none of this.
func (self *Sidecar) TeamAgents(ctx context.Context) (*TeamAgents, error) {
	return nil, ErrTeamAgentsNone
}

// This person's own session of a name, on this device or another of theirs. ErrTeamAgentGone for any other.
func (self *Sidecar) TeamAgentPage(ctx context.Context, name string) (*TeamAgentPage, error) {
	return nil, ErrTeamAgentsNone
}

// The answers of every session on this device that wait for this person's word, the oldest first.
func (self *Sidecar) TeamAgentAnswers(ctx context.Context) ([]*TeamAgentWaitingAnswer, error) {
	return nil, ErrTeamAgentsNone
}

// A teammate's session that this person was given, asked of its device now. One that doesn't answer is TeamAgentAway, and one
// whose access is over TeamAgentOver: neither is an error.
func (self *Sidecar) TeamAgentUse(ctx context.Context, ref TeamAgentRef) (*TeamAgentUse, error) {
	return nil, ErrTeamAgentsNone
}

// Asks a teammate for one of their sessions, and answers the request's id.
func (self *Sidecar) AskTeamAgent(ctx context.Context, args *TeamAgentAskArgs) (Id, error) {
	return Id{}, ErrTeamAgentsNone
}

// Takes a waiting request that this device filed back.
func (self *Sidecar) CancelTeamAgentRequest(ctx context.Context, requestId Id, confirmed bool) error {
	return ErrTeamAgentsNone
}

// Shows a session to the team or hides it.
func (self *Sidecar) ShowTeamAgent(ctx context.Context, args *TeamAgentShowArgs) error {
	return ErrTeamAgentsNone
}

// Ends an access, whoever of the two it is.
func (self *Sidecar) EndTeamAgentAccess(ctx context.Context, args *TeamAgentEndArgs) error {
	return ErrTeamAgentsNone
}

// Gives a teammate's session a task. An error that isn't one of this file's may mean that it was taken.
func (self *Sidecar) SendTeamAgentTask(ctx context.Context, args *TeamAgentTaskArgs) error {
	return ErrTeamAgentsNone
}

// Stops what a teammate's session does for this person.
func (self *Sidecar) StopTeamAgent(ctx context.Context, ref TeamAgentRef, confirmed bool) error {
	return ErrTeamAgentsNone
}

// Sends an answer, or keeps it.
func (self *Sidecar) DecideTeamAgentAnswer(ctx context.Context, args *TeamAgentAnswerArgs) error {
	return ErrTeamAgentsNone
}

// See team_agents_facts.go.
func (self *Sidecar) TeamAgentRequestFacts(ctx context.Context, request *StoredApprovalRequest) *TeamAgentRequestFacts {
	return nil
}

// See team_agents_sheet.go.
func (self *Sidecar) addSessionAccessFacts(facts *harnessSaveFacts, view *TeamAccessView, names map[Id]string, message proto.Message) bool {
	return false
}
