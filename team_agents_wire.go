//go:build !ios_extension && !sidecar_http

// What an app without a Sidecar of its own, and ur, ask the daemon about the team's sessions: the names and params of
// daemon_team_agents.go's methods. A TeamAgentRef goes as its fields, and a reply is team_agents_types.go's value.

package sidecar

const (
	// a TeamAgents
	DaemonMethodTeamAgents = "team.agents"
	// a TeamAgentPage, of DaemonTeamAgentParams.Name
	DaemonMethodTeamAgentPage = "team.agents.page"
	// a DaemonTeamAgentAnswersReply
	DaemonMethodTeamAgentAnswers = "team.agents.answers"
	// a TeamAgentUse
	DaemonMethodTeamAgentUse = "team.agents.use"

	// Confirm methods: a person's own acts. Ask answers a DaemonTeamAgentAskReply, the others nothing.
	DaemonMethodTeamAgentAsk    = "team.agents.ask"
	DaemonMethodTeamAgentCancel = "team.agents.cancel"
	DaemonMethodTeamAgentShow   = "team.agents.show"
	DaemonMethodTeamAgentEnd    = "team.agents.end"
	DaemonMethodTeamAgentTask   = "team.agents.task"
	DaemonMethodTeamAgentStop   = "team.agents.stop"
	DaemonMethodTeamAgentAnswer = "team.agents.answer"
)

// The params of the reads, of cancel and of stop: each names what it is about in its own field, and nothing else.
type DaemonTeamAgentParams struct {
	Network string `json:"network,omitempty"`
	// page: a session of this person's own
	Name string `json:"name,omitempty"`
	// use, stop: a teammate's session
	Ref *TeamAgentRef `json:"ref,omitempty"`
	// cancel
	RequestId *Id `json:"request_id,omitempty"`
}

// The answers of teammates' sessions that wait for this person.
type DaemonTeamAgentAnswersReply struct {
	Answers []*TeamAgentWaitingAnswer `json:"answers"`
}

// A request for access to a teammate's agent: which level, how much it may spend and until when.
type DaemonTeamAgentAskParams struct {
	Network        string         `json:"network,omitempty"`
	Ref            TeamAgentRef   `json:"ref"`
	Level          TeamAgentLevel `json:"level"`
	LimitNanoUsd   uint64         `json:"limit_nano_usd,omitempty"`
	UntilMillis    int64          `json:"until_millis"`
	NotAfterMillis int64          `json:"not_after_millis,omitempty"`
	Reason         string         `json:"reason,omitempty"`
}

// The id of the request that was filed.
type DaemonTeamAgentAskReply struct {
	RequestId Id `json:"request_id"`
}

// Shows one of the person's sessions to the team, or hides it.
type DaemonTeamAgentShowParams struct {
	Network string `json:"network,omitempty"`
	AgentId Id     `json:"agent_id"`
	Shown   bool   `json:"shown"`
}

// Ends one access that was given.
type DaemonTeamAgentEndParams struct {
	Network  string `json:"network,omitempty"`
	GrantKey string `json:"grant_key"`
}

// A task for a teammate's agent, under an id that keeps a repeat from giving it twice.
type DaemonTeamAgentTaskParams struct {
	Network string       `json:"network,omitempty"`
	Ref     TeamAgentRef `json:"ref"`
	TaskId  Id           `json:"task_id"`
	Text    string       `json:"text"`
}

// The person's word on whether an answer is sent, with the digest of what they saw.
type DaemonTeamAgentAnswerParams struct {
	Network  string `json:"network,omitempty"`
	AnswerId Id     `json:"answer_id"`
	Send     bool   `json:"send"`
	Digest   string `json:"digest"`
}
