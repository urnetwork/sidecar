//go:build !ios_extension && !sidecar_http

// What an app without a Sidecar of its own, and ur, ask the daemon about the team's sessions: the names and params of
// daemon_team_agents.go's methods. A TeamAgentRef goes as its fields, and a reply is team_agents_types.go's value.

package sidecar

const (
	// a TeamAgents
	DaemonMethodTeamAgents = "team.agents"
	// a TeamAgentPage, of DaemonTeamAgentParams.AgentId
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
	AgentId *Id `json:"agent_id,omitempty"`
	// use, stop: a teammate's session
	Ref *TeamAgentRef `json:"ref,omitempty"`
	// cancel
	RequestId *Id `json:"request_id,omitempty"`
}

type DaemonTeamAgentAnswersReply struct {
	Answers []*TeamAgentWaitingAnswer `json:"answers"`
}

type DaemonTeamAgentAskParams struct {
	Network        string         `json:"network,omitempty"`
	Ref            TeamAgentRef   `json:"ref"`
	Level          TeamAgentLevel `json:"level"`
	LimitNanoUsd   uint64         `json:"limit_nano_usd,omitempty"`
	UntilMillis    int64          `json:"until_millis"`
	NotAfterMillis int64          `json:"not_after_millis,omitempty"`
	Reason         string         `json:"reason,omitempty"`
}

type DaemonTeamAgentAskReply struct {
	RequestId Id `json:"request_id"`
}

type DaemonTeamAgentShowParams struct {
	Network string `json:"network,omitempty"`
	AgentId Id     `json:"agent_id"`
	Shown   bool   `json:"shown"`
}

type DaemonTeamAgentEndParams struct {
	Network  string `json:"network,omitempty"`
	GrantKey string `json:"grant_key"`
}

type DaemonTeamAgentTaskParams struct {
	Network string       `json:"network,omitempty"`
	Ref     TeamAgentRef `json:"ref"`
	TaskId  Id           `json:"task_id"`
	Text    string       `json:"text"`
}

type DaemonTeamAgentAnswerParams struct {
	Network  string `json:"network,omitempty"`
	AnswerId Id     `json:"answer_id"`
	Send     bool   `json:"send"`
	Digest   string `json:"digest"`
}
