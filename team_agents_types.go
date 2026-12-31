//go:build !ios_extension && !sidecar_http

// The team's sessions as one of its people sees them (owner decisions 1490, 1513, 1516 and 1517): the sessions of a
// harness that somebody chose to show to their team, what this person was given of each, their newest request for it, and,
// for a session of their own, whom they gave it and the answers that wait for their word. One set of values for every app,
// ur and the daemon's methods (daemon_team_agents.go); the reads and acts are team_agents.go's. Code says agent where a
// person reads session: one of these is a whole session, its helpers with it.
//
//	names    a person is named by the address that the network's config resolves them to, and a device by the name the
//	         config gives it; "" where it has none. A session's name, a reason, a task and an answer are what people and
//	         agents wrote: untrusted text
//	acts     each is a person's own, Confirmed by their press in an app or at ur's terminal. An agent and a program make none
//	answer   what an agent answered a teammate goes out only by its person's word, over the very text that they read

package sidecar

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// The network is no team, or nothing of this is on here.
	ErrTeamAgentsNone = errors.New("this network's people can't show each other sessions")
	// The team's rules don't allow asking yet.
	ErrTeamAgentRules = errors.New("the team's rules don't allow asking for a teammate's session")
	// The session isn't shown any more, or the request, the access or the answer is gone.
	ErrTeamAgentGone = errors.New("there is no such session, request, access or answer any more")
	// It takes no requests now.
	ErrTeamAgentClosed = errors.New("this session takes no requests")
	// This person has as many open requests as may be at once.
	ErrTeamAgentRequestLimit = errors.New("too many open requests for sessions")
	// The session is on another device, which alone can do this.
	ErrTeamAgentElsewhere = errors.New("the session is on another device, which alone can do this")
	// The session takes no more tasks before it is done with the ones it has.
	ErrTeamAgentBusy = errors.New("the session takes no further task now")
	// Nobody knows whether the task reached the session. It is never sent again by itself.
	ErrTeamAgentTaskUnsure = errors.New("this task may have reached the session: look there before giving it again")
	// What the person was given doesn't allow it.
	ErrTeamAgentLevel = errors.New("this access lets nobody give the session a task")
	// The answer isn't the one that was read, or can't be sent: it is too long, or the access ended.
	ErrTeamAgentAnswerBlocked = errors.New("this answer can't be sent")
	// Only the person themselves may do it, in an app or at the terminal.
	ErrTeamAgentPerson = errors.New("only a person shares, asks for and uses a teammate's session")
)

// What a session does now, as far as this device knows.
const (
	TeamAgentWorks = "works"
	TeamAgentWaits = "waits"
	// Its device doesn't answer.
	TeamAgentAway = "away"
	// The access is over. Of a TeamAgentUse alone.
	TeamAgentOver = "ended"
)

// Why a session did nothing more for a teammate (TeamAgentUse.Held).
const (
	TeamAgentHeldLimit = "limit"
	TeamAgentHeldEnded = "ended"
	TeamAgentHeldModel = "model"
	TeamAgentHeldTool  = "tool"
)

// What came of the newest task that a teammate gave (TeamAgentAnswer.State).
const (
	TeamAgentAnswerWorking = "working"
	// Its person reads the answer before it goes out.
	TeamAgentAnswerWaiting = "waiting"
	TeamAgentAnswerSent    = "sent"
	TeamAgentAnswerNotSent = "not_sent"
	// The session ended without one.
	TeamAgentAnswerNone = "none"
)

// Why an answer can't be sent (TeamAgentWaitingAnswer.Blocked).
const (
	TeamAgentBlockedLong  = "long"
	TeamAgentBlockedEnded = "ended"
)

// Why a session can't be shown to the team (TeamAgentPage.NotShown).
const (
	// It isn't open on its device now, or its device knows nothing of a session in another maker's harness.
	TeamAgentNotShownClosed = "closed"
)

// One session on one device.
type TeamAgentRef struct {
	DeviceId Id `json:"device_id"`
	AgentId  Id `json:"agent_id"`
}

// "<device>/<session>", which ParseTeamAgentRef reads.
func (self TeamAgentRef) String() string {
	return self.DeviceId.String() + "/" + self.AgentId.String()
}

// The session that a TeamAgentRef's text names.
func ParseTeamAgentRef(text string) (TeamAgentRef, error) {
	device, agent, _ := strings.Cut(text, "/")
	deviceId, deviceErr := ParseId(device)
	agentId, agentErr := ParseId(agent)
	if deviceErr != nil || agentErr != nil || deviceId == (Id{}) || agentId == (Id{}) {
		return TeamAgentRef{}, fmt.Errorf("%w: %q names no session", ErrTeamAgentGone, text)
	}
	return TeamAgentRef{DeviceId: deviceId, AgentId: agentId}, nil
}

// The team's sessions, as TeamAgents answers them.
type TeamAgents struct {
	Agents []*TeamAgent `json:"agents"`
	// Asking isn't allowed by the team's rules; and this person may change them.
	Closed         bool `json:"closed,omitempty"`
	CanChangeRules bool `json:"can_change_rules,omitempty"`
}

// One session that somebody shows to the team.
type TeamAgent struct {
	TeamAgentRef
	// Untrusted text.
	Name string `json:"name,omitempty"`
	// The harness it is in, "" where the device didn't say, and the device.
	HarnessName string `json:"harness_name,omitempty"`
	// It is in another maker's harness, and what others ask for is worked on in a copy of it (session_shared.go).
	Copied     bool   `json:"copied,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	MemberId   Id     `json:"member_id"`
	MemberName string `json:"member_name,omitempty"`
	// It is this person's own.
	Own bool `json:"own,omitempty"`
	// It takes requests.
	Open bool `json:"open,omitempty"`
	// What this person was given of it, nil for nothing; then also what it does now, a TeamAgent* work value, or "" where
	// nobody asked its device: ur daemon does once the person gave this computer's unlock (TeamAgentUse).
	Given *TeamAgentGiven `json:"given,omitempty"`
	Work  string          `json:"work,omitempty"`
	// This person's newest request, nil for none and for one they took back.
	Request *TeamAgentRequest `json:"request,omitempty"`
}

// A person's own request for a session.
type TeamAgentRequest struct {
	RequestId    Id                    `json:"request_id"`
	State        DirectoryRequestState `json:"state"`
	Level        TeamAgentLevel        `json:"level"`
	LimitNanoUsd uint64                `json:"limit_nano_usd,omitempty"`
	AtMillis     int64                 `json:"at_millis"`
	// When the request itself ends unanswered.
	NotAfterMillis int64 `json:"not_after_millis,omitempty"`
	// When the access asked for, or given, ends.
	AccessUntilMillis int64 `json:"access_until_millis,omitempty"`
	// Approved, and this device's copy of the network's log hasn't reached the grant yet.
	Landing bool `json:"landing,omitempty"`
	// This device filed it, and can take it back.
	Mine bool `json:"mine,omitempty"`
}

// A session of this person's own, as its page shows whom it is shared with.
type TeamAgentPage struct {
	Name string `json:"name"`
	// Zero for one on another device that this device doesn't know by its id.
	AgentId     Id     `json:"agent_id"`
	HarnessName string `json:"harness_name,omitempty"`
	// It is on this device, which alone shows it, ends access and sends answers; else on DeviceName.
	Here       bool   `json:"here,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	// Showing one is on here; whether the team sees it; and why it can't be shown, a TeamAgentNotShown* value, "" for nothing.
	Offered  bool   `json:"offered,omitempty"`
	Shown    bool   `json:"shown,omitempty"`
	NotShown string `json:"not_shown,omitempty"`
	// It is in another maker's harness: a copy of it is what the team sees and gives tasks to (session_shared.go). Then the
	// folder on this device whose files a copy gets, "" for none, and what the newest copy got, nil before the first.
	Copied bool               `json:"copied,omitempty"`
	Folder string             `json:"folder,omitempty"`
	Copy   *TeamAgentCopyMade `json:"copy,omitempty"`
	// The rest is for Here alone.
	Access  []*TeamAgentAccess        `json:"access,omitempty"`
	Answers []*TeamAgentWaitingAnswer `json:"answers,omitempty"`
}

// The copy of a session that the team is shown in its place.
type TeamAgentCopyMade struct {
	AgentId  Id    `json:"agent_id"`
	AtMillis int64 `json:"at_millis"`
	// The files it got, and those left out: too large, too many or with a secret that this device knows.
	FileCount    int `json:"file_count"`
	LeftOutCount int `json:"left_out_count,omitempty"`
}

// One person's access to a session of this person's.
type TeamAgentAccess struct {
	TeamAgentGiven
	MemberId   Id     `json:"member_id"`
	MemberName string `json:"member_name,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	// What their work cost so far, and whether the session works for them now.
	SpentNanoUsd uint64 `json:"spent_nano_usd,omitempty"`
	Works        bool   `json:"works,omitempty"`
}

// An answer that waits for this person's word before a teammate gets it.
type TeamAgentWaitingAnswer struct {
	AnswerId  Id     `json:"answer_id"`
	AgentId   Id     `json:"agent_id"`
	AgentName string `json:"agent_name,omitempty"`
	// Who asked, and on which device.
	MemberName string `json:"member_name,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	// What they asked, and the whole answer: untrusted text, with no character in it that a screen wouldn't show.
	Task string `json:"task"`
	Text string `json:"text"`
	// Names the text that was read, for its sending (TeamAgentAnswerArgs.Digest).
	Digest string `json:"digest"`
	// Until when it can be sent.
	UntilMillis int64 `json:"until_millis,omitempty"`
	// A TeamAgentBlocked* value, "" for one that can be sent.
	Blocked string `json:"blocked,omitempty"`
}

// A teammate's session while this person uses it.
type TeamAgentUse struct {
	TeamAgentRef
	// A TeamAgent* work value.
	Work string `json:"work"`
	// A TeamAgentHeld* value, "" for nothing.
	Held string `json:"held,omitempty"`
	// What can be done now.
	CanSend bool `json:"can_send,omitempty"`
	CanStop bool `json:"can_stop,omitempty"`
	// The person opened the way to its device, for the control connection that asked, also where the device is away. Said by
	// ur daemon alone.
	Opened bool `json:"opened,omitempty"`
	// Of the newest task, nil before the first.
	Answer *TeamAgentAnswer `json:"answer,omitempty"`
}

// What came of a task.
type TeamAgentAnswer struct {
	// A TeamAgentAnswer* value.
	State string `json:"state"`
	// Of one that was sent, whole: untrusted text.
	Text string `json:"text,omitempty"`
}

// A person's request for a teammate's session.
type TeamAgentAskArgs struct {
	Ref   TeamAgentRef
	Level TeamAgentLevel
	// The most their work may cost, needed at the prompt level and 0 at the other.
	LimitNanoUsd uint64
	// When the access ends, and until when the request can be answered.
	UntilMillis    int64
	NotAfterMillis int64
	Reason         string
	Confirmed      bool
}

// Shows one of this person's sessions to the team, or takes it out of what they see. Who has access keeps it.
type TeamAgentShowArgs struct {
	AgentId   Id
	Shown     bool
	Confirmed bool
}

// Ends an access: one to a session of this person's, or the one they were given.
type TeamAgentEndArgs struct {
	GrantKey  string
	Confirmed bool
	// Their presence, where the log asks for it, and always in a browser.
	Check SidecarPresenceCheck
}

// Gives a teammate's session a task.
type TeamAgentTaskArgs struct {
	Ref TeamAgentRef
	// Names this task: the same one is never taken twice.
	TaskId    Id
	Text      string
	Confirmed bool
}

// Sends an answer to who asked, or keeps it from them for good.
type TeamAgentAnswerArgs struct {
	AnswerId Id
	Send     bool
	// Of the text that the person read (TeamAgentWaitingAnswer.Digest): another one isn't sent.
	Digest    string
	Confirmed bool
	// Their presence, always in a browser.
	Check SidecarPresenceCheck
}
