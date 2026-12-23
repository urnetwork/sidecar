//go:build !ios_extension && !sidecar_http

// Project authenticated run threads for the requesting device. A prompt id
// always comes from the message carrying it. No forwarded display claim is
// consulted to decide whether a button can be used.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"time"
)

// One interactive request, expiring even if the session is disconnected.
type attachedPrompt struct {
	Id         string `json:"id"`
	Text       string `json:"text"`
	Device     string `json:"device"`
	Personal   bool   `json:"personal"`
	Local      bool   `json:"local"`
	Relayed    bool   `json:"relayed"`
	DeadlineMs int64  `json:"deadline_ms"`
}

// The queued run starts when the session next finishes a turn.
const attachedReasonSessionTurn = "session_turn"

// The host's own progress message between those of the session.
const attachedStillWorking = "still working"

// A single task in this member's own agent repo.
type attachedCard struct {
	Id           string          `json:"id"`
	Device       string          `json:"device"`
	Harness      string          `json:"harness"`
	Session      string          `json:"session"`
	Project      string          `json:"project,omitempty"`
	State        string          `json:"state"`
	SentMs       int64           `json:"sent_ms"`
	Acknowledged bool            `json:"acknowledged"`
	Position     int             `json:"position,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	AfterTurn    bool            `json:"after_turn,omitempty"`
	Tool         string          `json:"tool,omitempty"`
	LastWords    string          `json:"last_words,omitempty"`
	Result       string          `json:"result,omitempty"`
	Stopped      string          `json:"stopped,omitempty"`
	Prompt       *attachedPrompt `json:"prompt,omitempty"`
	Stoppable    bool            `json:"stoppable"`
	Steer        string          `json:"steer,omitempty"`
	SwitchTo     string          `json:"switch_to,omitempty"`
	opening      *AgentMessageRead
	hostId       Id
	started      bool
	withdrawing  bool
	stopId       AgentMessageId
	receipt      AgentMessageId
	latest       uint64

	// what an app says in the person's language: why the run waits, an
	// attachedReason* id, or the code it was refused with
	ReasonId string `json:"reason_id,omitempty"`
	Code     string `json:"code,omitempty"`
	// what was asked, as the sender's own request has it
	Model  string `json:"model,omitempty"`
	Effort string `json:"effort,omitempty"`
	Task   string `json:"task,omitempty"`
}

// Any terminal response removes every interactive control.
func (self *attachedCard) finished() bool {
	return self.State == "failed" || self.State == "finished" || self.State == "stopped"
}

// Authorization also requires the same current local identity as the original sender.
func (self *attachedCard) answerable(prompt string, now time.Time) bool {
	current := self.Prompt
	return !self.finished() && self.State == "waiting" && current != nil && current.Id == prompt &&
		current.Personal && current.Local && current.Relayed && now.UnixMilli() < current.DeadlineMs
}

// A duplicate request, message gap, conflicting actor or delivery after the end
// makes the thread unsafe to resume. The UI cannot turn a forged inbox file
// into an authorization.
func (self *attachedVault) card(ctx context.Context, thread *AgentThreadRead, offers []*attachedOffer) (*attachedCard, error) {
	if thread.Withheld != 0 || len(thread.Messages) == 0 || !self.place.authority.MemberAgentRepo(self.place.memberId, thread.RepoId) {
		return nil, errAttachedStale
	}
	opening := thread.Messages[0]
	msg := opening.Message
	if msg.Thread != thread.Thread || msg.Kind != AgentMessageKindRun || msg.Run == nil || msg.Run.Op != "request" || msg.Seq != 1 || msg.To == nil ||
		msg.To.MemberId != self.place.memberId || msg.To.RepoId != thread.RepoId || !self.place.attachedSender(opening, false) {
		return nil, errAttachedStale
	}
	device, session, _ := strings.Cut(msg.Run.Offer, "/")
	hostId, err := parseAgentCardId(device, "offer", false)
	if err != nil || !self.place.attachedWriter(hostId, false) {
		return nil, errAttachedStale
	}
	recipient := AgentAddress{MemberId: msg.From.MemberId, Name: msg.From.Name, RepoId: msg.From.RepoId}
	if msg.From.Person {
		recipient.Name, recipient.RepoId = self.agents.personRepo(ctx, self.place)
	}
	if recipient.Name == "" || recipient.RepoId == (Id{}) {
		return nil, errAttachedStale
	}
	label := device
	if self.agents.args.HostName != nil {
		if name := self.agents.args.HostName(hostId); name != "" {
			label = name
		}
	}
	model, ok := strings.CutPrefix(msg.Run.Model, "harness/")
	binary, _, named := strings.Cut(model, "/")
	if !ok || !named || attachedDisplayName(binary) == "" {
		return nil, errAttachedStale
	}
	local := opening.SignerSidecarId == self.place.sidecarId
	card := &attachedCard{opening: opening, Id: thread.Thread.String(), Device: label, Harness: attachedDisplayName(binary),
		Model: msg.Run.Model, Effort: msg.Run.Effort, Task: msg.Run.Task,
		Session: session, State: "queued", SentMs: msg.Created.UnixMilli(), Stoppable: local, hostId: hostId, latest: 1}
	for _, offer := range offers {
		if offer.name() == msg.Run.Offer && offer.session.Agent == msg.To.Name && offer.session.Harness == binary {
			card.Device, card.Project = offer.device, offer.session.Label
		}
	}
	now := self.agents.clock.Now()
	for _, read := range thread.Messages[1:] {
		message := read.Message
		if message.Seq != card.latest+1 || message.Seq <= 1 {
			return nil, errAttachedStale
		}
		card.latest = message.Seq
		if card.finished() || message.Kind != AgentMessageKindRun || message.Run == nil || message.Thread != msg.Thread ||
			message.To == nil || message.To.MemberId != self.place.memberId || !self.place.attachedSender(read, false) {
			return nil, errAttachedStale
		}
		run := message.Run
		switch run.Op {
		case "answer", "stop", "steer":
			if card.withdrawing || read.SignerSidecarId != opening.SignerSidecarId || *msg.To != *message.To {
				return nil, errAttachedStale
			}
			if run.Op == "answer" {
				if !self.place.attachedSender(read, true) || card.Prompt == nil || card.Prompt.Id != run.Prompt ||
					!card.Prompt.Relayed || !message.Created.Before(time.UnixMilli(card.Prompt.DeadlineMs)) {
					return nil, errAttachedStale
				}
				card.Prompt = nil
			} else {
				if message.From != msg.From {
					return nil, errAttachedStale
				}
				if run.Op == "stop" {
					card.Stoppable = false
					card.Steer = ""
					card.Prompt = nil
					card.withdrawing = true
					card.stopId = message.Id
				}
			}
			continue
		}
		if *message.To != recipient || read.SignerSidecarId != hostId || message.From.Person || message.From.Name != msg.To.Name ||
			message.From.RepoId != thread.RepoId {
			return nil, errAttachedStale
		}
		card.Acknowledged = true
		switch run.Op {
		case "queued":
			if card.started {
				return nil, errAttachedStale
			}
			card.Position, card.Project = run.Place, run.Label
			card.Reason, card.ReasonId = "waiting for the session to finish its turn", attachedReasonSessionTurn
		case "started":
			if card.started {
				return nil, errAttachedStale
			}
			card.State, card.started, card.Reason, card.ReasonId = "started", true, run.Path, ""
			card.Stoppable = local && !card.withdrawing && (binary == "claude" || binary == "gemini" || binary == "codex" && run.Path == "app-server")
			if local && !card.withdrawing {
				card.Steer = "after_turn"
				if run.Path == "app-server" || run.Path == "mod" {
					card.Steer = "immediate"
				}
			}
		case "progress":
			if !card.started && run.Notice == "starts after the next turn" {
				card.AfterTurn = true
				continue
			}
			if !card.started {
				return nil, errAttachedStale
			}
			// that it still works says nothing of what it does: the last tool and words stay
			if run.Tool != "" || run.Text == nil || *run.Text != attachedStillWorking {
				card.Tool = run.Tool
				if run.Text != nil {
					card.LastWords = *run.Text
				}
			}
			if run.Notice == "cannot stop" {
				card.Stoppable = false
			}
			if run.State == "waiting" {
				card.State = "waiting"
			} else {
				card.State, card.Prompt = "started", nil
			}
		case "prompt":
			if !card.started {
				return nil, errAttachedStale
			}
			deadline := message.Created.Add(self.agents.settings.Attached.PromptRelayTimeout)
			if read.Time.Before(message.Created) && !read.Time.IsZero() {
				deadline = read.Time.Add(self.agents.settings.Attached.PromptRelayTimeout)
			}
			card.State = "waiting"
			card.Prompt = &attachedPrompt{
				Id: message.Id.String(), Text: *run.Text, Device: card.Device, Local: local, Personal: self.place.attachedWriter(self.place.sidecarId, false),
				Relayed: run.At == "relay" && !card.withdrawing, DeadlineMs: deadline.UnixMilli(),
			}
		case "result":
			if run.StopReason == "withdrawn" {
				if card.started || !card.withdrawing {
					return nil, errAttachedStale
				}
				card.receipt = message.Id
			} else if !card.started {
				return nil, errAttachedStale
			}
			card.State, card.Result, card.Stopped, card.Reason, card.ReasonId = "finished", *run.Text, run.StopReason, run.Limit, ""
			if run.StopReason == "stopped" || run.StopReason == "withdrawn" {
				card.State = "stopped"
			}
		case "refused":
			card.State, card.Reason, card.Code, card.ReasonId = "failed", run.Code+": "+run.Reason, run.Code, ""
		default:
			return nil, errAttachedStale
		}
	}
	if card.Acknowledged && card.Position > 0 && !card.started && !card.withdrawing && local && opening.isOwnPerson() {
		card.SwitchTo = "new_session"
		if msg.Run.WhenBusy == "new_session" {
			card.SwitchTo = "queue"
		}
	}
	if card.finished() {
		card.Stoppable, card.Prompt, card.Steer, card.SwitchTo = false, nil, "", ""
	} else if card.Prompt != nil && now.UnixMilli() >= card.Prompt.DeadlineMs {
		card.Prompt.Relayed = false
	}
	return card, nil
}

// Only eligible callers' own request threads have controls. The ordinary
// agent reader still enforces first-version-only and verified card bindings.
func (self *attachedVault) cards(ctx context.Context, offers []*attachedOffer) ([]*attachedCard, error) {
	repoIds, err := agentsMemberRepos(ctx, self.agents, self.place)
	if err != nil {
		return nil, err
	}
	cards := []*attachedCard{}
	for _, repoId := range repoIds {
		if !self.place.authority.MemberAgentRepo(self.place.memberId, repoId) {
			continue
		}
		ids, err := self.agents.Threads(ctx, repoId)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			thread, err := self.agents.Thread(ctx, repoId, id)
			if err != nil {
				return nil, err
			}
			card, err := self.card(ctx, thread, offers)
			if err == nil {
				cards = append(cards, card)
			}
		}
	}
	slices.SortFunc(cards, func(a, b *attachedCard) int {
		if a.SentMs != b.SentMs {
			if a.SentMs > b.SentMs {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Id, b.Id)
	})
	return cards, nil
}
