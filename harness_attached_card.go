//go:build !ios_extension && !sidecar_http

// Project authenticated run threads for the requesting device. A prompt id
// always comes from the message carrying it. No forwarded display claim is
// consulted to decide whether a button can be used.

package sidecar

import (
	"cmp"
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
	NewSession   bool            `json:"new_session,omitempty"`
	AfterTurn    bool            `json:"after_turn,omitempty"`
	Tool         string          `json:"tool,omitempty"`
	LastWords    string          `json:"last_words,omitempty"`
	Result       string          `json:"result,omitempty"`
	Stopped      string          `json:"stopped,omitempty"`
	Prompt       *attachedPrompt `json:"prompt,omitempty"`
	Stoppable    bool            `json:"stoppable"`
	Steer        string          `json:"steer,omitempty"`
	SwitchTo     string          `json:"switch_to,omitempty"`
	// What the run request or the run waits on that nobody here can end: the session's own next turn, its device's
	// return, or the person at that device.
	Waits   string `json:"waits,omitempty"`
	opening *AgentMessageRead
	hostId  Id
	relayed bool
	started bool
	// queued for a harness that can start another session
	canStart    bool
	withdrawing bool
	stopId      AgentMessageId
	receipt     AgentMessageId
	latest      uint64

	// what an app says in the person's language: why the run waits, an
	// attachedReason* id, or the code it was refused with
	ReasonId string `json:"reason_id,omitempty"`
	Code     string `json:"code,omitempty"`
	// what was asked, as the sender's own request has it
	Model  string `json:"model,omitempty"`
	Effort string `json:"effort,omitempty"`
	Task   string `json:"task,omitempty"`
}

// Why a run ended whose session closed under it.
const attachedSessionClosed = "session_closed"

// Any terminal response removes every interactive control.
func (self *attachedCard) finished() bool {
	return self.State == "failed" || self.State == "finished" || self.State == "stopped"
}

// What the card waits on now, "" while it waits on nothing of the three.
func (self *attachedCard) waitsOn(now time.Time, awayAfter time.Duration) string {
	sent := time.UnixMilli(self.SentMs)
	switch {
	case self.finished() || self.withdrawing:
	case self.Prompt != nil && !self.Prompt.Relayed:
		return heldWaitOn(&HarnessWait{Row: "K-39", Cause: HarnessWaitSession, Holds: HarnessWaitHoldsRun, On: "an answer at " + self.Device}, now)
	case !self.Acknowledged && !now.Before(sent.Add(awayAfter)):
		return heldWaitOn(&HarnessWait{Row: "K-37", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: self.Device + ", which is away"}, sent)
	case self.AfterTurn && !self.started:
		return heldWaitOn(&HarnessWait{Row: "K-36", Cause: HarnessWaitSession, Holds: HarnessWaitHoldsCall, On: "the session's next turn"}, sent)
	}
	return ""
}

// Authorization also requires the same current local identity as the original sender.
func (self *attachedCard) answerable(prompt string, now time.Time) bool {
	current := self.Prompt
	return !self.finished() && self.State == "waiting" && current != nil && current.Id == prompt &&
		current.Personal && current.Local && current.Relayed && now.UnixMilli() < current.DeadlineMs
}

// Which of a run's messages its asker writes; every other is the session's
// device's.
func attachedAsks(run *AgentAttachedRun) bool {
	return run != nil && (run.Op == "answer" || run.Op == "steer" || run.Op == "stop")
}

// A run's messages after its request, as its card takes them. The asker and the
// session's device each number a message one past the highest they read, so two
// that crossed carry one number (§20.7). The asker's stands first there: it was
// written for the run as it stood without the other, and the other is good after
// it. A stop stands behind what else its asker sent at once.
func attachedInOrder(messages []*AgentMessageRead) []*AgentMessageRead {
	rank := func(run *AgentAttachedRun) int {
		switch {
		case !attachedAsks(run):
			return 2
		case run.Op == "stop":
			return 1
		}
		return 0
	}
	ordered := slices.Clone(messages)
	slices.SortStableFunc(ordered, func(a, b *AgentMessageRead) int {
		return cmp.Or(cmp.Compare(a.Message.Seq, b.Message.Seq), cmp.Compare(rank(a.Message.Run), rank(b.Message.Run)))
	})
	return ordered
}

// A duplicate request, message gap, conflicting actor or delivery after the end
// makes the thread unsafe to resume. The UI cannot turn a forged inbox file
// into an authorization. Two messages that crossed are no conflict, and one its
// asker sent before it could read what ended the run, or its prompt, does nothing.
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
		recipient.Name, recipient.RepoId = self.person(ctx)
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
	// who wrote the newest number, and whether the asker's next message may come
	// from before it read one of the session's device's
	asked, told, crossed := false, false, false
	for _, read := range attachedInOrder(thread.Messages[1:]) {
		message := read.Message
		asks, beside := attachedAsks(message.Run), message.Seq == card.latest
		switch {
		case message.Seq <= 1:
			return nil, errAttachedStale
		case message.Seq == card.latest+1:
			// the device's alone at its number was read by whoever wrote the next
			asked, told, crossed = asks, !asks, crossed && asks
		case !beside || !asked || told:
			return nil, errAttachedStale
		case !asks:
			told, crossed = true, true
		}
		card.latest = message.Seq
		if card.finished() && !(asks && crossed) || message.Kind != AgentMessageKindRun || message.Run == nil || message.Thread != msg.Thread ||
			message.To == nil || message.To.MemberId != self.place.memberId || !self.place.attachedSender(read, false) {
			return nil, errAttachedStale
		}
		run := message.Run
		switch run.Op {
		case "answer", "stop", "steer":
			if card.withdrawing && !beside && !card.finished() || read.SignerSidecarId != opening.SignerSidecarId || *msg.To != *message.To ||
				run.Op == "answer" && !self.place.attachedSender(read, true) || run.Op != "answer" && message.From != msg.From {
				return nil, errAttachedStale
			}
			if card.finished() || card.withdrawing || crossed && run.Op == "answer" && (card.Prompt == nil || card.Prompt.Id != run.Prompt) {
				// the run ended, was stopped at once with this, or went on from the prompt before its asker read so
				continue
			}
			if run.Op == "answer" {
				if card.Prompt == nil || card.Prompt.Id != run.Prompt ||
					!card.Prompt.Relayed || !message.Created.Before(time.UnixMilli(card.Prompt.DeadlineMs)) {
					return nil, errAttachedStale
				}
				// the session goes on with the answer it waited for
				card.Prompt, card.State = nil, "started"
			} else if run.Op == "stop" {
				card.Stoppable = false
				card.Steer = ""
				card.Prompt = nil
				card.withdrawing = true
				card.stopId = message.Id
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
			card.Position, card.Project, card.canStart = run.Place, run.Label, run.CanStart
			card.Reason, card.ReasonId = run.Reason, ""
			if card.Reason == "" {
				card.Reason, card.ReasonId = "starts when that session next finishes a turn", attachedReasonSessionTurn
			}
		case "started":
			if card.started {
				return nil, errAttachedStale
			}
			card.State, card.started, card.Reason, card.ReasonId = "started", true, run.Path, ""
			if run.Path == AttachedNewSessionPath {
				// the session is the run's own, so its card says why it has one
				card.NewSession, card.Reason = true, run.Reason
			}
			card.Stoppable = local && !card.withdrawing && (card.NewSession || binary == "claude" || binary == "gemini" || binary == "codex" && run.Path == "app-server")
			if local && !card.withdrawing {
				card.Steer = "after_turn"
				if run.Path == "app-server" || run.Path == "mod" || card.NewSession && binary == "codex" {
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
			if run.StopReason == "stopped" || run.StopReason == "withdrawn" || run.StopReason == attachedSessionClosed ||
				attachedPolicyStop(run.StopReason) {
				card.State = "stopped"
			}
		case "refused":
			card.State, card.Reason, card.Code, card.ReasonId = "failed", run.Code+": "+run.Reason, run.Code, ""
		default:
			return nil, errAttachedStale
		}
	}
	// a harness that can't start another session leaves the run nothing to switch to
	if card.Acknowledged && card.Position > 0 && !card.started && !card.withdrawing && local && opening.isOwnPerson() && card.canStart {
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
	card.Waits = card.waitsOn(now, self.agents.settings.Attached.AwayAfter)
	return card, nil
}

// Only eligible callers' own request threads have controls. The ordinary
// agent reader still enforces first-version-only and verified card bindings.
// A session whose repo's first key this device waits for shows its runs once
// the key came, and hides no other session's meanwhile (agentsRepoKeyless).
func (self *attachedVault) cards(ctx context.Context, offers []*attachedOffer) ([]*attachedCard, error) {
	repoIds, err := agentsMemberRepos(ctx, self.agents, self.place)
	if err != nil {
		return nil, err
	}
	repoIds = slices.DeleteFunc(slices.Clone(repoIds), func(repoId Id) bool {
		return !self.place.authority.MemberAgentRepo(self.place.memberId, repoId)
	})
	place, err := self.agents.placeWithRepo()
	if err != nil {
		return nil, err
	}
	readCard := self.agents.cardReader(ctx, place)
	cards := []*attachedCard{}
	judge := self.agents.threadJudge(ctx, place, readCard)
	take := func(thread *AgentThreadRead) {
		if self.personRepoId == (Id{}) {
			// the first run's reader finds the person for all of them (see person)
			self.personName, self.personRepoId = self.agents.personRepo(ctx, place, readCard)
		}
		if card, err := self.card(ctx, thread, offers); err == nil {
			cards = append(cards, card)
		}
	}
	for _, repoId := range repoIds {
		repo, _ := self.agents.threadRepo(place, repoId)
		keyless := agentsRepoKeyless(repo)
		err := self.agents.eachThread(ctx, place, judge, []Id{repoId}, nil, take)
		if err != nil && !(keyless && evsFirstKeyOnItsWay(err)) {
			return nil, err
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
