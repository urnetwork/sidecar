//go:build !ios_extension && !sidecar_http

// Wakes (DESIGN-COMPUTE §20.7's loops and wakes row, D-SKILL-11, CF-10; SKILL-M11-05): an agent wakes for inbox
// messages at most SkillSettings.MaxWakesPerHour times a WakeWindow without a person's input, at most
// MaxWakesPerSender of them for one sending sidecar, and a thread holds at most ThreadMessageMax messages; past either
// the delivery stops queuing and the agent's status says so, the message waiting in the inbox for the next turn its
// person drives.
//
//	sender    counted by the verified sending sidecar, the push's signer, never by from; a support notice counts as one
//	          sender, support (Q-SUP-11); a message that came by deposit by its depositor, as its ingester checked it
//	          (agents_deposit.go), never its ingester
//	person    a person's input (a prompt, a steer, a follow-up, an Answer in the app) starts the agent's counts again,
//	          and so does a turn that their own message to the agent starts (owner decision 1477); such a message is
//	          counted nowhere, since one starts one turn at most and no agent writes it (AllowPerson). A prompt that a run
//	          of theirs sent for them (CO-23) starts a turn too, counts as any agent's message, and starts no counts again
//	window    sliding: a wake older than WakeWindow no longer counts
//	outside   a message from outside the agent's member, another member's device or agent, a tagged sidecar the member
//	          does not sponsor, or a sender no config names (SKILL-M13-01, D-SKILL-11): it wakes no agent unless it
//	          answers, from the agent or member it was sent to, a thread this agent opened (AgentWakeOutside); otherwise
//	          it waits in the inbox and is handed on, waking nothing, only once the agent's person drives a turn
//	          (PersonInput opens the person's turn, which the delivery's pass closes once it ran), so no other member's
//	          agent, server or CI runner spends the member's turns unasked
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"sync"
	"time"
)

// The sender a support notice counts as (Q-SUP-11).
const AgentWakeSenderSupport = "support"

// Why a wake was refused.
type AgentWakeRefusal string

const (
	// MaxWakesPerHour wakes in the window.
	AgentWakeRefusalHour AgentWakeRefusal = "wakes_per_hour"
	// MaxWakesPerSender wakes in the window for this sender.
	AgentWakeRefusalSender AgentWakeRefusal = "wakes_per_sender"
	// ThreadMessageMax messages in the thread.
	AgentWakeRefusalThread AgentWakeRefusal = "thread_full"
)

// One agent's wakes in the window, oldest first, and each sender's.
type agentWakeCounts struct {
	wakes        []time.Time
	senderWakes  map[string][]time.Time
	refusedSince time.Time
}

// One host's wake limits for its agents: see the file header.
type AgentWakeLimiter struct {
	settings *SkillSettings

	stateLock sync.Mutex
	agents    map[AgentName]*agentWakeCounts
	// the agents whose person drove a turn since the delivery's last pass
	personTurns map[AgentName]bool
}

// A limiter on settings' bounds.
func NewAgentWakeLimiter(settings *SkillSettings) *AgentWakeLimiter {
	if settings == nil {
		settings = DefaultSkillSettings()
	}
	return &AgentWakeLimiter{settings: settings, agents: map[AgentName]*agentWakeCounts{}, personTurns: map[AgentName]bool{}}
}

// The times still in the window at now.
func agentWakeWindowed(times []time.Time, now time.Time, window time.Duration) []time.Time {
	kept := times[:0]
	for _, at := range times {
		if now.Sub(at) < window {
			kept = append(kept, at)
		}
	}
	return kept
}

// Whether agent may wake now for a message from sender, in a thread already holding threadMessageCount messages; an
// allowed wake is counted. A refusal names its limit.
func (self *AgentWakeLimiter) Allow(agent AgentName, sender string, threadMessageCount int, now time.Time) (bool, AgentWakeRefusal) {
	if self.settings.ThreadMessageMax < threadMessageCount {
		return false, AgentWakeRefusalThread
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counts := self.agents[agent]
	if counts == nil {
		counts = &agentWakeCounts{senderWakes: map[string][]time.Time{}}
		self.agents[agent] = counts
	}
	counts.wakes = agentWakeWindowed(counts.wakes, now, self.settings.WakeWindow)
	senderWakes := agentWakeWindowed(counts.senderWakes[sender], now, self.settings.WakeWindow)
	counts.senderWakes[sender] = senderWakes
	switch {
	case self.settings.MaxWakesPerHour <= len(counts.wakes):
		counts.refusedSince = now
		return false, AgentWakeRefusalHour
	case self.settings.MaxWakesPerSender <= len(senderWakes):
		counts.refusedSince = now
		return false, AgentWakeRefusalSender
	}
	counts.wakes = append(counts.wakes, now)
	counts.senderWakes[sender] = append(senderWakes, now)
	return true, ""
}

// Whether the person's own message, the threadMessageCount'th of its thread, is handed on: the thread's bound alone holds
// for it.
func (self *AgentWakeLimiter) AllowPerson(threadMessageCount int) (bool, AgentWakeRefusal) {
	if self.settings.ThreadMessageMax < threadMessageCount {
		return false, AgentWakeRefusalThread
	}
	return true, ""
}

// A person's input to agent: its counts start again, and its person's turn opens for the messages from outside the
// member that wait for one.
func (self *AgentWakeLimiter) PersonInput(agent AgentName) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.agents, agent)
	self.personTurns[agent] = true
}

// Whether agent's person drove a turn since the delivery's last pass closed the turns.
func (self *AgentWakeLimiter) PersonTurn(agent AgentName) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.personTurns[agent]
}

// Closes the person's turns a pass has handed the waiting messages to.
func (self *AgentWakeLimiter) EndPersonTurns(agents []AgentName) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, agent := range agents {
		delete(self.personTurns, agent)
	}
}

// Whether message, the index'th of thread, comes from outside memberId, and whether it answers a thread card's agent
// opened, from the agent or member it was sent to (see the file header's outside row): the thread's first message is
// that agent's own, its from verified, naming one recipient; and message's verified sender is that recipient, by its
// member, name and repo, or that member's person.
func AgentWakeOutside(memberId Id, card *AgentCard, thread *AgentThreadRead, index int) (outside bool, answers bool) {
	message := thread.Messages[index]
	trust := message.Trust
	if trust.Sender.MemberId == memberId && memberId != (Id{}) {
		return false, false
	}
	if card == nil || card.Person() || index == 0 || len(thread.Messages) == 0 {
		return true, false
	}
	opener := thread.Messages[0]
	openerTrust := opener.Trust
	openedHere := openerTrust.FromVerified && !openerTrust.Deposited && openerTrust.Sender.MemberId == memberId &&
		openerTrust.Sender.Name == card.Name && openerTrust.Sender.AgentId != nil && *openerTrust.Sender.AgentId == card.AgentId
	to := opener.Message.To
	if !openedHere || to == nil || to.MemberId == memberId {
		return true, false
	}
	switch {
	case !trust.FromVerified || trust.Sender.MemberId != to.MemberId:
		return true, false
	case message.Message.From.Person:
		return true, true
	}
	return true, trust.Sender.Name == to.Name && trust.Sender.RepoId == to.RepoId && to.RepoId != (Id{})
}

// The wakes agent took in the window at now.
func (self *AgentWakeLimiter) Count(agent AgentName, now time.Time) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counts := self.agents[agent]
	if counts == nil {
		return 0
	}
	counts.wakes = agentWakeWindowed(counts.wakes, now, self.settings.WakeWindow)
	return len(counts.wakes)
}

// The key a message's sender counts under: its push's signer, support for a support notice, and for a message that came
// by deposit its depositor as its ingester checked it, a person's by their member.
func agentWakeSender(message *AgentMessageRead) string {
	if message.Trust != nil && message.Trust.Class == AgentMessageTrustSupport {
		return AgentWakeSenderSupport
	}
	if message.Trust != nil && message.Trust.Deposited {
		if message.Trust.Sender.SidecarId != (Id{}) {
			return message.Trust.Sender.SidecarId.String()
		}
		return agentWakeSenderMember + message.Trust.Sender.MemberId.String()
	}
	return message.SignerSidecarId.String()
}

// The prefix a deposited person's message counts under, by their member.
const agentWakeSenderMember = "member:"
