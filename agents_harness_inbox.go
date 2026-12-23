//go:build !ios_extension && !sidecar_http

// The inboxes of the agents a Harness holds open (DESIGN-COMPUTE §20.7's notify, where agents wait and loops rows,
// §7.7; R-SKILL-4, R-SKILL-9, D-SKILL-8, D-SKILL-11): what hands an inbox message to the run of the agent it names.
//
//	watch     the first agent whose run opens starts one AgentInboxWatch over the Harness's open agents, read again at
//	          each pass, and one AgentDepositWatch over their own repos, so another member's deposits are ingested
//	          where the agent runs. Both end with the Harness
//	deliver   a message is queued for the agent's next turn, or is an idle agent's next prompt. One that may not wake
//	          (from outside the member, handed on at a turn the person drives) is queued alone. It is taken as the run's
//	          journal has it: a run that closes with it queued, or before its first turn, leaves it in the inbox for the
//	          next run (agents_inbox_receipt.go)
//	trust     every message reaches the model between untrusted-data markers with its verified sender, and is never the
//	          person's own prompt: no approval, instruction or memory is read from it. One that is neither the
//	          person's nor an untainted run's of the member taints the run first, write-ahead
//	person    a prompt, a steer or a follow-up from the person starts the agent's wake counts again, and hands on
//	          what waited for a turn the person drives
//	limit     past a wake limit the message waits in the inbox and the agent's status says so
//	reopen    a run that reopens takes what its runs have not (HarnessUntaken), by the same pass
//
// An isolated attempt has a single consumer, its launcher, and a scheduled run's work is what its standing approval
// covers, so neither takes messages: they wait in the inbox.
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"sync"
)

// The inboxes of a Harness's open agents, beside what a reopened agent takes. The Harness tells them as an agent's run
// opens, as its person speaks to it, and as the Harness ends.
type harnessInboxes interface {
	HarnessUntaken
	opened(agent *harnessAgent)
	personInput(agent *harnessAgent)
	close()
}

// The Harness's inboxes, nil where none is installed.
func (self *Harness) inboxes() harnessInboxes {
	inboxes, _ := self.untaken.(harnessInboxes)
	return inboxes
}

// See the file header. One for each Sidecar's Harness.
type agentsHarnessInboxes struct {
	client func() (*AgentsClient, error)
	log    Logger

	stateLock sync.Mutex
	harness   *Harness
	watch     *AgentInboxWatch
	deposits  *AgentDepositWatch
	closed    bool
}

var _ harnessInboxes = (*agentsHarnessInboxes)(nil)
var _ AgentInboxDelivery = (*agentsHarnessInboxes)(nil)

// The inboxes over the network's agents client, read as an agent opens.
func newAgentsHarnessInboxes(client func() (*AgentsClient, error), log Logger) *agentsHarnessInboxes {
	return &agentsHarnessInboxes{client: client, log: log}
}

// Starts the watches at the first open agent, and otherwise reads again now. A watch that cannot start is tried again
// at the next agent: the messages wait in the inbox meanwhile.
func (self *agentsHarnessInboxes) opened(agent *harnessAgent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.client == nil {
		return
	}
	self.harness = agent.harness
	if self.watch == nil {
		if err := self.startWithLock(); err != nil {
			self.log.Warningf("[harness]the agents' inboxes are not watched: %v", err)
		}
		return
	}
	self.watch.Poke()
	self.deposits.Poke()
}

// Both watches, or neither.
func (self *agentsHarnessInboxes) startWithLock() error {
	client, err := self.client()
	if err != nil {
		return err
	}
	if client == nil {
		return ErrAgentToolsUnavailable
	}
	watch, err := client.Watch(context.Background(), &AgentWatchArgs{AgentsNow: self.names, Delivery: self, Limited: self.limited, Held: self.held})
	if err != nil {
		return err
	}
	deposits, err := client.WatchDeposits(context.Background(), &AgentDepositWatchArgs{Ingest: &AgentIngestArgs{}, AgentsNow: self.names})
	if err != nil {
		watch.Close()
		return err
	}
	self.watch, self.deposits = watch, deposits
	return nil
}

// What a reopened agent's runs have not taken is what the next pass finds.
func (self *agentsHarnessInboxes) Take(ctx context.Context, agent HarnessAgent) error {
	native, ok := agent.(*harnessAgent)
	if !ok || native == nil || native.harness == nil {
		return ErrHarnessAgentUnknown
	}
	self.opened(native)
	return ctx.Err()
}

// The person drove a turn of agent.
func (self *agentsHarnessInboxes) personInput(agent *harnessAgent) {
	agent.setInboxWait("")
	agent.setInboxHeld("")
	self.stateLock.Lock()
	watch := self.watch
	self.stateLock.Unlock()
	if watch != nil {
		watch.PersonInput(AgentName(agent.name))
	}
}

// Ends the watches, waiting for a delivery under way.
func (self *agentsHarnessInboxes) close() {
	self.stateLock.Lock()
	self.closed = true
	watch, deposits := self.watch, self.deposits
	self.stateLock.Unlock()
	if watch != nil {
		watch.Close()
		deposits.Close()
	}
}

// The open agents that take messages.
func (self *agentsHarnessInboxes) agents() []*harnessAgent {
	self.stateLock.Lock()
	harness := self.harness
	self.stateLock.Unlock()
	if harness == nil {
		return nil
	}
	open := func() []*harnessAgent {
		harness.stateLock.Lock()
		defer harness.stateLock.Unlock()
		open := make([]*harnessAgent, 0, len(harness.agents))
		for _, agent := range harness.agents {
			open = append(open, agent)
		}
		return open
	}()
	taking := []*harnessAgent{}
	for _, agent := range open {
		if agent.takesInbox() {
			taking = append(taking, agent)
		}
	}
	return taking
}

// The names a pass reads the inboxes of.
func (self *agentsHarnessInboxes) names() []AgentName {
	names := []AgentName{}
	for _, agent := range self.agents() {
		names = append(names, AgentName(agent.name))
	}
	return names
}

// The open agent of name, nil for none.
func (self *agentsHarnessInboxes) agent(name AgentName) *harnessAgent {
	for _, agent := range self.agents() {
		if agent.name == string(name) {
			return agent
		}
	}
	return nil
}

// Whether name's run is open here.
func (self *agentsHarnessInboxes) RunOpen(name AgentName) bool {
	return self.agent(name) != nil
}

// Queues the message for the agent's next turn, or makes it the idle agent's next prompt.
func (self *agentsHarnessInboxes) Deliver(ctx context.Context, delivery *AgentDelivery) error {
	agent := self.agent(delivery.Agent)
	if agent == nil {
		return ErrHarnessAgentClosed
	}
	message := agentInboxMessageOf(delivery.Message)
	origin := &HarnessOrigin{Kind: HarnessOriginRun, AgentId: delivery.Message.Trust.Sender.AgentId, Sender: message.From, inbox: true}
	fence := HarnessUntrustedText
	if delivery.Taints {
		// the renderer puts the whole text between the markers, named by this sender
		origin, fence = HarnessUnknownOrigin(message.From), nil
	}
	agent.setInboxWait("")
	inbox := &AgentInboxResult{Messages: []*AgentInboxMessage{message}}
	return agent.deliverWake(ctx, &harnessQueued{origin: origin, text: "A message in your inbox.\n" + inbox.ModelText(fence), wake: delivery.Wake,
		inbox: delivery.keepReceipt()})
}

// The agent's status says why its messages wait.
func (self *agentsHarnessInboxes) limited(name AgentName, refusal AgentWakeRefusal) {
	agent := self.agent(name)
	if agent == nil {
		return
	}
	agent.setInboxWait(agentWakeLimitActivity(refusal))
}

// The agent's status says that a message from outside waits for its person, which nothing else would tell them, and no
// longer once none does.
func (self *agentsHarnessInboxes) held(name AgentName, waits []*HarnessWaitRecord) {
	agent := self.agent(name)
	if agent == nil {
		return
	}
	reason := ""
	if slices.ContainsFunc(waits, func(wait *HarnessWaitRecord) bool { return wait.Row == "K-63" }) {
		reason = "Messages wait for you: from outside your devices and agents"
	}
	agent.setInboxHeld(reason)
}

// The agent's measured status, which its writer reads again as it writes, is what holds the reason.
func (self *harnessAgent) setInboxWait(reason string) {
	if self.workEntryAgent().workActivity.setInboxWait(self.id, reason) {
		self.workActivityChanged()
	}
}

// See setInboxWait: the reason of the messages that wait for the person themselves.
func (self *harnessAgent) setInboxHeld(reason string) {
	if self.workEntryAgent().workActivity.setInboxHeld(self.id, reason) {
		self.workActivityChanged()
	}
}

// The status's words for a limit.
func agentWakeLimitActivity(refusal AgentWakeRefusal) string {
	reason := "too many messages this hour"
	switch refusal {
	case AgentWakeRefusalSender:
		reason = "too many messages from one sender this hour"
	case AgentWakeRefusalThread:
		reason = "a full thread"
	}
	return fmt.Sprintf("Messages wait for you: %s", reason)
}

// Whether the agent takes inbox messages now: see the file header.
func (self *harnessAgent) takesInbox() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.closed && self.failedDelivery == nil && self.spec != nil && self.spec.attemptDir == "" &&
		self.run != nil && self.run.schedule == nil && self.lease.admitsWork()
}

// The person spoke to the agent: what its inbox held for a turn they drive comes now.
func (self *harnessAgent) heardPerson(origin *HarnessOrigin) {
	if origin == nil || origin.Kind != HarnessOriginPerson || self.harness == nil {
		return
	}
	if inboxes := self.harness.inboxes(); inboxes != nil {
		inboxes.personInput(self)
	}
}
