//go:build !ios_extension && !sidecar_http

// Delivery (DESIGN-COMPUTE §20.7's notify, where agents wait and loops rows, §20.5's step 4, R-SKILL-4, R-SKILL-9,
// D-SKILL-8, D-SKILL-11, CF-10; SKILL-M11-05): how a message written into an inbox reaches the agent it names.
//
//	watch     AgentsClient.Watch leases inbox/ of the member's agents repo (agents:inbox/) and of each watched agent's
//	          inbox repo (agent/<name>:inbox/; a child with no repo of its own through its nearest ancestor's lease,
//	          delivering what names it), DESIGN §11.10, and at each change, at most once a WatchPassMinInterval, reads the
//	          new messages, each verified (agents_thread.go, agents_trust.go), and hands each to AgentInboxDelivery,
//	          which the Harness implements: queued for the agent's next turn, or a wake of an idle agent in an open run
//	address   a message wakes only the agent whose member, name and, where set, own agent repo its to names, never one
//	          that matches by label alone; a message to "*" in the agents repo goes to every watched agent; an agent is
//	          never handed its own message (its verified agent)
//	person    the person's own message to an agent by its name, as the push's signer and sealed provenance show it and
//	          never its from (agentsPlace.personsOwn), starts a turn of it where it is idle (owner decision 1477):
//	          AgentDelivery.Person
//	prompt    what a run that the person started asks of their agent on another host with agent_prompt starts one too,
//	          within the wake limits (owner decision 1717; agentsPlace.personsPrompt): AgentDelivery.Prompt
//	harness   a Harness's own runs hold a message until their next request, and only these two to them by name start one
//	          (agents_harness_inbox.go)
//	closed    a message to an agent whose run is closed, or whose host is down, waits in the inbox: AgentsClient.Untaken
//	          answers every message of each thread its runs have not taken, by the thread and message ids the taken
//	          record holds, a late one whose seq falls below the last taken included, so none is lost or taken twice
//	taken     the taken record (AgentTakenRecord) is CTXH's session entries in the design (§24.4), which a run's
//	          context records as it takes each message; until that seam is wired, the device's sealed store keeps one
//	          (agentsStoreTaken), per agent and thread, so taking is idempotent by message id on the device. A message a
//	          run queued is taken once the run's journal has it, and waits again where the run ends first
//	          (agents_inbox_receipt.go)
//	wakes     within AgentWakeLimiter's limits (agents_wake.go): past them the delivery stops queuing, the agent's
//	          status says so (AgentWatchArgs.Limited), and the message waits for the person's turn; the person's own
//	          messages count against none of them and pass what waits; a message from
//	          outside the member wakes only where it answers, from the agent or member it was sent to, a thread the
//	          agent opened, and otherwise waits in the inbox until its person drives a turn (AgentInboxWatch.PersonInput),
//	          handed on then without a wake (SKILL-M13-01, AgentWakeOutside)
//	team      in a Team the network's Team inbox is watched beside the agents repo: a thread to "*" there goes to every
//	          watched agent, one naming an agent by its member, name and repo to that agent alone
//	close     a thread with a close stops queuing after it
//	me        the person's me: every device of the member watches the threads that name it and hands each message to
//	          the person's view as an AgentThreadMessage, never to a model, so a report to me shows on each device
//	          without waking a bot (the thread_message event's payload, §7.6)
//
// Nothing here reads a message into a model's context: the Harness does, between untrusted-data markers, its run
// tainted first where AgentDelivery.Taints says so.
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// Where a watched inbox's messages go for an agent (§20.7's notify row): the Harness's. Safe for concurrent use.
type AgentInboxDelivery interface {
	// Whether name's run is open on this host: a closed run's messages wait in the inbox until it reopens.
	RunOpen(name AgentName) bool
	// Hands one message to name's run: queued for its next turn, and with Wake an idle agent woken. A nil error takes
	// the message: the watch records it taken, at once unless the delivery kept its receipt (agents_inbox_receipt.go).
	Deliver(ctx context.Context, delivery *AgentDelivery) error
}

// A delivery whose runs read a message later than they are handed it: it holds the message meanwhile, and records it
// taken itself once a run's journal has it.
type agentInboxHolder interface {
	AgentInboxDelivery
	// Whether message, which may start a turn (the person's own, or a prompt for them) or not, is not to be handed now:
	// name's run holds it already, or all of its kind that it takes at once.
	Holds(name AgentName, message *AgentMessageRead, starts bool) bool
}

// One message for one agent.
type AgentDelivery struct {
	Agent   AgentName
	Message *AgentMessageRead
	// The delivery may wake an idle agent: within the wake limits, from inside the member.
	Wake bool
	// The person's own act, as this device verified it (agentsPlace.personsOwn): it starts a turn of an idle agent that
	// it names.
	Person bool
	// A prompt that a run the person started sent this agent by its name, as this device verified it
	// (agentsPlace.personsPrompt): it starts a turn of an idle agent too, within the wake limits, and is not the person's
	// word.
	Prompt bool
	// It says that an approval sent it to this agent, by a tainted run of the member's (agentsPlace.claimsApproval). Where
	// the person's own yes to it is proven (agents_prompt_approved.go) it starts a turn as Prompt does, tainted from its
	// start.
	Claimed bool
	// The agent's id as its card gives it, which an approval's card names.
	agentId Id
	// Taking the message taints the run that takes it (AgentMessageTrust.Taints): the Harness taints first.
	Taints bool
	// What the run that queues the message takes or releases, nil outside a watch.
	receipt *agentInboxReceipt
}

// The thread_message event's payload (§7.6, §20.7's person in a thread): one message as the person's view shows it,
// on every device of the member, never to a model.
type AgentThreadMessage struct {
	RepoId    Id               `json:"repo_id"`
	Thread    AgentThreadId    `json:"-"`
	ThreadHex string           `json:"thread"`
	MessageId AgentMessageId   `json:"-"`
	IdHex     string           `json:"id"`
	Seq       uint64           `json:"seq"`
	Kind      AgentMessageKind `json:"kind"`
	Subject   string           `json:"subject,omitempty"`
	Body      string           `json:"body,omitempty"`
	// Who the provenance shows wrote it, and how its trust reads.
	SenderSidecarId Id                     `json:"sender_sidecar_id"`
	SenderName      AgentName              `json:"sender_name,omitempty"`
	SenderPerson    bool                   `json:"sender_person,omitempty"`
	Trust           AgentMessageTrustClass `json:"trust"`
	// Its sender's card or key was not given, so its trust may change (AgentMessageTrust.SenderUnread).
	SenderUnread bool `json:"sender_unread,omitempty"`
	// To every agent, else the agent named.
	ToAll   bool      `json:"to_all,omitempty"`
	ToName  AgentName `json:"to_name,omitempty"`
	Created time.Time `json:"created"`
	// A support notice's enumerated fields, rendered from their values.
	Support *AgentMessageSupport `json:"support,omitempty"`
}

// The payload of read in repoId.
func agentThreadMessageOf(read *AgentMessageRead) *AgentThreadMessage {
	message := read.Message
	view := &AgentThreadMessage{
		RepoId: read.RepoId, Thread: message.Thread, ThreadHex: message.Thread.String(), MessageId: message.Id,
		IdHex: message.Id.String(), Seq: message.Seq, Kind: message.Kind, Subject: message.Subject, Body: message.Body,
		SenderSidecarId: read.Trust.Sender.SidecarId, SenderName: read.Trust.Sender.Name, Trust: read.Trust.Class,
		SenderUnread: read.Trust.SenderUnread, ToAll: message.ToAll(), Created: message.Created, Support: message.Support,
	}
	view.SenderPerson = read.isOwnPerson()
	if message.To != nil {
		view.ToName = message.To.Name
	}
	return view
}

// Which thread and message ids each agent's runs took (§24.4's session entries). Safe for concurrent use.
type AgentTakenRecord interface {
	Taken(agent AgentName, thread AgentThreadId, id AgentMessageId) (bool, error)
	Take(agent AgentName, thread AgentThreadId, id AgentMessageId) error
}

// The taken directory of the agents store: taken/<name>/<thread>.json, the ids taken in the thread.
const agentsTakenDirectory = "taken"

// A directory capability for the sealed seen records of one reader.
type agentsTakenDirectoryAccess interface {
	Open(name string) (io.ReadCloser, error)
	Create(name string) (SidecarStoreWriter, error)
}

// The device's own taken record, in its sealed store, until CTXH's session entries are wired (see the file header).
// Every record over one client serializes on the client's takenLock, so two of them never lose each other's takes.
type agentsStoreTaken struct {
	client    *AgentsClient
	directory agentsTakenDirectoryAccess
}

// The record's file of agent's thread.
func (self *agentsStoreTaken) file(agent AgentName) (agentsTakenDirectoryAccess, error) {
	if self.directory != nil {
		return self.directory, nil
	}
	if self.client.args.Store == nil {
		return nil, ErrAgentsOutboxUnavailable
	}
	store, err := self.client.args.Store()
	if err != nil {
		return nil, err
	}
	return store.Directory(agentsTakenDirectory+"/"+string(agent), "")
}

// The ids taken in a thread.
func (self *agentsStoreTaken) readWithLock(agent AgentName, thread AgentThreadId) (map[string]bool, error) {
	store, err := self.file(agent)
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(thread.String() + ".json")
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	if err := json.Unmarshal(data, &ids); err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	for _, id := range ids {
		taken[id] = true
	}
	return taken, nil
}

// Whether agent took the message id of thread, as the record holds it, or an open run of the agent holds it now.
func (self *agentsStoreTaken) Taken(agent AgentName, thread AgentThreadId, id AgentMessageId) (bool, error) {
	self.client.takenLock.Lock()
	defer self.client.takenLock.Unlock()
	if self.client.inboxReceipts[agentInboxReceiptKey{agent: agent, thread: thread, message: id}] != nil {
		return true, nil
	}
	taken, err := self.readWithLock(agent, thread)
	if err != nil {
		return false, err
	}
	return taken[id.String()], nil
}

// Records agent's take of the message id of thread, its thread's file rewritten whole.
func (self *agentsStoreTaken) Take(agent AgentName, thread AgentThreadId, id AgentMessageId) error {
	self.client.takenLock.Lock()
	defer self.client.takenLock.Unlock()
	return self.takeWithLock(agent, thread, id, false)
}

// An owed inbox receipt requires a successful rewrite even when a failed commit left its id readable.
func (self *agentsStoreTaken) takeWithLock(agent AgentName, thread AgentThreadId, id AgentMessageId, rewriteExisting bool) error {
	taken, err := self.readWithLock(agent, thread)
	if err != nil {
		return err
	}
	if taken[id.String()] && !rewriteExisting {
		return nil
	}
	taken[id.String()] = true
	ids := []string{}
	for taken := range taken {
		ids = append(ids, taken)
	}
	slices.Sort(ids)
	encoded, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	store, err := self.file(agent)
	if err != nil {
		return err
	}
	writer, err := store.Create(thread.String() + ".json")
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// What a watch watches and where it hands what it finds.
type AgentWatchArgs struct {
	// Only an authenticated management link can consume reserved prompts. Ordinary watchers ignore them.
	management func(context.Context, *AgentMessageRead)
	// The agents this host runs, by name: their own inboxes and the agents repo's threads to every agent.
	Agents []AgentName
	// The agents in place of Agents, read at each pass: a host's whose runs open and close while it watches.
	AgentNames func() []AgentName
	// Passes over what went to every agent before the agent started, as agent_inbox does.
	MemberRepos bool
	Delivery    AgentInboxDelivery
	// The person's me on this device, by its name, "" for none: its inbox's and the agents repo's threads go to Person.
	Me     AgentName
	Person func(message *AgentThreadMessage)
	// Which ids each agent took; nil keeps the device's own record in its sealed store.
	Taken AgentTakenRecord
	// Told when an agent's delivery stops queuing past a wake limit, for its status line. Nil for none.
	Limited func(agent AgentName, refusal AgentWakeRefusal)
	// Told after each pass which of an agent's messages wait, as waits of Appendix K: for its turn's end (K-61), for its
	// run to open again (K-62), or for a turn its person drives (K-63). Nil for none.
	Held func(agent AgentName, waits []*HarnessWaitRecord)
	// The limits' counts, shared with what else wakes the host's agents; nil makes one.
	Limiter *AgentWakeLimiter
	// Called after each pass with its error, nil for one that read everything: the Harness's inbox starts then the turns
	// that the person's messages ask for. Nil for none.
	Passed func(err error)
}

// One watch: see the file header. Close ends it.
type AgentInboxWatch struct {
	client   *AgentsClient
	args     *AgentWatchArgs
	taken    AgentTakenRecord
	limiter  *AgentWakeLimiter
	ctx      context.Context
	cancel   context.CancelFunc
	wake     chan struct{}
	done     chan struct{}
	settings *SkillSettings
	clock    Clock

	stopTeamChanges func()
	stateLock       sync.Mutex
	subscriptions   map[Id]*EvsSubscription

	// The messages the pass under way found waiting, and those the pass before it did: the pass's goroutine's alone.
	held     map[agentInboxReceiptKey]*HarnessWaitRecord
	heldLast map[agentInboxReceiptKey]*HarnessWaitRecord
	// its alone too: the cards it keeps between its passes
	cards *agentCardsKept
}

// Keeps key's message as waiting, since the first pass that found it so.
func (self *AgentInboxWatch) hold(key agentInboxReceiptKey, wait *HarnessWait) {
	if self.args.Held == nil {
		return
	}
	started := self.clock.Now()
	if last := self.heldLast[key]; last != nil && last.Row == wait.Row {
		started = last.Started
	}
	held, err := HoldWait(wait, started)
	if err != nil {
		return
	}
	self.held[key] = held
}

// Tells of each watched agent's waiting messages, oldest first.
func (self *AgentInboxWatch) tellHeld(targets []*agentWatchTarget) {
	if self.args.Held == nil {
		return
	}
	for _, target := range targets {
		if target.person {
			continue
		}
		waits := []*HarnessWaitRecord{}
		for key, held := range self.held {
			if key.agent == target.name {
				waits = append(waits, held)
			}
		}
		slices.SortFunc(waits, func(a *HarnessWaitRecord, b *HarnessWaitRecord) int { return a.Started.Compare(b.Started) })
		self.args.Held(target.name, waits)
	}
}

// What a repo is leased through: EvsRepo.Subscribe. A repo access without it is read at each pass alone.
type agentsRepoSubscriber interface {
	Subscribe(ctx context.Context, args *EvsSubscribeArgs) (*EvsSubscription, error)
}

// Starts a watch over args (see the file header), its first pass at once.
func (self *AgentsClient) Watch(ctx context.Context, args *AgentWatchArgs) (*AgentInboxWatch, error) {
	if args == nil || ((0 < len(args.Agents) || args.AgentNames != nil) && args.Delivery == nil && args.management == nil) || (args.Me != "" && args.Person == nil) {
		return nil, fmt.Errorf("%w: a watch's delivery", errInvalidSettings)
	}
	if _, err := self.placeWithRepo(); err != nil {
		return nil, err
	}
	watchCtx, cancel := context.WithCancel(context.Background())
	watch := &AgentInboxWatch{
		client: self, args: args, taken: args.Taken, limiter: args.Limiter, ctx: watchCtx, cancel: cancel,
		wake: make(chan struct{}, 1), done: make(chan struct{}), settings: self.settings, clock: self.clock,
		subscriptions: map[Id]*EvsSubscription{}, cards: newAgentCardsKept(self),
	}
	if watch.taken == nil {
		watch.taken = &agentsStoreTaken{client: self}
	}
	if watch.limiter == nil {
		watch.limiter = NewAgentWakeLimiter(self.settings)
	}
	if self.args.teamChanges != nil {
		watch.stopTeamChanges = self.args.teamChanges(watch.signal)
	}
	watch.signal()
	go watch.run()
	return watch, nil
}

// Ends the watch, its leases with it, waiting for its goroutine.
func (self *AgentInboxWatch) Close() {
	self.cancel()
	<-self.done
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for repoId, subscription := range self.subscriptions {
		subscription.Close()
		delete(self.subscriptions, repoId)
	}
}

// Wakes the watch's goroutine without waiting.
func (self *AgentInboxWatch) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// A person's input to agent: its wake counts start again, and the next pass delivers what waited.
func (self *AgentInboxWatch) PersonInput(agent AgentName) {
	self.limiter.PersonInput(agent)
	self.signal()
}

// Reads again now: a run reopened, or the Harness asks.
func (self *AgentInboxWatch) Poke() {
	self.signal()
}

// The watch's rounds: a pass at each signal, at most once a WatchPassMinInterval, later after failures
// (agentsWatchPause). No pass starts once the watch has ended, a signal or a pause's end taken as it ended included, so
// nothing is handed to an agent or taken past the end, and an ended watch asks the clock for nothing.
func (self *AgentInboxWatch) run() {
	defer close(self.done)
	if self.stopTeamChanges != nil {
		defer self.stopTeamChanges()
	}
	pause := &agentsWatchPause{settings: self.settings}
	// ends the wait for the read after a pass that went on without a card its store would not give, or a lease
	stopAgain := func() bool { return false }
	defer func() { stopAgain() }()
	// select takes either of its ready cases at random: a signal or a pause's end taken as the watch ended reads as the
	// end
	for self.ctx.Err() == nil {
		select {
		case <-self.ctx.Done():
		case <-self.wake:
		}
		stopAgain()
		if self.ctx.Err() != nil {
			return
		}
		started := self.clock.Now()
		err := self.pass()
		if self.args.Passed != nil {
			self.args.Passed(err)
		}
		if self.ctx.Err() != nil {
			// a watch that ended as the pass ran asks the clock for nothing
			return
		}
		wait := pause.after(err)
		if pause.withoutLease(err, wait) {
			stopAgain = self.clock.AfterFunc(wait, self.signal)
			wait = self.settings.WatchPassMinInterval
		} else if err != nil {
			// the next pass tries again
			self.signal()
		} else if 0 < len(self.client.goneWithout(started)) {
			stopAgain = self.clock.AfterFunc(self.settings.WatchRetryWait, self.signal)
		}
		if 0 < wait {
			paused := make(chan struct{})
			stop := self.clock.AfterFunc(wait, func() { close(paused) })
			select {
			case <-self.ctx.Done():
			case <-paused:
			}
			stop()
		}
	}
}

// One watched recipient: an agent with its card and the repo its inbox is in, or the person's me.
type agentWatchTarget struct {
	name    AgentName
	card    *AgentCard
	inboxId Id
	person  bool
}

// The pause of a watch of the agents' repos before its next pass (AgentInboxWatch, AgentDepositWatch): the least time
// between two, SkillSettings.WatchPassMinInterval, after a pass that leased and read them all. After one that didn't it is
// as short at first: the network's log names a new repo a moment before its key stands and evs keeps a lease of it, and
// no change says when they do. It doubles with each further one, up to WatchRetryWait.
type agentsWatchPause struct {
	settings *SkillSettings
	// the pause after the last pass where that failed, 0 where it did not
	failed time.Duration
}

// The pause after a pass that answered err.
func (self *agentsWatchPause) after(err error) time.Duration {
	if err == nil {
		self.failed = 0
		return self.settings.WatchPassMinInterval
	}
	first := self.settings.WatchPassMinInterval
	if first <= 0 {
		first = self.settings.WatchRetryWait
	}
	self.failed = min(max(2*self.failed, first), self.settings.WatchRetryWait)
	return self.failed
}

// Whether a pass that answered err read all it should and only lacks a lease of a repo, for longer than the least time
// between two passes. The watch hears of every change in the other repos, so its pause doesn't hold those up: evs may refuse
// the lease for as long as the watch runs, past its limit of leases above all.
func (self *agentsWatchPause) withoutLease(err error, wait time.Duration) bool {
	var unleased *agentsUnleasedError
	return errors.As(err, &unleased) && self.settings.WatchPassMinInterval < wait
}

// Why a watch has no lease of a repo, as the answer of a pass that failed at nothing else.
type agentsUnleasedError struct {
	err error
}

// See error.
func (self *agentsUnleasedError) Error() string {
	return "no change of a repo is heard yet: " + self.err.Error()
}

// What evs answered.
func (self *agentsUnleasedError) Unwrap() error {
	return self.err
}

// Leases repoId's inbox/ once (§11.10), each change signalling the watch. An error where it could not: the watch hears
// of no change there until a later pass does.
func (self *AgentInboxWatch) lease(repoId Id, repo AgentsRepoAccess) error {
	self.stateLock.Lock()
	_, leased := self.subscriptions[repoId]
	self.stateLock.Unlock()
	if leased {
		return nil
	}
	subscriber, ok := repo.(agentsRepoSubscriber)
	if !ok {
		return nil
	}
	subscription, err := subscriber.Subscribe(self.ctx, &EvsSubscribeArgs{
		Paths:   []string{agentInboxDirectory},
		Changes: func(change *EvsRepoChange) { self.signal() },
	})
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.subscriptions[repoId] != nil || self.ctx.Err() != nil {
		subscription.Close()
		return nil
	}
	self.subscriptions[repoId] = subscription
	return nil
}

// The watched recipients at place: each agent's card and inbox repo, a child's its ancestor's, and the person's me. With
// the first failure, those that could be read: one agent's unread card stops no other agent's messages.
func (self *AgentInboxWatch) targets(place *agentsPlace, readCard func(name AgentName) (*AgentCardRead, error)) ([]*agentWatchTarget, error) {
	targets := []*agentWatchTarget{}
	add := func(name AgentName, person bool) error {
		read, err := readCard(name)
		if err != nil {
			return err
		}
		if read.Card == nil || read.Card.IsRetired() || read.Card.Person() != person {
			return nil
		}
		inboxId, err := self.client.agentRepoRead(place, name, readCard)
		if errors.Is(err, ErrAgentCardAbsent) {
			inboxId = Id{}
		} else if err != nil {
			return err
		}
		targets = append(targets, &agentWatchTarget{name: name, card: read.Card, inboxId: inboxId, person: person})
		return nil
	}
	names := self.args.Agents
	if self.args.AgentNames != nil {
		names = self.args.AgentNames()
	}
	var firstErr error
	for _, name := range names {
		if err := add(name, false); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if self.args.Me != "" {
		if err := add(self.args.Me, true); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return targets, firstErr
}

// Whether message, in the repo repoId, is target's: see the file header's address row.
func (self *AgentInboxWatch) addressed(place *agentsPlace, target *agentWatchTarget, repoId Id, message *AgentMessageRead) bool {
	// The attached session handles the thread. A run never wakes a Harness agent.
	if message.Message.Kind == AgentMessageKindRun {
		return false
	}
	if sender := message.Trust.Sender.AgentId; sender != nil && !target.person && *sender == target.card.AgentId {
		// its own message
		return false
	}
	if target.person && message.Trust.Class == AgentMessageTrustPerson {
		// the person's own words, which every device of the member wrote or shows already
		return false
	}
	to := message.Message.To
	if to == nil {
		if self.args.MemberRepos && message.Time.Before(target.card.Started) {
			return false
		}
		return repoId == place.agentsRepoId || (repoId == place.teamInboxId && repoId != (Id{}))
	}
	if to.MemberId != place.memberId || to.Name != target.name {
		return false
	}
	if to.RepoId != (Id{}) && to.RepoId != target.card.AgentRepo {
		return false
	}
	if !target.person {
		// a reply in a thread this agent opened stands where it opened it, in the other agent's repo (§20.7's open and
		// reply rows: the sender listens on the thread it created)
		return true
	}
	return self.args.MemberRepos || repoId == target.inboxId || repoId == place.agentsRepoId || (repoId == place.teamInboxId && repoId != (Id{}))
}

// The repos that may hold a thread of targets, each once.
func (self *AgentInboxWatch) repoIds(ctx context.Context, place *agentsPlace, targets []*agentWatchTarget,
	readCard func(name AgentName) (*AgentCardRead, error)) ([]Id, error) {
	repoIds := []Id{place.agentsRepoId}
	if place.teamInboxId != (Id{}) {
		// a Team's inbox every agent of the network reads (§20.4)
		repoIds = append(repoIds, place.teamInboxId)
	}
	for _, target := range targets {
		if target.inboxId != (Id{}) && !slices.Contains(repoIds, target.inboxId) {
			repoIds = append(repoIds, target.inboxId)
		}
	}
	if !slices.ContainsFunc(targets, func(target *agentWatchTarget) bool { return !target.person }) {
		return repoIds, nil
	}
	// the member's other agent repos, where the agents opened threads of their own
	memberRepoIds, err := agentsMemberReposRead(ctx, self.client, place, readCard)
	if err != nil {
		return nil, err
	}
	for _, repoId := range memberRepoIds {
		if !slices.Contains(repoIds, repoId) {
			repoIds = append(repoIds, repoId)
		}
	}
	return repoIds, nil
}

// One pass: every watched repo's threads read, each message for a watched recipient that it has not taken delivered.
func (self *AgentInboxWatch) pass() error {
	ctx := self.ctx
	place, err := self.client.placeWithRepo()
	if err != nil {
		return err
	}
	// each card once a pass: every open agent's names its parent, and the member's repos are named by all of them
	readCard := self.cards.cardReader(ctx, place)
	targets, firstErr := self.targets(place, readCard)
	if len(targets) == 0 {
		return firstErr
	}
	judge := self.client.threadJudge(ctx, place, readCard)
	repoIds, err := self.repoIds(ctx, place, targets, readCard)
	if err != nil {
		return err
	}
	defer func() {
		// the person's turns this pass handed their waiting messages to are closed
		names := []AgentName{}
		for _, target := range targets {
			names = append(names, target.name)
		}
		self.limiter.EndPersonTurns(names)
	}()
	self.heldLast, self.held = self.held, map[agentInboxReceiptKey]*HarnessWaitRecord{}
	defer self.tellHeld(targets)
	// a thread this pass could not read whole, or whose agent it could not, still holds what the pass before it found waiting
	read := map[AgentThreadId]bool{}
	defer func() {
		if firstErr == nil {
			return
		}
		for key, held := range self.heldLast {
			watched := slices.ContainsFunc(targets, func(target *agentWatchTarget) bool { return target.name == key.agent })
			if (!read[key.thread] || !watched) && self.held[key] == nil {
				self.held[key] = held
			}
		}
	}()
	var leaseErr error
	for _, repoId := range repoIds {
		repo := self.client.args.Repo(repoId)
		if repo == nil {
			continue
		}
		if err := self.lease(repoId, repo); err != nil && leaseErr == nil {
			leaseErr = &agentsUnleasedError{err: err}
		}
		threads, err := self.client.threadIds(ctx, place, repoId, repo)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, threadId := range threads {
			thread, err := self.client.readThreadJudged(ctx, place, repoId, repo, threadId, judge)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if err := self.deliverThread(ctx, place, targets, repoId, thread); err == nil {
				read[threadId] = true
			} else if firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr == nil {
		return leaseErr
	}
	return firstErr
}

// A message queued for agent's next turn, which its turn under way ends.
func agentBusyWait(agent AgentName) *HarnessWait {
	return &HarnessWait{Row: "K-61", Cause: HarnessWaitAgent, Holds: HarnessWaitHoldsCall, On: string(agent) + "'s next turn"}
}

// Hands a thread's untaken messages to the recipients they are for. With the first failure, each recipient that could be
// handed its own: one agent whose run or record fails keeps the thread from no other.
func (self *AgentInboxWatch) deliverThread(ctx context.Context, place *agentsPlace, targets []*agentWatchTarget, repoId Id, thread *AgentThreadRead) error {
	var firstErr error
	for _, target := range targets {
		if err := self.deliverThreadTo(ctx, place, target, repoId, thread); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Hands a thread's untaken messages for target to it, in (seq, id) order.
func (self *AgentInboxWatch) deliverThreadTo(ctx context.Context, place *agentsPlace, target *agentWatchTarget, repoId Id, thread *AgentThreadRead) error {
	closed, limited := false, false
	for i, message := range thread.Messages {
		if closed {
			break
		}
		if message.Message.Kind == AgentMessageKindClose {
			closed = true
		}
		if !self.addressed(place, target, repoId, message) {
			continue
		}
		if agentManagementSubject(message.Message.Subject) {
			if !target.person && self.args.management != nil {
				self.args.management(ctx, message)
			}
			continue
		}
		if !target.person && self.args.Delivery == nil {
			continue
		}
		key := agentInboxReceiptKey{agent: target.name, thread: thread.Thread, message: message.Message.Id}
		// before the record, which is written before a receipt goes
		if receipt := self.client.inboxReceipt(key); receipt != nil {
			if err := receipt.settle(); err != nil {
				return err
			}
			self.hold(key, agentBusyWait(target.name))
			continue
		}
		taken, err := self.taken.Taken(target.name, thread.Thread, message.Message.Id)
		if err != nil {
			return err
		}
		if taken {
			delete(self.heldLast, key)
			continue
		}
		if target.person {
			self.args.Person(agentThreadMessageOf(message))
			if err := self.taken.Take(target.name, thread.Thread, message.Message.Id); err != nil {
				return err
			}
			continue
		}
		if !self.args.Delivery.RunOpen(target.name) {
			// waits in the inbox for the run to reopen (Untaken)
			self.hold(key, &HarnessWait{Row: "K-62", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: string(target.name) + "'s run to open again"})
			continue
		}
		person := place.personsOwn(message)
		if limited && !person {
			continue
		}
		prompt := place.personsPrompt(message, func() Id {
			_, repoId := self.client.personRepo(ctx, place, self.client.cardReader(ctx, place))
			return repoId
		})
		claimed := place.claimsApproval(message)
		holder, isHolder := self.args.Delivery.(agentInboxHolder)
		if isHolder && holder.Holds(target.name, message, person || prompt || claimed) {
			self.hold(key, agentBusyWait(target.name))
			continue
		}
		// from outside the member it wakes only an answer to the agent's own thread, and otherwise waits for a turn
		// its person drives (agents_wake.go's outside row)
		outside, answers := AgentWakeOutside(place.memberId, target.card, thread, i)
		if outside && !answers && !self.limiter.PersonTurn(target.name) {
			self.hold(key, &HarnessWait{Row: "K-63", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "a turn " + string(target.name) + "'s person drives"})
			continue
		}
		wake := !outside || answers
		if wake {
			allowed, refusal := self.limiter.AllowPerson(i + 1)
			if !person {
				allowed, refusal = self.limiter.Allow(target.name, agentWakeSender(message), i+1, self.clock.Now())
			}
			if !allowed {
				// the delivery stops queuing, the status says so, and the message waits for the person's turn; the
				// person's own after it doesn't
				if self.args.Limited != nil {
					self.args.Limited(target.name, refusal)
				}
				limited = true
				continue
			}
		}
		receipt := self.handReceipt(key)
		err = self.args.Delivery.Deliver(ctx, &AgentDelivery{Agent: target.name, Message: message, Wake: wake, Person: person,
			Prompt: prompt && wake, Claimed: claimed && wake, agentId: target.card.AgentId, Taints: message.Trust.Taints(), receipt: receipt})
		if err != nil {
			receipt.release()
			return err
		}
		if receipt.isKept() {
			// the run takes it as it journals it
			self.hold(key, agentBusyWait(target.name))
			continue
		}
		if isHolder {
			// the holder records it taken once the run's journal has it
			receipt.release()
			self.hold(key, agentBusyWait(target.name))
			continue
		}
		err = self.taken.Take(target.name, thread.Thread, message.Message.Id)
		receipt.release()
		if err != nil {
			return err
		}
		delete(self.heldLast, key)
	}
	return nil
}

// Whether message is an act of the member's own person, which alone starts a turn of an idle agent (owner decision 1477):
// a message or a reply written by hand on an untagged consented device of theirs. What holds it is what this device
// verified, the push's signer and its sealed provenance bound to no run, untainted and neither imported nor under limited
// use (attachedSender), and never what the message says of itself: an agent's own push carries its signed agent id, and
// nothing else on a device writes under inbox/ (agents_inbox_guard.go). A Team inbox's message is nobody's act.
func (self *agentsPlace) personsOwn(message *AgentMessageRead) bool {
	if message.Message.Kind != AgentMessageKindMessage && message.Message.Kind != AgentMessageKindReply {
		return false
	}
	return message.Message.From.Person && self.attachedSender(message, true)
}

// Whether message is a prompt that a run the member's person started sent one agent of theirs on another host with
// agent_prompt (CO-23, owner decision 1717, DESIGN-COMPUTE §7.10). It is held to what this device verified, as personsOwn
// is: an untainted run of the member's on an untagged consented device signed the push, neither imported nor under limited
// use. That a person started the run is said by reply_to, which names their me: only the core writes it, as it writes
// agent_prompt's message for such a run (resolvePrompt), no tool, shell or hook takes one, and nothing else on a device
// writes under inbox/ (agents_inbox_guard.go). me answers the repo of the person's me, zero for none.
func (self *agentsPlace) personsPrompt(message *AgentMessageRead, me func() Id) bool {
	sent := message.Message
	if sent.Kind != AgentMessageKindMessage && sent.Kind != AgentMessageKindReply || sent.ToAll() || sent.From.Person {
		return false
	}
	if sent.ReplyTo == nil || sent.ReplyTo.MemberId != self.memberId || sent.ReplyTo.RepoId == (Id{}) {
		return false
	}
	return message.Trust != nil && message.Trust.Class == AgentMessageTrustMemberRun && self.attachedSender(message, false) &&
		sent.ReplyTo.RepoId == me()
}

// What a reopened run asks of its inboxes.
type AgentUntakenArgs struct {
	Agent AgentName
	// Which ids the agent's runs took; nil reads the device's own record.
	Taken AgentTakenRecord
}

// Every message for agent that its runs have not taken (§20.7's where agents wait row): each thread of its inbox repo,
// the agents repo's threads to every agent or naming it, and the threads it opened in the member's other agents' repos,
// by thread and then (seq, id), a late one whose seq falls below the last taken included; at most SkillSettings.UntakenMaxCount, the rest at the next ask. A thread past its
// close stops there. Nothing is marked taken here: the run records what it takes.
func (self *AgentsClient) Untaken(ctx context.Context, args *AgentUntakenArgs) ([]*AgentMessageRead, error) {
	if args == nil || args.Agent == "" {
		return nil, fmt.Errorf("%w: an untaken read names its agent", errInvalidSettings)
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	taken := args.Taken
	if taken == nil {
		taken = &agentsStoreTaken{client: self}
	}
	watch := &AgentInboxWatch{client: self, args: &AgentWatchArgs{Agents: []AgentName{args.Agent}}, settings: self.settings}
	readCard := self.cardReader(ctx, place)
	targets, err := watch.targets(place, readCard)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, args.Agent)
	}
	target := targets[0]
	// the same repos the watch reads, so nothing the watch would deliver is missing from what waits
	repoIds, err := watch.repoIds(ctx, place, targets, readCard)
	if err != nil {
		return nil, err
	}
	judge := self.threadJudge(ctx, place, readCard)
	untaken := []*AgentMessageRead{}
	for _, repoId := range repoIds {
		repo := self.args.Repo(repoId)
		if repo == nil {
			continue
		}
		threads, err := self.threadIds(ctx, place, repoId, repo)
		if err != nil {
			return nil, err
		}
		for _, threadId := range threads {
			thread, err := self.readThreadJudged(ctx, place, repoId, repo, threadId, judge)
			if err != nil {
				return nil, err
			}
			for _, message := range thread.Messages {
				if agentManagementSubject(message.Message.Subject) || !watch.addressed(place, target, repoId, message) {
					if message.Message.Kind == AgentMessageKindClose {
						break
					}
					continue
				}
				isTaken, err := taken.Taken(args.Agent, thread.Thread, message.Message.Id)
				if err != nil {
					return nil, err
				}
				if !isTaken {
					untaken = append(untaken, message)
					if self.settings.UntakenMaxCount <= len(untaken) {
						return untaken, nil
					}
				}
				if message.Message.Kind == AgentMessageKindClose {
					break
				}
			}
		}
	}
	return untaken, nil
}

// Records message taken by agent in the device's own record, as a run takes it from Untaken.
func (self *AgentsClient) Take(agent AgentName, message *AgentMessageRead) error {
	return (&agentsStoreTaken{client: self}).Take(agent, message.Message.Thread, message.Message.Id)
}

// The state agent_send answers its recipient in (§20.7's where agents wait row): its status's, offline where it has
// none or it is older than OfflineAfter. Empty for a message to every agent. With it, whether the agent was stopped, and
// what the message waits for where no Harness of ur drives the recipient: its own harness, which reads its threads as its
// next turn starts (§7.10, §20.9).
func (self *AgentsClient) recipientState(ctx context.Context, place *agentsPlace, name AgentName) (state AgentState, stopped bool, waits string) {
	read, err := self.readCard(ctx, place, name)
	if err != nil || read.Card == nil || read.Card.Person() {
		return "", false, ""
	}
	if harness, _, _ := strings.Cut(read.Card.Harness, " "); harness != "" && harness != HarnessRunHarnessName {
		waits = heldWaitOn(&HarnessWait{Row: "K-34", Cause: HarnessWaitSession, Holds: HarnessWaitHoldsCall, On: "its harness's next turn"}, self.clock.Now())
	}
	status, err := agentsReadStatus(ctx, place.agentsRepo, place.authority, place.memberId, read.Card, self.settings, self.clock.Now(),
		func(version *EvsHistoryVersion) { self.alarm(place.agentsRepoId, version) })
	if err != nil || status.Status == nil {
		return AgentStateOffline, false, waits
	}
	return status.State, status.stopped(), waits
}
