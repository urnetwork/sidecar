//go:build !ios_extension && !sidecar_http

// Threads (DESIGN-COMPUTE §20.7's open, reply, all, again, to and close rows, R-SKILL-4, R-SKILL-9, D-SKILL-3,
// D-SKILL-12; SKILL-M11-04): a thread is a directory inbox/<thread>/ of the repo its recipient reads, each message a file
// <id>.json in it, written create-only and never changed:
//
//	open      Send to a name: the recipient's agent repo, which the member's cards give (§20.5), or for a child with
//	          none yet its nearest ancestor's, addressed to it; the person's, where there is neither, the agents
//	          repo's shared inbox, addressed to it alone; a new thread, seq 1, kind message
//	again     Send with a thread continues it in the repo it lives in, seq one past the highest the writer has seen, kind
//	          reply, for as long as neither side closes it
//	all       Broadcast opens a thread to "*" in the member's agents repo, every agent's lease firing (SKILL-M11-05)
//	close     Close writes kind close in the thread
//	write     a create-only write (EvsPathWrite.IfVersion 0) carrying the inbox guard's grant, the one write that
//	          passes AgentsInboxGuard; the message kept in the outbox from before its first write until it lands
//	          (agents_outbox.go), from where it goes out by itself where it did not now. A retry that finds its path
//	          taken counts the message sent when the first version there holds its bytes, or its call's words composed
//	          before (agents_outbox_repeat.go), under its own provenance (this sidecar, or for the person any device
//	          of the member), and otherwise alarms id_reuse and gives up the id: nothing is written over another's message
//	from      an agent's message names the sender's card (its member, name, agent, sidecar and repo), its push sealing
//	          the agent's id and the run's tainted bit; the person's names the member and person, its push bound to no
//	          run (SendAsPerson, the device's input path's alone)
//	read      Thread reads every message of a directory: each file's first version is the message, a later one
//	          passed over and alarmed (EVS does not stop one writer rewriting another's path); a file whose history
//	          does not reach its first version is withheld, and one written over more often than one read walks is
//	          counted until later reads have come to its first (agents_walk.go); each judged by its provenance (agents_trust.go), one an
//	          ingest wrote by its ingester's word for its depositor (agents_deposit.go); ordered by (seq, id), so every
//	          reader shows one order. A read that fails, the sender's card's with it, fails the thread for that pass
//	          alone; a card its store fails for SkillSettings.CardUnreadTimeout confirms nothing, as a withheld one, and
//	          the message reads unverified, with its alarm
//	across    a recipient in another member (AgentSendArgs.ToAddress) is named by its member, name and agent repo,
//	          which must be that member's agent repo labeled with its name (QD-1434): the message goes by deposit, with
//	          the sender's copy in its own agent repo, where the thread then lives on its side (agents_deposit.go); the
//	          person's message across members names the person's me as its reply_to, the repo the answer comes back to
//	team      the Team inbox is a thread repo every admitted sidecar reads and writes (§20.4): a reply in one of its
//	          threads is written there, create-only, to one agent by its address or to "*", and every message in it
//	          reads untrusted to every reader
//
// Traps: no path is built from a seq or a name, which two devices writing as me, or two members' agents of one name,
// would collide on (R2-05); from is never taken on its word; two members' agents of one name stay two recipients, a
// recipient in another member addressed by its repo, never resolved by its name in this member's cards.
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The thread is not one this member's repos hold, or the message to continue is not in it.
	ErrAgentThreadAbsent = errors.New("agents: no such thread")
	// The message's path holds another message's bytes: its id is given up, and nothing was written over it.
	ErrAgentMessageIdTaken = errors.New("agents: another message holds the id's path")
	// The thread holds SkillSettings.ThreadMessageMax messages already.
	ErrAgentThreadFull = errors.New("agents: the thread holds as many messages as a thread may")
)

// What a send asks.
type AgentSendArgs struct {
	// Set only by a verified remote Harness caller. The subject alone never enables a management send.
	management bool
	// The sender: the session's agent by its name, this sidecar's own card. Empty with Person.
	From AgentName
	// The member's own person (§20.7's kind (a)): only the device's input path sets it, ur agents send confirmed on
	// /dev/tty with no harness among its ancestors or the sdk's Agents().Send (SKILL-M11-08); its push is bound to no
	// run. Never an agent's tool call.
	Person bool
	// The recipient by its name in this member; empty for Broadcast and with ToAddress.
	To AgentName
	// The recipient by its stable identity, its member, name and agent repo (§20.7's to row): one in another member,
	// which the message reaches by deposit, or one in a Team inbox thread. Nil names it by To.
	ToAddress *AgentAddress
	Subject   string
	Body      string
	Refs      []*AgentMessageRef
	// The thread to continue and the repo it lives in; zero opens one.
	Thread       AgentThreadId
	ThreadRepoId Id
	// A new Team broadcast's destination, resolved from this network's standing Team inbox.
	teamInboxId Id
	// Where a report goes, nil for none: the person's me for work the person asked for.
	ReplyTo *AgentAddress
	// The id's key: a kind-24 send's effect key; else a Harness run's run and tool call; else random.
	EffectKey  []byte
	RunId      Id
	ToolCallId string
	// The writing run's tainted bit, which the push seals.
	Tainted bool
}

// What a send did.
type AgentSendResult struct {
	Message *AgentMessage
	// The repo the message landed in and its path; across members the sender's own repo, which holds its copy and
	// where the thread lives on its side.
	RepoId Id
	Path   string
	// Across members, the recipient's agent repo the message was deposited into; zero for none.
	DepositRepoId Id
	// A retry found the message already landed.
	Duplicate bool
	// When it was sent, where the approval's use was done before this call; zero for any other.
	SentTime time.Time
	// The recipient's state from its status (§20.7: agent_send answers it), offline among them, so a sender can say when
	// a reply may come; empty for a message to every agent.
	RecipientState AgentState
	// It was stopped, and reads the message at its next prompt: no message starts a turn of it.
	RecipientStopped bool
	// What the message waits for beside the sender, in words; empty where the recipient's own Harness takes it.
	Waits string
}

// The message's id, from its key (§20.7's ids row).
func agentSendMessageId(args *AgentSendArgs) (AgentMessageId, error) {
	switch {
	case len(args.EffectKey) != 0:
		return AgentMessageIdForEffect(args.EffectKey), nil
	case args.RunId != (Id{}) && args.ToolCallId != "":
		return AgentMessageIdForCall(args.RunId, args.ToolCallId), nil
	}
	return NewAgentMessageId()
}

// The sender's from and push: an agent's card on this sidecar, its repo made first where a child has none (§20.5's
// step 3, at its first send), or the person's.
func (self *AgentsClient) sendFrom(ctx context.Context, place *agentsPlace, args *AgentSendArgs) (AgentMessageFrom, *Id, bool, error) {
	if args.Person {
		if args.From != "" || !place.authority.UntaggedConsented(place.sidecarId, place.memberId) {
			return AgentMessageFrom{}, nil, false, fmt.Errorf("%w: the person writes from an untagged consented device of the member", ErrAgentsNotWriter)
		}
		return AgentMessageFrom{MemberId: place.memberId, Person: true}, nil, false, nil
	}
	read, err := self.ownCard(ctx, place, args.From)
	if err != nil {
		return AgentMessageFrom{}, nil, false, err
	}
	card := read.Card
	if card.AgentRepo == (Id{}) && (place.authority.UntaggedConsented(place.sidecarId, place.memberId) ||
		agentsOwnEnclave(place.authority, place.memberId, place.sidecarId)) {
		registration := &AgentRegistration{Name: card.Name, AgentId: card.AgentId, Card: card, CardVersion: read.Newest}
		if err := self.ensureAgentRepo(ctx, place, registration, nil); err != nil {
			return AgentMessageFrom{}, nil, false, err
		}
		card = registration.Card
	}
	agentId := card.AgentId
	from := AgentMessageFrom{MemberId: place.memberId, Name: card.Name, AgentId: card.AgentId, SidecarId: place.sidecarId, RepoId: card.AgentRepo}
	return from, &agentId, args.Tainted, nil
}

// The repo a thread to name lands in and the address it names: its own agent repo, or a child's nearest ancestor's; the
// person's where there is neither, the agents repo (personMessageRepo). A message that continues a thread lands where the
// thread lives, so its recipient needs no repo and the answer names none.
func (self *AgentsClient) recipient(ctx context.Context, place *agentsPlace, name AgentName, person bool, continues bool) (Id, *AgentAddress, error) {
	read, err := self.readCard(ctx, place, name)
	if err != nil {
		return Id{}, nil, err
	}
	if read.Card == nil || read.Card.IsRetired() {
		return Id{}, nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, name)
	}
	var repoId Id
	switch {
	case continues:
	case person:
		repoId, err = self.personMessageRepo(ctx, place, name, read.Card.AgentRepo)
	default:
		repoId, err = self.AgentRepo(ctx, name)
	}
	if err != nil {
		return Id{}, nil, err
	}
	address := &AgentAddress{MemberId: place.memberId, Name: name, RepoId: read.Card.AgentRepo}
	if read.Card.AgentRepo != (Id{}) && !place.authority.MemberAgentRepo(place.memberId, read.Card.AgentRepo) {
		address.RepoId = Id{}
	}
	return repoId, address, nil
}

// Whether repoId is one this member's threads live in: its agents repo, one of its agent repos, or the network's Team
// inbox.
func (self *AgentsClient) threadRepo(place *agentsPlace, repoId Id) (AgentsRepoAccess, bool) {
	if repoId == (Id{}) || (repoId != place.agentsRepoId && repoId != place.teamInboxId && !place.authority.MemberAgentRepo(place.memberId, repoId)) {
		return nil, false
	}
	repo := self.args.Repo(repoId)
	return repo, repo != nil
}

// Opens or continues a thread to one agent (see the file header).
func (self *AgentsClient) Send(ctx context.Context, args *AgentSendArgs) (*AgentSendResult, error) {
	if args == nil || (args.To == "") == (args.ToAddress == nil) {
		return nil, fmt.Errorf("%w: a send names its recipient once", errInvalidSettings)
	}
	return self.send(ctx, args, false)
}

// Opens a thread to every agent of the member in its agents repo (§20.7's all row), or continues one, a Team inbox
// thread to all among them.
func (self *AgentsClient) Broadcast(ctx context.Context, args *AgentSendArgs) (*AgentSendResult, error) {
	if args == nil || args.To != "" || args.ToAddress != nil {
		return nil, fmt.Errorf("%w: a broadcast names no recipient", errInvalidSettings)
	}
	if args.teamInboxId != (Id{}) && args.Tainted {
		return nil, ErrAgentSendOutward
	}
	return self.send(ctx, args, true)
}

// What closing a thread asks: its thread, its repo, its sender, and to whom the close goes, by name in the member or by
// address, none in a thread to all.
type AgentCloseArgs struct {
	From      AgentName
	Person    bool
	Thread    AgentThreadId
	RepoId    Id
	To        AgentName
	ToAddress *AgentAddress
	RunId     Id
	ToolCall  string
	Tainted   bool
}

// Writes kind close in a thread (§20.7's close row): the Harness stops queuing it.
func (self *AgentsClient) Close(ctx context.Context, args *AgentCloseArgs) (*AgentSendResult, error) {
	if args == nil || args.Thread == (AgentThreadId{}) {
		return nil, fmt.Errorf("%w: a close names its thread", errInvalidSettings)
	}
	send := &AgentSendArgs{From: args.From, Person: args.Person, To: args.To, ToAddress: args.ToAddress, Thread: args.Thread,
		ThreadRepoId: args.RepoId, RunId: args.RunId, ToolCallId: args.ToolCall, Tainted: args.Tainted}
	return self.sendKind(ctx, send, args.To == "" && args.ToAddress == nil, AgentMessageKindClose)
}

// Send and Broadcast.
func (self *AgentsClient) send(ctx context.Context, args *AgentSendArgs, all bool) (*AgentSendResult, error) {
	kind := AgentMessageKindMessage
	if args.Thread != (AgentThreadId{}) {
		kind = AgentMessageKindReply
	}
	return self.sendKind(ctx, args, all, kind)
}

// Composes the message whole, keeps it in the outbox and lands it (see the file header).
func (self *AgentsClient) sendKind(ctx context.Context, args *AgentSendArgs, all bool, kind AgentMessageKind) (*AgentSendResult, error) {
	prepared, err := self.prepareSend(ctx, args, all, kind)
	if err != nil {
		return nil, err
	}
	id, err := agentSendMessageId(args)
	if err != nil {
		return nil, err
	}
	return self.landPrepared(ctx, prepared, id)
}

// A send composed but for its id, which a kind-24 send takes from its use's effect key once the gate reserves it:
// the message, its push's agent and taint, and where it lands.
type agentPreparedSend struct {
	place       *agentsPlace
	message     *AgentMessage
	agentId     *Id
	tainted     bool
	teamOpening bool
	// Written create-only into repoId; across members also deposited, first, into depositRepoId, repoId then being
	// the sender's own agent repo, which holds its copy.
	repoId        Id
	depositRepoId Id
	// The recipient in this member whose state the answer carries, "" for none.
	stateOf AgentName
}

// Sets the message id and, for a new Team broadcast, the thread directory it opens.
func (self *agentPreparedSend) bindId(id AgentMessageId) {
	self.message.Id = id
	if self.teamOpening {
		self.message.Thread = agentsTeamOpeningThread(self.repoId, id)
	}
}

// Whether the prepared message goes to another member's agent by deposit.
func (self *agentPreparedSend) crossMember() bool {
	return self.depositRepoId != (Id{})
}

// The repo the person's me holds threads in, zero where the member's me card names none, each card as the pass's
// cardReader answers it, however many cards the member has.
func (self *AgentsClient) personRepo(ctx context.Context, place *agentsPlace, readCard func(name AgentName) (*AgentCardRead, error)) (AgentName, Id) {
	if place.agentsRepo == nil {
		return "", Id{}
	}
	views, _, err := self.everyCardRead(ctx, place, false, readCard)
	if err != nil {
		return "", Id{}
	}
	for _, view := range views {
		if view.Card.Person() && place.authority.MemberAgentRepo(place.memberId, view.Card.AgentRepo) {
			return view.Card.Name, view.Card.AgentRepo
		}
	}
	return "", Id{}
}

// The send composed (see the file header): its sender, its recipient and the repo it lands in, its thread and seq.
func (self *AgentsClient) prepareSend(ctx context.Context, args *AgentSendArgs, all bool, kind AgentMessageKind) (*agentPreparedSend, error) {
	if args == nil || args.management != agentManagementSubject(args.Subject) || args.management && (all || !args.Person || kind != AgentMessageKindMessage || args.Thread != (AgentThreadId{})) {
		return nil, ErrAgentMessageInvalid
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	if args.teamInboxId != (Id{}) && (!all || args.Thread != (AgentThreadId{}) || args.ThreadRepoId != (Id{}) || args.teamInboxId != place.teamInboxId) {
		return nil, ErrAgentsTeamInboxAbsent
	}
	from, agentId, tainted, err := self.sendFrom(ctx, place, args)
	if err != nil {
		return nil, err
	}
	message := &AgentMessage{From: from, Kind: kind, Subject: args.Subject, Body: args.Body, Refs: args.Refs,
		ReplyTo: args.ReplyTo, Effect: args.EffectKey, Created: self.clock.Now(), Seq: 1}
	prepared := &agentPreparedSend{place: place, message: message, agentId: agentId, tainted: tainted, repoId: place.agentsRepoId}
	if args.teamInboxId != (Id{}) {
		prepared.repoId, prepared.teamOpening = args.teamInboxId, true
		if args.Person {
			// An outside agent can answer a person by the person's verified me address in the same thread.
			if name, repoId := self.personRepo(ctx, place, self.cardReader(ctx, place)); repoId != (Id{}) {
				message.ReplyTo = &AgentAddress{MemberId: place.memberId, Name: name, RepoId: repoId}
			}
		}
	}
	inTeamInbox := args.Thread != (AgentThreadId{}) && args.ThreadRepoId != (Id{}) && args.ThreadRepoId == place.teamInboxId
	switch {
	case all:
	case args.ToAddress != nil && (args.ToAddress.MemberId != place.memberId || inTeamInbox):
		// across members, or anyone in a Team inbox thread: by the address, held to its member's label
		if err := self.checkAddress(ctx, place, args.ToAddress); err != nil {
			return nil, err
		}
		address := *args.ToAddress
		message.To = &address
		if address.MemberId == place.memberId {
			prepared.stateOf = address.Name
		}
		if !inTeamInbox {
			ownRepo := from.RepoId
			if from.Person {
				meName, meRepo := self.personRepo(ctx, place, self.cardReader(ctx, place))
				ownRepo = meRepo
				if message.ReplyTo == nil && meRepo != (Id{}) {
					// the answer comes back to the person's me, whose repo the label binds to its name
					message.ReplyTo = &AgentAddress{MemberId: place.memberId, Name: meName, RepoId: meRepo}
				}
			}
			if ownRepo == (Id{}) || !place.authority.MemberAgentRepo(place.memberId, ownRepo) {
				return nil, ErrAgentNoOwnRepo
			}
			prepared.repoId, prepared.depositRepoId = ownRepo, address.RepoId
		}
	default:
		name := args.To
		if args.ToAddress != nil {
			name = args.ToAddress.Name
		}
		landing, address, err := self.recipient(ctx, place, name, args.Person, args.Thread != (AgentThreadId{}))
		if err != nil {
			return nil, err
		}
		if args.ToAddress != nil && args.ToAddress.RepoId != (Id{}) && args.ToAddress.RepoId != address.RepoId {
			// the address names another repo than the card's: never another agent of the name
			return nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, name)
		}
		prepared.repoId, message.To, prepared.stateOf = landing, address, name
	}
	if args.Thread != (AgentThreadId{}) {
		// again: in the repo the thread lives in, one past the highest seq the writer has seen
		repo, ok := self.threadRepo(place, args.ThreadRepoId)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrAgentThreadAbsent, args.Thread)
		}
		thread, err := self.readThread(ctx, place, args.ThreadRepoId, repo, args.Thread)
		if err != nil {
			return nil, err
		}
		if len(thread.Messages) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrAgentThreadAbsent, args.Thread)
		}
		if self.settings.ThreadMessageMax <= len(thread.Messages)+thread.Withheld+thread.NotRead {
			return nil, ErrAgentThreadFull
		}
		if prepared.crossMember() && prepared.repoId != args.ThreadRepoId {
			// across members the thread lives, on this side, in the sender's own repo
			return nil, fmt.Errorf("%w: %s is not in the sender's own repo", ErrAgentThreadAbsent, args.Thread)
		}
		message.Thread, message.Seq, prepared.repoId = args.Thread, agentThreadSeqAfter(thread.HighestSeq), args.ThreadRepoId
	} else if args.teamInboxId == (Id{}) {
		message.Thread, err = NewAgentThreadId()
		if err != nil {
			return nil, err
		}
	}
	return prepared, nil
}

// The seq of the message after highest, a thread's highest seq: one more, but for the last number there is. A writer picks
// its own seq, and one that wrote that number would leave the thread none to answer or close it by: the next takes it
// too, equal seqs ordered by id.
func agentThreadSeqAfter(highest uint64) uint64 {
	if highest == math.MaxUint64 {
		return highest
	}
	return highest + 1
}

// Lands a prepared send under id (see the file header): kept in the outbox, then deposited where it crosses members,
// then written, create-only. A message left in the outbox answers ErrAgentMessageWaits.
func (self *AgentsClient) landPrepared(ctx context.Context, prepared *agentPreparedSend, id AgentMessageId) (*AgentSendResult, error) {
	prepared.bindId(id)
	message := prepared.message
	if _, err := EncodeAgentMessage(message, self.settings); err != nil {
		return nil, err
	}
	repo := self.args.Repo(prepared.repoId)
	if repo == nil {
		return nil, ErrAgentsUnavailable
	}
	defer self.holdOutbox(id)()
	// across members the thread lives, on this side, in the sender's own repo, which holds the copy
	resultOf := func(duplicate bool) *AgentSendResult {
		result := &AgentSendResult{Message: message, RepoId: prepared.repoId, Path: message.Path(), Duplicate: duplicate,
			DepositRepoId: prepared.depositRepoId}
		if prepared.stateOf != "" {
			result.RecipientState, result.RecipientStopped, result.Waits = self.recipientState(ctx, prepared.place, prepared.stateOf)
		}
		return result
	}
	waiting, sent := self.outboxRepeated(prepared)
	if sent {
		return resultOf(true), nil
	}
	depositRepoId := prepared.depositRepoId
	if waiting != nil {
		depositRepoId = waiting.depositRepoId
	}
	data, err := EncodeAgentMessage(message, self.settings)
	if err != nil {
		return nil, err
	}
	if err := self.outboxPutDeposit(prepared.repoId, depositRepoId, message, data, prepared.agentId, prepared.tainted); err != nil {
		return nil, err
	}
	if depositRepoId != (Id{}) {
		testHookBarrier("agents_thread.deposit.before", "")
		if err := self.depositMessage(ctx, depositRepoId, data); err != nil {
			if waiting == nil && agentsWriteRefused(err) {
				self.outboxRemove(id)
				return nil, fmt.Errorf("%w: %w", errAgentMessageRefused, err)
			}
			return nil, self.outboxLeft(message, err)
		}
		testHookBarrier("agents_thread.deposit.after", "")
		if err := self.outboxDeposited(prepared.repoId, message, data, prepared.agentId, prepared.tainted); err != nil {
			return nil, self.outboxLeft(message, err)
		}
	}
	testHookBarrier("agents_thread.write.before", "")
	duplicate, err := self.landMessage(ctx, prepared.repoId, repo, message, data, prepared.agentId, prepared.tainted)
	if err != nil {
		if waiting == nil && !prepared.crossMember() && message.Kind != AgentMessageKindRun && errors.Is(err, errAgentMessageRefused) {
			// it went nowhere, now or before, and nobody was told that it waits
			self.outboxRemove(id)
			return nil, err
		}
		return nil, self.outboxLeft(message, err)
	}
	select {
	case self.outboxAnswered <- struct{}{}:
	default:
	}
	return resultOf(duplicate), nil
}

// A message path's first version as a reader takes it: its bytes, signer, time and provenance; withheld where the
// path's history does not reach it.
type agentMessageFirst struct {
	data       []byte
	version    *EvsHistoryVersion
	provenance *EvsPushProvenance
	// the versions after the first, each another write over a message, newest first and at most
	// SkillSettings.MessageHistoryMaxCount of them
	later []*EvsHistoryVersion
}

// A message file's path withheld from its reader.
var errAgentMessageWithheld = errors.New("agents: a message whose first version cannot be judged")

// The first version of path in repoId's repo: see agentMessageFirst. ErrEvsPathAbsent where evs shows nothing, and
// errAgentMessageUnfinished where more versions were written over it than SkillSettings.MessageHistoryMaxCount a read:
// the next read goes on (agents_walk.go).
func (self *AgentsClient) readMessageFirst(ctx context.Context, repoId Id, repo AgentsRepoAccess, path string) (*agentMessageFirst, error) {
	return self.walks.readMessageFirst(ctx, repo, repoId, path, self.settings)
}

// readMessageFirst gone on with until the first version is reached, at most agentsWalkReadMaxCount reads.
func (self *AgentsClient) readWholeMessageFirst(ctx context.Context, repoId Id, repo AgentsRepoAccess, path string) (*agentMessageFirst, error) {
	return self.walks.readWholeMessageFirst(ctx, repo, repoId, path, self.settings)
}

// Writes message create-only, carrying the inbox guard's grant, and drops it from the outbox once it landed: a path
// found taken holds it already (true) when its first version is its bytes under its own provenance, else the id is
// given up, alarmed. A failure with no answer, or a refusal where nothing stands at the path, is tried again,
// reading the path first, at most MessageWriteAttemptCount times; the message stays in the outbox where none lands it.
func (self *AgentsClient) landMessage(ctx context.Context, repoId Id, repo AgentsRepoAccess, message *AgentMessage, data []byte,
	agentId *Id, tainted bool) (bool, error) {
	path := message.Path()
	sidecarId, err := self.args.Self()
	if err != nil {
		return false, err
	}
	landedAlready := func() (bool, error) {
		first, err := self.readWholeMessageFirst(ctx, repoId, repo, path)
		if errors.Is(err, ErrEvsPathAbsent) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		own := first.version.SignerSidecarId == sidecarId
		if message.From.Person && !own {
			authority, err := self.args.Authority()
			own = err == nil && authority.UntaggedConsented(first.version.SignerSidecarId, message.From.MemberId)
		}
		if (own && (bytes.Equal(first.data, data) || self.sameTeamOpening(repoId, first, message, agentId, tainted) ||
			self.sameCall(first, message, agentId, tainted))) || self.sameSupportNotice(first, message) {
			return true, nil
		}
		self.alarmReason(repoId, first.version, SidecarRecordAlarmIdReuse)
		return false, fmt.Errorf("%w: %s", ErrAgentMessageIdTaken, message.Id)
	}
	var lastErr error
	// whether an earlier try here may have written it
	unknown := false
	for attempt := 0; attempt < max(self.settings.MessageWriteAttemptCount, 1); attempt += 1 {
		if 0 < attempt {
			landed, err := landedAlready()
			unknown = err != nil
			if landed || errors.Is(err, ErrAgentMessageIdTaken) {
				if landed {
					self.outboxLanded(repoId, message)
					return true, nil
				}
				self.outboxDrop(agentsOutboxName(repoId, message))
				return false, err
			}
		}
		zero := uint64(0)
		_, err := repo.WritePaths(ctx, &EvsWritePathsArgs{
			Writes: []*EvsPathWrite{{
				Path:         path,
				Content:      bytes.NewReader(data),
				IfVersion:    &zero,
				inboxMessage: &evsInboxMessageGrant{path: path},
			}},
			AgentId: agentId,
			Tainted: tainted,
		})
		if err == nil {
			self.outboxLanded(repoId, message)
			return false, nil
		}
		lastErr = err
		if agentsWriteConflict(err) {
			landed, err := landedAlready()
			if landed {
				self.outboxLanded(repoId, message)
				return true, nil
			}
			if err == nil {
				// nothing stands at the path, so the message has not landed: the refusal was over something beside it,
				// such as a directory another writer began at the same moment (evs_write.go)
				continue
			}
			if errors.Is(err, ErrAgentMessageIdTaken) {
				self.outboxDrop(agentsOutboxName(repoId, message))
			}
			return false, err
		}
		if errors.Is(err, ErrEvsInboxMessagesOnly) {
			// refused for good: never retried from the outbox
			self.outboxDrop(agentsOutboxName(repoId, message))
			return false, err
		}
		if !unknown && agentsWriteRefused(err) {
			return false, fmt.Errorf("%w: %w", errAgentMessageRefused, err)
		}
		if ctx.Err() != nil {
			return false, err
		}
	}
	return false, lastErr
}

// Raises record_alarm reason for a version, once a push.
func (self *AgentsClient) alarmReason(repoId Id, version *EvsHistoryVersion, reason SidecarRecordAlarm) bool {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.alarmedPushIds[version.PushId] {
			return false
		}
		self.alarmedPushIds[version.PushId] = true
		return true
	}()
	if first && self.args.Alarm != nil {
		signerId := version.SignerSidecarId
		self.args.Alarm(&RecordAlarm{Reason: reason, LogId: repoId, SidecarId: &signerId})
	}
	return first
}

// One message as a reader took it.
type AgentMessageRead struct {
	Message *AgentMessage
	Trust   *AgentMessageTrust
	RepoId  Id
	// Its first version, that version's push and signer and time.
	Version         uint64
	PushId          Id
	SignerSidecarId Id
	Time            time.Time
	// Later versions of the file, each another write over the message, alarmed.
	Rewritten []uint64
	// The verified origin before Team inbox delivery removes text trust, for reply routing and notifications.
	teamOwnPerson bool
	// A direct signed push with no imported or limited-use provenance.
	attachedOrigin bool
	// The first authenticated push supplied this bit, not the task body.
	attachedTaint bool
}

// Whether this member's person authored the message, including Team delivery where the verified
// origin is kept for attribution and the message text is untrusted.
func (self *AgentMessageRead) isOwnPerson() bool {
	return self.teamOwnPerson || self.Trust.Class == AgentMessageTrustPerson
}

// One thread as a reader took it.
type AgentThreadRead struct {
	RepoId Id
	Thread AgentThreadId
	// By (seq, id).
	Messages []*AgentMessageRead
	// The highest seq among them, the next message's base.
	HighestSeq uint64
	// A close stands in it.
	Closed bool
	// Files that are no message a reader takes: withheld, unreadable or refused, each alarmed.
	Withheld int
	// Messages not shown yet, each written over more often than one read walks: the next read goes on with them.
	NotRead int
}

// One message file as a reader takes it, nil where it is none a reader takes.
func (self *AgentsClient) readMessage(ctx context.Context, place *agentsPlace, repoId Id, repo AgentsRepoAccess, judge *agentMessageJudge,
	path string) (*AgentMessageRead, error) {
	thread, id, ok := ParseAgentMessagePath(path)
	if !ok {
		return nil, nil
	}
	first, err := self.readMessageFirst(ctx, repoId, repo, path)
	if errors.Is(err, errAgentMessageWithheld) || errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	message, err := ParseAgentMessage(first.data, self.settings)
	if err != nil || message.Id != id || message.Thread != thread {
		self.alarmReason(repoId, first.version, SidecarRecordAlarmBadEntry)
		return nil, nil
	}
	read := &AgentMessageRead{
		Message: message, RepoId: repoId, Version: first.version.Version, PushId: first.version.PushId,
		SignerSidecarId: first.version.SignerSidecarId, Time: first.version.Time,
	}
	if provenance := first.provenance; provenance != nil {
		read.attachedTaint = provenance.Tainted
		read.attachedOrigin = !provenance.Imported && !provenance.Refused && !provenance.LimitedUse &&
			(provenance.State == EvsProvenanceVerified && provenance.AgentId != nil ||
				provenance.State == EvsProvenanceUnattributed && provenance.AgentId == nil && !provenance.Tainted)
	}
	for _, later := range first.later {
		read.Rewritten = append(read.Rewritten, later.Version)
		self.alarmReason(repoId, later, SidecarRecordAlarmPathRule)
	}
	if _, err := self.followState(place); err != nil {
		return nil, err
	}
	judge.authority = place.authority
	if agentMessageIngested(place.authority, place.memberId, repoId, message, first.version.SignerSidecarId, first.provenance) {
		// an ingest wrote it: its ingester's word for its depositor (agents_deposit.go)
		read.Trust, err = judge.judgeDeposited(message)
	} else {
		read.Trust, err = self.judgeWithEnclaves(place, judge, message, first.version.SignerSidecarId, first.provenance)
	}
	if err != nil {
		return nil, err
	}
	if repoId == place.teamInboxId && read.Trust.Class != AgentMessageTrustRefused {
		// every message in the Team inbox is untrusted to every reader (§20.4): a support notice is no Team inbox's
		if read.Trust.Class == AgentMessageTrustSupport {
			read.Trust.Class = AgentMessageTrustRefused
		} else {
			read.teamOwnPerson = read.Trust.Class == AgentMessageTrustPerson
			read.Trust.Class = AgentMessageTrustUntrusted
		}
	}
	if read.Trust.Class == AgentMessageTrustRefused {
		self.alarmReason(repoId, first.version, SidecarRecordAlarmBadEntry)
		return nil, nil
	}
	if !read.Trust.FromVerified {
		// shown by its provenance alone
		self.alarmReason(repoId, first.version, SidecarRecordAlarmBadEntry)
	}
	return read, nil
}

// What the messages of a pass at place are judged by: the label key, read once for the pass, and this member's cards as
// the pass's cardReader answers them, which confirm from's name and repo. A card withheld, or no agents repo, confirms
// nothing. A card or key that could not be read fails the read of its message, which is no bad entry and is judged at
// the next pass, until it stayed unread for so long that it confirms nothing either (unreadTooLong).
func (self *AgentsClient) threadJudge(ctx context.Context, place *agentsPlace, readCard func(name AgentName) (*AgentCardRead, error)) *agentMessageJudge {
	readLabel := self.labelReader(ctx, place)
	return &agentMessageJudge{authority: place.authority, memberId: place.memberId,
		labeled: func(memberId Id, name AgentName, repoId Id) (bool, error) {
			if repoId == (Id{}) {
				// an agent with no repo of its own has no label: nothing asks for the key, and so nothing ends the wait for it
				return false, nil
			}
			labeled, err := readLabel(memberId, name, repoId)
			key := agentsUnreadKey{repoId: place.agentsRepoId, what: agentsUnreadLabelKey}
			if err == nil {
				self.wasRead(key)
			} else if self.unreadTooLong(ctx, key) {
				return false, errAgentSenderUnread
			}
			return labeled, err
		},
		card: func(name AgentName) (*AgentCard, error) {
			read, err := readCard(name)
			if err == nil {
				return read.Card, nil
			}
			if errors.Is(err, ErrAgentCardWithheld) || errors.Is(err, ErrAgentsRepoAbsent) {
				return nil, nil
			}
			if self.unreadTooLong(ctx, agentsUnreadKey{repoId: place.agentsRepoId, name: name, what: agentsUnreadSenderCard}) {
				return nil, errAgentSenderUnread
			}
			return nil, err
		}}
}

// Reads one thread of repo at place (see the file header).
func (self *AgentsClient) readThread(ctx context.Context, place *agentsPlace, repoId Id, repo AgentsRepoAccess, thread AgentThreadId) (*AgentThreadRead, error) {
	return self.readThreadJudged(ctx, place, repoId, repo, thread, self.threadJudge(ctx, place, self.cardReader(ctx, place)))
}

// readThread, its messages held to judge.
func (self *AgentsClient) readThreadJudged(ctx context.Context, place *agentsPlace, repoId Id, repo AgentsRepoAccess, thread AgentThreadId,
	judge *agentMessageJudge) (*AgentThreadRead, error) {
	read := &AgentThreadRead{RepoId: repoId, Thread: thread, Messages: []*AgentMessageRead{}}
	listing, err := repo.List(ctx, &EvsReadArgs{Path: AgentThreadPath(thread)})
	if errors.Is(err, ErrEvsPathAbsent) {
		return read, nil
	}
	if err != nil {
		return nil, err
	}
	for i, entry := range listing.Entries {
		if self.settings.ThreadListMaxCount <= i {
			break
		}
		path := AgentThreadPath(thread) + "/" + string(entry.Name)
		if repoId == place.teamInboxId && (entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || !evsInboxMessagePath(path)) {
			self.alarmTeamInboxEntry(ctx, repoId, repo, path)
			read.Withheld += 1
			continue
		}
		message, err := self.readMessage(ctx, place, repoId, repo, judge, path)
		if errors.Is(err, errAgentMessageUnfinished) {
			read.NotRead += 1
			continue
		}
		if err != nil {
			return nil, err
		}
		if message == nil {
			read.Withheld += 1
			continue
		}
		read.Messages = append(read.Messages, message)
	}
	slices.SortFunc(read.Messages, func(a *AgentMessageRead, b *AgentMessageRead) int {
		if a.Message.Seq != b.Message.Seq {
			if a.Message.Seq < b.Message.Seq {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.Message.Id[:], b.Message.Id[:])
	})
	for _, message := range read.Messages {
		read.HighestSeq = max(read.HighestSeq, message.Message.Seq)
		read.Closed = read.Closed || message.Message.Kind == AgentMessageKindClose ||
			message.Message.Kind == AgentMessageKindRun && message.Message.Run != nil && (message.Message.Run.Op == "result" || message.Message.Run.Op == "refused") &&
				len(read.Messages) > 0 && read.Messages[0].Message.Kind == AgentMessageKindRun &&
				read.Messages[0].Message.To != nil && read.Messages[0].Message.To.Name == message.Message.From.Name &&
				!message.Message.From.Person && place.attachedSender(message, false)
	}
	return read, nil
}

// One thread of this member's repo repoId, its agents repo or an agent repo: every message of it, held to the rules in
// the file header, by (seq, id).
func (self *AgentsClient) Thread(ctx context.Context, repoId Id, thread AgentThreadId) (*AgentThreadRead, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	repo, ok := self.threadRepo(place, repoId)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrAgentThreadAbsent, thread)
	}
	return self.readThread(ctx, place, repoId, repo, thread)
}

// The threads repoId's inbox/ holds, at most ThreadListMaxCount, sorted.
func (self *AgentsClient) Threads(ctx context.Context, repoId Id) ([]AgentThreadId, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	repo, ok := self.threadRepo(place, repoId)
	if !ok {
		return nil, ErrAgentThreadAbsent
	}
	return self.threadIds(ctx, place, repoId, repo)
}

// A repo that can say whether this device holds a key of it (EvsRepo).
type agentsKeyedRepo interface {
	lacksRepoKey() bool
}

var _ agentsKeyedRepo = (*EvsRepo)(nil)

// Whether this device waits for its first key of repo, as of a session that another device opened a moment ago. Asked
// before a read over all of the member's repos, which goes on without this one where the read fails for that key alone
// (evsFirstKeyOnItsWay): one new session hides nothing of the others, and its threads show at the next read once the key
// came.
func agentsRepoKeyless(repo AgentsRepoAccess) bool {
	keyed, ok := repo.(agentsKeyedRepo)
	return ok && keyed.lacksRepoKey()
}

// threadIds for a list over the member's repos: none of a repo whose first key this device waits for.
func (self *AgentsClient) listedThreadIds(ctx context.Context, place *agentsPlace, repoId Id, repo AgentsRepoAccess) ([]AgentThreadId, error) {
	keyless := agentsRepoKeyless(repo)
	ids, err := self.threadIds(ctx, place, repoId, repo)
	if keyless && evsFirstKeyOnItsWay(err) {
		return nil, nil
	}
	return ids, err
}

// Gives take each thread that the inbox/ of repoIds holds, one at a time, but those that over says it needs no more (nil
// for none). judge serves the whole pass: a list of a person's runs and an open session's look at its inbox read every
// thread every second or two, and read the same cards again for each one.
func (self *AgentsClient) eachThread(ctx context.Context, place *agentsPlace, judge *agentMessageJudge, repoIds []Id,
	over func(id AgentThreadId) bool, take func(thread *AgentThreadRead)) error {
	for _, repoId := range repoIds {
		repo, ok := self.threadRepo(place, repoId)
		if !ok {
			return ErrAgentThreadAbsent
		}
		ids, err := self.threadIds(ctx, place, repoId, repo)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if over != nil && over(id) {
				continue
			}
			thread, err := self.readThreadJudged(ctx, place, repoId, repo, id, judge)
			if err != nil {
				return err
			}
			take(thread)
		}
	}
	return nil
}

// The thread directories of repo's inbox/, checking a Team inbox against its complete path layout.
func (self *AgentsClient) threadIds(ctx context.Context, place *agentsPlace, repoId Id, repo AgentsRepoAccess) ([]AgentThreadId, error) {
	isTeamInbox := repoId == place.teamInboxId
	if isTeamInbox {
		inbox, err := self.auditTeamInboxRoot(ctx, repoId, repo)
		if err != nil || !inbox {
			return nil, err
		}
	}
	listing, err := repo.List(ctx, &EvsReadArgs{Path: agentInboxDirectory})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	threads := []AgentThreadId{}
	alarms := 0
	for _, entry := range listing.Entries {
		name := string(entry.Name)
		thread, err := ParseAgentThreadId(strings.TrimSpace(name))
		if err != nil || name != thread.String() || (isTeamInbox && entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			if isTeamInbox && alarms < self.settings.ThreadListMaxCount {
				self.alarmTeamInboxEntry(ctx, repoId, repo, agentInboxDirectory+"/"+name)
				alarms++
			}
			continue
		}
		threads = append(threads, thread)
		if self.settings.ThreadListMaxCount <= len(threads) {
			break
		}
	}
	slices.SortFunc(threads, func(a AgentThreadId, b AgentThreadId) int { return bytes.Compare(a[:], b[:]) })
	return threads, nil
}
