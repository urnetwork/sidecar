//go:build !ios_extension && !sidecar_http

// The device's sealed outbox of messages (DESIGN-COMPUTE §20.7's ids row, R2-05; SKILL-M11-04): a message is composed
// whole, its id included, and kept here from before its first write until that write lands, so a crash or a lost
// answer between composing and landing writes the same file again and never a second one. One file a message,
// outbox/<id>.json, or <id>-<repo>.json for a support notice, whose id one update's notices to several agents share, in
// the agents directory of the device's sealed store (AgentsClientArgs.Store), holding the repo it
// goes to, its bytes and the push's agent and tainted bit, so a retry after a restart seals what the first try would
// have. At most SkillSettings.OutboxMaxCount wait; past it a send is refused until some land. Nothing is created in the
// store until a message is composed, so a locked or failed sidecar's state directory stays empty. A message to another
// member's agent also names the repo it is deposited into (agents_deposit.go): it is deposited first, the entry then
// rewritten without it, and its copy written; a flush deposits again an entry still naming one, a second deposit of the
// same bytes settling as landed at the recipient's ingest.
//
// runOutbox lands what waits, on the Sidecar's lifetime: at its start, for what a host that died left, and after each send
// that could not land its message, which its caller is told of as ErrAgentMessageWaits, so it writes no second one. A
// run's message is its session's alone, since a run's thread takes each seq once (landWaiting): the flush drops one that
// waited past its offer's expiry, when no session sends it any more, and leaves the others. Any other that waited for
// OutboxWindow is dropped, so kind 24's Lookup answers that it was not done. A message that a store refuses at its send
// is not kept, since its sender hears that and decides; one whose sender was told that it waits is kept through a
// refusal too. The call of a resumed run made again is the message it made first (agents_outbox_repeat.go). The text of
// a command to an agent on another device (harness_remote_thread.go) goes with the link the person gave it over: where it
// does not land the command is refused, and the text is dropped rather than land once the person was told so.
//
// On the compute legs. Safe for concurrent use: each call reads and writes the store anew.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// The outbox's directory in the agents store, and an entry's suffix.
const (
	agentsOutboxDirectory  = "outbox"
	agentsOutboxFileSuffix = ".json"
)

var (
	// The device keeps no sealed store, so no message is composed: nothing was written.
	ErrAgentsOutboxUnavailable = errors.New("agents: the device's sealed store is not available, so no message is sent")
	// SkillSettings.OutboxMaxCount messages wait already.
	ErrAgentsOutboxFull = errors.New("agents: the outbox is full until some messages land")
	// The message was composed and did not land: it stands in the outbox, which writes it once the store takes it. Wraps
	// why.
	ErrAgentMessageWaits = errors.New("agents: the message is not sent yet; this device keeps it and sends it by itself, so do not send it again")
)

// A flush passed over a message that a call lands now, and which that call may leave here.
var errAgentsOutboxLanding = errors.New("agents: a message of the outbox is being sent")

// A message landed and the device's store would not drop its copy.
var errAgentsOutboxUndropped = errors.New("agents: the device's store would not drop a message that is sent")

// One message waiting to land.
type agentsOutboxEntry struct {
	RepoId string `json:"repo"`
	// The repo it is deposited into first, across members, "" once deposited or for none.
	DepositRepoId string `json:"deposit_repo,omitempty"`
	Message       []byte `json:"message"`
	AgentId       string `json:"agent_id,omitempty"`
	Tainted       bool   `json:"tainted"`
	// ms since the epoch
	ComposedMs int64 `json:"composed_ms"`
}

// The outbox's directory, nothing created until a file is.
func (self *AgentsClient) outbox() (SidecarStore, error) {
	if self.args.Store == nil {
		return nil, ErrAgentsOutboxUnavailable
	}
	store, err := self.args.Store()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAgentsOutboxUnavailable, err)
	}
	return store.Directory(agentsOutboxDirectory, "")
}

// Keeps a message, fsynced by the store's commit, before its first write.
func (self *AgentsClient) outboxPut(repoId Id, message *AgentMessage, data []byte, agentId *Id, tainted bool) error {
	return self.outboxPutDeposit(repoId, Id{}, message, data, agentId, tainted)
}

// The entry rewritten once its deposit landed: only its copy waits.
func (self *AgentsClient) outboxDeposited(repoId Id, message *AgentMessage, data []byte, agentId *Id, tainted bool) error {
	return self.outboxPutDeposit(repoId, Id{}, message, data, agentId, tainted)
}

// Keeps a message bound for repoId, deposited first into depositRepoId where it is not zero.
func (self *AgentsClient) outboxPutDeposit(repoId Id, depositRepoId Id, message *AgentMessage, data []byte, agentId *Id, tainted bool) error {
	store, err := self.outbox()
	if err != nil {
		return err
	}
	name := agentsOutboxName(repoId, message)
	entries, err := store.List("")
	if err != nil {
		return err
	}
	standing, count := false, 0
	for _, entry := range entries {
		standing = standing || entry.Name == name
		if strings.HasSuffix(entry.Name, agentsOutboxFileSuffix) {
			count += 1
		}
	}
	if !standing && self.settings.OutboxMaxCount <= count {
		return ErrAgentsOutboxFull
	}
	if err := self.outboxWrite(store, name, repoId, depositRepoId, data, agentId, tainted); err != nil {
		return err
	}
	// a message composed again under an id that landed before is one to land
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.outboxUndropped, name)
	return nil
}

// Writes the entry at name, over one that stands there.
func (self *AgentsClient) outboxWrite(store SidecarStore, name string, repoId Id, depositRepoId Id, data []byte, agentId *Id, tainted bool) error {
	entry := &agentsOutboxEntry{RepoId: agentCardIdText(repoId), Message: data, Tainted: tainted, ComposedMs: self.clock.Now().UnixMilli()}
	if depositRepoId != (Id{}) {
		entry.DepositRepoId = agentCardIdText(depositRepoId)
	}
	if agentId != nil {
		entry.AgentId = agentCardIdText(*agentId)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// A message's file in the outbox (see the file header).
func agentsOutboxName(repoId Id, message *AgentMessage) string {
	if message.Kind == AgentMessageKindSupport {
		return message.Id.String() + "-" + agentCardIdText(repoId) + agentsOutboxFileSuffix
	}
	return message.Id.String() + agentsOutboxFileSuffix
}

// Drops the message id, not a support notice.
func (self *AgentsClient) outboxRemove(id AgentMessageId) error {
	return self.outboxDrop(id.String() + agentsOutboxFileSuffix)
}

// Drops an entry by its file's name.
func (self *AgentsClient) outboxDrop(name string) error {
	store, err := self.outbox()
	if err != nil {
		return err
	}
	return store.Remove(name)
}

// Drops a message that landed. One the store would not drop is noted, so a later flush drops it and writes nothing, and
// its sender is not told of a failure and sends it no second time.
func (self *AgentsClient) outboxLanded(repoId Id, message *AgentMessage) {
	if self.outboxDropLanded(agentsOutboxName(repoId, message)) != nil {
		self.wakeOutbox()
	}
}

// Drops the entry of a message that landed, or notes that it did where the store would not drop it.
func (self *AgentsClient) outboxDropLanded(name string) error {
	err := self.outboxDrop(name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		self.outboxUndropped[name] = true
	} else {
		delete(self.outboxUndropped, name)
	}
	return err
}

// Whether the outbox holds the entry only because the store would not drop it once its message landed.
func (self *AgentsClient) isOutboxUndropped(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.outboxUndropped[name]
}

// Keeps the outbox's flush off the message id while a call lands it, until the answer is called.
func (self *AgentsClient) holdOutbox(id AgentMessageId) (release func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.outboxLanding[id] += 1
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.outboxLanding[id] -= 1
		if self.outboxLanding[id] <= 0 {
			delete(self.outboxLanding, id)
		}
	}
}

// Whether a call lands the message id now.
func (self *AgentsClient) isOutboxHeld(id AgentMessageId) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < self.outboxLanding[id]
}

// Has the outbox's runner flush, without waiting.
func (self *AgentsClient) wakeOutbox() {
	select {
	case self.outboxWake <- struct{}{}:
	default:
	}
}

// What the sender of a message kept in the outbox is told where landing it ended with err: that the message waits, unless
// its id was given up, or it is a run's, which its session sends again, or a command's text, which is dropped.
func (self *AgentsClient) outboxLeft(message *AgentMessage, err error) error {
	if err != nil && agentManagementSubject(message.Subject) {
		self.outboxRemove(message.Id)
		return err
	}
	if err == nil || message.Kind == AgentMessageKindRun || errors.Is(err, ErrAgentMessageIdTaken) || errors.Is(err, ErrEvsInboxMessagesOnly) {
		return err
	}
	self.wakeOutbox()
	return fmt.Errorf("%w: %w", ErrAgentMessageWaits, err)
}

// Runs item where this device may work, else once it may (AgentsClientArgs.work). False once ctx has ended.
func (self *AgentsClient) whileWorking(ctx context.Context, item func(ctx context.Context)) bool {
	if self.args.work != nil {
		return self.args.work(ctx, item)
	}
	item(ctx)
	return ctx.Err() == nil
}

// The device's connection changed: what the outbox holds goes now, and so does a pass over the cards that failed, however
// long either was to wait. Never blocks.
func (self *AgentsClient) wakeConnected() {
	select {
	case self.outboxAnswered <- struct{}{}:
	default:
	}
	self.wakeOutbox()
	self.wakeRetireOwed()
}

// Lands what the outbox holds, until ctx ends (see the file header): a flush at the start and at each wake, and while one
// fails another after OutboxRetryWait, the wait doubled up to OutboxRetryMaxWait while none lands, and ended by a send
// that lands or by a new connection. A store that is not open yet, before the device's network is known, is asked again at the next wake alone.
func (self *AgentsClient) runOutbox(ctx context.Context) {
	wait := time.Duration(0)
	for ctx.Err() == nil {
		select {
		case <-self.outboxAnswered:
		default:
		}
		testHookBarrier("agents_outbox.flush.before", "")
		var landed []*AgentMessage
		var err error
		if !self.whileWorking(ctx, func(ctx context.Context) { landed, err = self.FlushOutbox(ctx) }) {
			return
		}
		if err == nil || errors.Is(err, ErrSidecarStoreLocked) {
			wait = 0
			select {
			case <-ctx.Done():
				return
			case <-self.outboxWake:
			}
			continue
		}
		if 0 < len(landed) {
			wait = 0
		}
		wait = min(max(2*wait, self.settings.OutboxRetryWait), max(self.settings.OutboxRetryMaxWait, self.settings.OutboxRetryWait))
		paused := make(chan struct{})
		stop := self.clock.AfterFunc(wait, func() { close(paused) })
		select {
		case <-ctx.Done():
		case <-paused:
		case <-self.outboxAnswered:
			wait = 0
		}
		stop()
	}
}

// One waiting message, read back.
type agentsOutboxMessage struct {
	// its file's, which an earlier release named by the id alone for a support notice too
	name          string
	repoId        Id
	depositRepoId Id
	message       *AgentMessage
	data          []byte
	agentId       *Id
	tainted       bool
	composed      time.Time
}

// The messages waiting, in id order; an entry that does not read is left for the person to see, never sent.
func (self *AgentsClient) outboxList() ([]*agentsOutboxMessage, error) {
	store, err := self.outbox()
	if err != nil {
		return nil, err
	}
	entries, err := store.List("")
	if err != nil {
		return nil, err
	}
	waiting := []*agentsOutboxMessage{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name, agentsOutboxFileSuffix) {
			continue
		}
		message, err := self.outboxEntry(store, entry.Name)
		if err != nil {
			return nil, err
		}
		if message != nil {
			waiting = append(waiting, message)
		}
	}
	return waiting, nil
}

// The entry at name, nil where none stands or it does not read.
func (self *AgentsClient) outboxEntry(store SidecarStore, name string) (*agentsOutboxMessage, error) {
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		return nil, err
	}
	stored := &agentsOutboxEntry{}
	if json.Unmarshal(data, stored) != nil {
		return nil, nil
	}
	repoId, err := parseAgentCardId(stored.RepoId, "repo", false)
	if err != nil {
		return nil, nil
	}
	message, err := ParseAgentMessage(stored.Message, self.settings)
	if err != nil {
		return nil, nil
	}
	entry := &agentsOutboxMessage{name: name, repoId: repoId, message: message, data: stored.Message,
		tainted: stored.Tainted, composed: time.UnixMilli(stored.ComposedMs).UTC()}
	if stored.DepositRepoId != "" {
		if entry.depositRepoId, err = parseAgentCardId(stored.DepositRepoId, "deposit_repo", false); err != nil {
			return nil, nil
		}
	}
	if stored.AgentId != "" {
		if agentId, err := parseAgentCardId(stored.AgentId, "agent_id", false); err == nil {
			entry.agentId = &agentId
		}
	}
	return entry, nil
}

// Writes every message the outbox still holds, the oldest first: each lands once, a lost answer's included, and leaves
// the outbox. Answers the messages that landed; one that fails stays for the next flush, which the error tells, as it
// tells of one that landed and the store would not drop: the next flush drops it alone. A run's message is not landed
// here, and one a call lands now is left to it (see the file header). One whose agent the person ended here is dropped
// unsent (agents_end.go). The upkeep calls it at a start, when the device is connected again and after a failed send
// (agents_upkeep.go).
func (self *AgentsClient) FlushOutbox(ctx context.Context) ([]*AgentMessage, error) {
	waiting, err := self.outboxList()
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(waiting, func(a, b *agentsOutboxMessage) int { return a.message.Created.Compare(b.message.Created) })
	landed := []*AgentMessage{}
	firstErr := self.dropOldSent()
	for _, entry := range waiting {
		if ctx.Err() != nil {
			return landed, ctx.Err()
		}
		if self.isOutboxHeld(entry.message.Id) {
			if firstErr == nil {
				firstErr = errAgentsOutboxLanding
			}
			continue
		}
		if entry.agentId != nil && self.args.AgentRevoked != nil {
			ended, err := self.args.AgentRevoked(*entry.agentId)
			if err == nil && ended {
				err = self.outboxDrop(entry.name)
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
			if err != nil || ended {
				continue
			}
		}
		if entry.message.Kind == AgentMessageKindRun {
			if self.settings.Attached.OfferExpiry <= self.clock.Now().Sub(entry.composed) {
				self.outboxDrop(entry.name)
			}
			continue
		}
		if agentManagementSubject(entry.message.Subject) {
			// a host that died left it, and its link with it
			self.outboxDrop(entry.name)
			continue
		}
		if self.isOutboxPast(entry.message) {
			if err := self.outboxGiveUp(entry); err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if self.isOutboxUndropped(entry.name) {
			if err := self.outboxDropLanded(entry.name); err == nil {
				landed = append(landed, entry.message)
			} else if firstErr == nil {
				firstErr = err
			}
			continue
		}
		repo := self.args.Repo(entry.repoId)
		if repo == nil {
			if firstErr == nil {
				firstErr = ErrAgentsUnavailable
			}
			continue
		}
		// a message is sent though this is not kept: only a run that ended before it heard of it could send it twice
		if err := self.outboxSending(entry); err != nil && firstErr == nil {
			firstErr = err
		}
		if entry.depositRepoId != (Id{}) {
			// deposited again: a second deposit of the same bytes settles as landed at the recipient's ingest
			err := self.depositMessage(ctx, entry.depositRepoId, entry.data)
			if err == nil {
				err = self.outboxDeposited(entry.repoId, entry.message, entry.data, entry.agentId, entry.tainted)
			}
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
		}
		if _, err := self.landMessage(ctx, entry.repoId, repo, entry.message, entry.data, entry.agentId, entry.tainted); err != nil {
			if errors.Is(err, ErrAgentMessageIdTaken) || errors.Is(err, ErrEvsInboxMessagesOnly) {
				// given up, under an earlier release's name too
				self.outboxGiveUp(entry)
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		landed = append(landed, entry.message)
		if entry.name != agentsOutboxName(entry.repoId, entry.message) {
			self.outboxDropLanded(entry.name)
		}
		if self.isOutboxUndropped(entry.name) && firstErr == nil {
			// a store that takes no change now is asked again after a wait, as one that is away
			firstErr = errAgentsOutboxUndropped
		}
	}
	return landed, firstErr
}

// Lands the message of that id where a send that failed left it here, its bytes as they were composed, so a first write
// whose answer was lost settles as the same message. One whose seq its thread has passed since is dropped: a thread takes
// each seq once. False where none is held after it, so the caller composes it anew.
func (self *AgentsClient) landWaiting(ctx context.Context, id AgentMessageId, seq uint64) (bool, error) {
	waiting, err := self.outboxList()
	if err != nil {
		return false, err
	}
	for _, entry := range waiting {
		if entry.message.Id != id {
			continue
		}
		if entry.message.Seq != seq {
			return false, self.outboxRemove(id)
		}
		repo := self.args.Repo(entry.repoId)
		if repo == nil {
			return true, ErrAgentsUnavailable
		}
		_, err := self.landMessage(ctx, entry.repoId, repo, entry.message, entry.data, entry.agentId, entry.tainted)
		return true, err
	}
	return false, nil
}
