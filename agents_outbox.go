//go:build !ios_extension && !sidecar_http

// The device's sealed outbox of messages (DESIGN-COMPUTE §20.7's ids row, R2-05; SKILL-M11-04): a message is composed
// whole, its id included, and kept here from before its first write until that write lands, so a crash or a lost
// answer between composing and landing writes the same file again and never a second one. One file a message,
// outbox/<id>.json in the agents directory of the device's sealed store (AgentsClientArgs.Store), holding the repo it
// goes to, its bytes and the push's agent and tainted bit, so a retry after a restart seals what the first try would
// have (agents_outbox_send.go sends them). At most SkillSettings.OutboxMaxCount wait; past it a send is refused until
// some land. Nothing is created in the store until a message is composed, so a locked or failed sidecar's state
// directory stays empty. A message to another member's agent also names the repo it is deposited into (agents_deposit.go): it is deposited first, the entry then
// rewritten without it, and its copy written; a flush deposits again an entry still naming one, a second deposit of the
// same bytes settling as landed at the recipient's ingest.
//
// On the compute legs. Safe for concurrent use: each call reads and writes the store anew.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// The outbox's directory in the agents store, and its entries' suffixes.
const (
	agentsOutboxDirectory  = "outbox"
	agentsOutboxFileSuffix = ".json"
	// a message that went out from the outbox itself (agents_outbox_send.go)
	agentsOutboxSentSuffix = ".sent"
)

var (
	// The device keeps no sealed store, so no message is composed: nothing was written.
	ErrAgentsOutboxUnavailable = errors.New("agents: the device's sealed store is not available, so no message is sent")
	// SkillSettings.OutboxMaxCount messages wait already.
	ErrAgentsOutboxFull = errors.New("agents: the outbox is full until some messages land")
)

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
	name := message.Id.String() + agentsOutboxFileSuffix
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
	return self.outboxWrite(name, repoId, depositRepoId, data, agentId, tainted)
}

// Writes the entry at name, over one that stands there.
func (self *AgentsClient) outboxWrite(name string, repoId Id, depositRepoId Id, data []byte, agentId *Id, tainted bool) error {
	store, err := self.outbox()
	if err != nil {
		return err
	}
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

// Drops a message that landed.
func (self *AgentsClient) outboxRemove(id AgentMessageId) error {
	store, err := self.outbox()
	if err != nil {
		return err
	}
	return store.Remove(id.String() + agentsOutboxFileSuffix)
}

// One waiting message, read back.
type agentsOutboxMessage struct {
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

// The waiting message of that id, nil where the outbox holds none that reads.
func (self *AgentsClient) outboxRead(id AgentMessageId) (*agentsOutboxMessage, error) {
	store, err := self.outbox()
	if err != nil {
		return nil, err
	}
	return self.outboxEntry(store, id.String()+agentsOutboxFileSuffix)
}

// The entry at name, nil where none stands or it does not read: it is left, never sent.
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
	entry := &agentsOutboxMessage{repoId: repoId, message: message, data: stored.Message, tainted: stored.Tainted,
		composed: time.UnixMilli(stored.ComposedMs).UTC()}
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
