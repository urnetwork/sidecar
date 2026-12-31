//go:build !ios_extension && !sidecar_http

// Kind 24, tainted_send, for a message (DESIGN-COMPUTE §16.3's 24 rows, §20.7's ids row, §20.10's agent_send and
// agent_broadcast tiers, §7.8, D-SKILL-12, R2-05; SKILL-M13-01): a tainted run's message to another member's agent, or
// one landing where such an agent reads (a reply in a thread of the Team inbox), and, from SKILL-M14-01, one into an
// enclave whose egress is not none, is an outward action, filed through the gate before anything is written.
//
//	action    CanonicalAction version 5 with CACL's fields (approval_compute_kinds.go), built by the daemon from the
//	          composed send and never the agent's words: 45 the tool or ur command (agent_send, agent_broadcast, ur
//	          agents send, broadcast or reply); 46 SendFields, the recipient's name (or "*"), its agent id where this
//	          member's cards give it, its member where it is another member's, mode 0, a message, the whole text (the
//	          subject and the body, "Subject: <subject>" then a blank line before the body where it has a subject) and
//	          each ref; 3 SHA-256 of field 46 exactly as stored; 29 the receiving sidecar where the caller knows it (a
//	          reply's: the verified sender's), else the repo the message lands in, the one id that names where it goes
//	          (a reading: §16.3 gives field 29 no form for a message whose recipient's sidecar the sender cannot read);
//	          48 the run's taint reasons, file_missing for none read; 70 SAFE's field from the action alone,
//	          other_member where it reaches another member; 42 and 39 an enclave's fields and egress mode where it goes
//	          into one (SKILL-M14-01). Nothing in it reads a clock, so a retry builds it byte for byte (§27.7)
//	effect    the message, once under the use's effect key: its id the first 16 bytes of SHA-256(
//	          "urnetwork-sidecar-v1/agent-message" || 0x00 || key) (AgentMessageIdForEffect), carrying the key in its
//	          effect field, kept in the outbox and landed as any send is (agents_thread.go: deposited, then its copy
//	          written, across members); a record of where it goes, effects/<ms>-<id>.json in the device's sealed store,
//	          written before its first write, so the Lookup reads the one path; a run again under the key lands the same
//	          bytes, which the create-only write takes as landed
//	lookup    agentMessageEffectLookup, which kind 24's dispatch (record_effect_send.go) hands every use whose tool is
//	          one of the message's: done where the recorded path holds this sidecar's message of that id carrying the
//	          key; not_done where the record stands, nothing of this message is there and the outbox holds none of it, or
//	          another message holds the id; uncertain where no record stands (none written, or one past
//	          SkillSettings.EffectRecordMaxCount dropped) or the outbox still holds it, which its flush lands
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The ur commands that file kind 24 for a message, as field 45 names them; the tools are AgentToolSend,
// AgentToolBroadcast and, to an agent of another Harness, HarnessToolAgentPrompt.
const (
	AgentTaintedSendToolUrSend      = "ur agents send"
	AgentTaintedSendToolUrBroadcast = "ur agents broadcast"
	AgentTaintedSendToolUrReply     = "ur agents reply"
)

// Every tool field 45 names for the message form, whose uses agentMessageEffectLookup reads.
func agentTaintedSendTools() []string {
	return []string{AgentToolSend, AgentToolBroadcast, HarnessToolAgentPrompt, AgentTaintedSendToolUrSend, AgentTaintedSendToolUrBroadcast,
		AgentTaintedSendToolUrReply}
}

// The effect records' directory in the agents store.
const agentsEffectDirectory = "effects"

// What a kind-24 message send files.
type AgentTaintedSendArgs struct {
	// The send, composed as Send's or Broadcast's: its id is the use's effect key's, never its own. A close carries no
	// text and is no kind 24 (§16.3's entry points name no agent_close).
	Send *AgentSendArgs
	// A thread to every agent (Broadcast's form).
	All bool
	// The tool or ur command that sends: field 45.
	Tool string
	// The run's taint reasons: field 48.
	TaintReasons []RunTaintReason
	// The receiving sidecar where the caller knows it: field 29; zero takes the repo it lands in.
	ReceiverSidecarId Id
	// The enclave the recipient runs in and its egress mode (SKILL-M14-01): fields 42 and 39; nil for none.
	Enclave    *protocol.EnclaveFields
	EgressMode uint32
	// The daemon's credentials, which field 70's secret rule reads; nil holds the rule.
	Secrets SafetySecretMatcher
	// Nil takes DefaultSafetySettings.
	Safety *SafetySettings
}

// One kind-24 message's request and what its effect came to.
type AgentTaintedSend struct {
	client   *AgentsClient
	prepared *agentPreparedSend
	request  *HarnessAuthorizeRequest
	// The attached session’s exact binding is checked again at the point of use.
	recheck func(ctx context.Context) error

	stateLock sync.Mutex
	result    *AgentSendResult
	err       error
	ran       bool
}

var _ SidecarEffect = (*AgentTaintedSend)(nil)

// The request the gate takes: the action the daemon built and this send as its effect.
func (self *AgentTaintedSend) Request() *HarnessAuthorizeRequest {
	return self.request
}

// What the effect landed in this process, its error, and whether it ran here at all: a use whose outcome was
// recorded before ran nothing here.
func (self *AgentTaintedSend) Result() (*AgentSendResult, error, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.result, self.err, self.ran
}

// The text field 46 carries: the subject and the body (see the file header's action row).
func agentTaintedSendText(message *AgentMessage) string {
	if message.Subject == "" {
		return message.Body
	}
	return "Subject: " + message.Subject + "\n\n" + message.Body
}

// Composes the send and builds its use's request (see the file header): nothing is written until the gate runs the
// effect.
func (self *AgentsClient) TaintedSendRequest(ctx context.Context, args *AgentTaintedSendArgs) (*AgentTaintedSend, error) {
	if args == nil || args.Send == nil || args.Tool == "" || !slices.Contains(agentTaintedSendTools(), args.Tool) {
		return nil, fmt.Errorf("%w: a kind-24 message names its send and its tool", errInvalidSettings)
	}
	kind := AgentMessageKindMessage
	if args.Send.Thread != (AgentThreadId{}) {
		kind = AgentMessageKindReply
	}
	send := *args.Send
	send.EffectKey, send.RunId, send.ToolCallId = nil, Id{}, ""
	prepared, err := self.prepareSend(ctx, &send, args.All, kind)
	if err != nil {
		return nil, err
	}
	message := prepared.message
	fields := &protocol.SendFields{TargetAgent: agentMessageToAll, Text: agentTaintedSendText(message)}
	if to := message.To; to != nil {
		fields.TargetAgent = string(to.Name)
		if to.MemberId != prepared.place.memberId {
			fields.TargetMemberId = to.MemberId.Bytes()
		} else if prepared.place.agentsRepo != nil {
			if read, err := self.readCard(ctx, prepared.place, to.Name); err == nil && read.Card != nil && !read.Card.Person() {
				fields.TargetAgentId = read.Card.AgentId.Bytes()
			}
		}
	}
	for _, ref := range message.Refs {
		fields.Refs = append(fields.Refs, &protocol.RefFields{RepoId: ref.RepoId.Bytes(), Path: ref.Path, Version: ref.Version})
	}
	storedFields, err := proto.MarshalOptions{Deterministic: true}.Marshal(fields)
	if err != nil {
		return nil, err
	}
	fieldsSha256 := sha256.Sum256(storedFields)
	receiver := args.ReceiverSidecarId
	if receiver == (Id{}) {
		receiver = prepared.repoId
		if prepared.crossMember() {
			receiver = prepared.depositRepoId
		}
	}
	reasons := []string{}
	for _, reason := range args.TaintReasons {
		if reason != "" && !slices.Contains(reasons, string(reason)) {
			reasons = append(reasons, string(reason))
		}
	}
	if len(reasons) == 0 {
		// tainted, its reasons unread: what a run whose file does not read is
		reasons = append(reasons, string(RunTaintFileMissing))
	}
	otherMember := message.To != nil && message.To.MemberId != prepared.place.memberId ||
		prepared.place.teamInboxId != (Id{}) && prepared.repoId == prepared.place.teamInboxId
	action := &protocol.CanonicalAction{
		Kind:         uint32(SidecarActionTaintedSend),
		BodySha256:   fieldsSha256[:],
		Subject:      receiver.Bytes(),
		Tool:         args.Tool,
		Send:         fields,
		TaintReasons: reasons,
		Auto: SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{
			OtherMember: otherMember, Text: fields.Text, Secrets: args.Secrets,
		}, args.Safety),
	}
	if args.Enclave != nil {
		action.Enclave, action.EgressMode = proto.CloneOf(args.Enclave), args.EgressMode
	}
	stored, err := NewCanonicalAction(action)
	if err != nil {
		return nil, err
	}
	tainted := &AgentTaintedSend{client: self, prepared: prepared}
	tainted.request = &HarnessAuthorizeRequest{
		Kind:           SidecarActionTaintedSend,
		Action:         stored,
		PolicyRisk:     SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal,
		Effect:         tainted,
	}
	return tainted, nil
}

// Files kind 24 for args through authorize (the run's HarnessRun.Authorize, or the Sidecar's gate for a ur command)
// and answers the message the effect landed: an *ApprovalPendingError, and every refusal, as authorize answers them,
// nothing written meanwhile.
func (self *AgentsClient) SendTainted(ctx context.Context, args *AgentTaintedSendArgs,
	authorize func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)) (*AgentSendResult, error) {
	if authorize == nil {
		return nil, ErrSidecarGateDenied
	}
	tainted, err := self.TaintedSendRequest(ctx, args)
	if err != nil {
		return nil, err
	}
	outcome, err := authorize(ctx, tainted.request)
	if err != nil {
		return nil, err
	}
	return tainted.Outcome(outcome)
}

// What a use's outcome gives the caller: the message the effect landed in this process, or, for a use settled
// before, the message the outcome's reference names, as far as its sender reads it.
func (self *AgentTaintedSend) Outcome(outcome *SidecarOutcome) (*AgentSendResult, error) {
	result, err, ran := self.Result()
	switch {
	case ran && err != nil:
		return nil, err
	case ran && result != nil:
		return result, nil
	case outcome == nil:
		return nil, ErrSidecarGateDenied
	case outcome.State == ApprovalOutcomeDone:
		// done before, in another call: the reference is its path, which the copy or the landing repo holds, and which
		// names the thread and the message that went; this call's own were never written
		message := *self.prepared.message
		if thread, id, ok := ParseAgentMessagePath(string(outcome.EffectRef)); ok {
			message.Thread, message.Id, message.Seq = thread, id, 0
		}
		sent := &AgentSendResult{Message: &message, RepoId: self.prepared.repoId, Path: string(outcome.EffectRef),
			DepositRepoId: self.prepared.depositRepoId, Duplicate: true}
		sent.SentTime, _ = outcome.DoneBefore()
		return sent, nil
	}
	return nil, fmt.Errorf("agents: the message's use is %s, so it is never sent again here", outcome.State)
}

// Lands the message under effectKey (see the file header's effect row).
func (self *AgentTaintedSend) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	settings := self.client.settings
	if len(effectKey) == 0 || settings.MessageEffectByteCount < len(effectKey) {
		// a kind-24 use always spends a key, and one a message cannot carry sends nothing
		return nil, errors.Join(ErrSidecarEffectNotDone, fmt.Errorf("%w: effect", ErrAgentMessageInvalid))
	}
	if self.recheck != nil {
		if err := self.recheck(ctx); err != nil {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
	}
	id := AgentMessageIdForEffect(effectKey)
	prepared := self.prepared
	prepared.message.Effect = bytes.Clone(effectKey)
	prepared.bindId(id)
	if err := self.client.effectRecordPut(id, prepared); err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	testHookBarrier("agents_effect.run.before", "")
	result, err := self.client.landPrepared(ctx, prepared, id)
	testHookBarrier("agents_effect.run.after", "")
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.result, self.err, self.ran = result, err, true
	}()
	if errors.Is(err, ErrAgentMessageIdTaken) || errors.Is(err, ErrEvsInboxMessagesOnly) ||
		errors.Is(err, errAgentMessageRefused) && !errors.Is(err, ErrAgentMessageWaits) {
		// nothing of this message was written, and its id is given up
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	if err != nil {
		return nil, err
	}
	return []byte(result.Path), nil
}

// Where one use's message goes, as its record keeps it.
type agentsEffectRecord struct {
	RepoId        string `json:"repo"`
	Thread        string `json:"thread"`
	DepositRepoId string `json:"deposit_repo,omitempty"`
}

// The effect records' directory, nothing created until a record is.
func (self *AgentsClient) effectRecords() (SidecarStore, error) {
	if self.args.Store == nil {
		return nil, ErrAgentsOutboxUnavailable
	}
	store, err := self.args.Store()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAgentsOutboxUnavailable, err)
	}
	return store.Directory(agentsEffectDirectory, "")
}

// Records where id's message goes, fsynced, the oldest records dropped past EffectRecordMaxCount: named by its
// composition's time in fixed-width hex, so names sort by age.
func (self *AgentsClient) effectRecordPut(id AgentMessageId, prepared *agentPreparedSend) error {
	store, err := self.effectRecords()
	if err != nil {
		return err
	}
	entries, err := store.List("")
	if err != nil {
		return err
	}
	suffix := "-" + id.String() + agentsOutboxFileSuffix
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name, suffix) {
			// recorded already, by a run before under the same key
			return nil
		}
	}
	for i := 0; i < len(entries) && self.settings.EffectRecordMaxCount <= len(entries)-i; i += 1 {
		if err := store.Remove(entries[i].Name); err != nil {
			return err
		}
	}
	record := &agentsEffectRecord{RepoId: agentCardIdText(prepared.repoId), Thread: prepared.message.Thread.String()}
	if prepared.depositRepoId != (Id{}) {
		record.DepositRepoId = agentCardIdText(prepared.depositRepoId)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := store.Create(fmt.Sprintf("%016x%s", uint64(self.clock.Now().UnixMilli()), suffix))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// The record of id's message: the repo its copy or its landing is in and its thread; nil where none stands.
func (self *AgentsClient) effectRecordFind(id AgentMessageId) (Id, AgentThreadId, bool, error) {
	store, err := self.effectRecords()
	if err != nil {
		return Id{}, AgentThreadId{}, false, err
	}
	entries, err := store.List("")
	if err != nil {
		return Id{}, AgentThreadId{}, false, err
	}
	suffix := "-" + id.String() + agentsOutboxFileSuffix
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name, suffix) {
			continue
		}
		reader, err := store.Open(entry.Name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			break
		}
		if err != nil {
			return Id{}, AgentThreadId{}, false, err
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			return Id{}, AgentThreadId{}, false, err
		}
		record := &agentsEffectRecord{}
		if err := json.Unmarshal(data, record); err != nil {
			return Id{}, AgentThreadId{}, false, err
		}
		repoId, err := parseAgentCardId(record.RepoId, "repo", false)
		if err != nil {
			return Id{}, AgentThreadId{}, false, err
		}
		thread, err := parseAgentMessageHex16(record.Thread, "thread")
		if err != nil {
			return Id{}, AgentThreadId{}, false, err
		}
		return repoId, thread, true, nil
	}
	return Id{}, AgentThreadId{}, false, nil
}

// Whether the outbox still holds id's message.
func (self *AgentsClient) outboxHolds(id AgentMessageId) (bool, error) {
	waiting, err := self.outboxList()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(waiting, func(entry *agentsOutboxMessage) bool { return entry.message.Id == id }), nil
}

// Kind 24's Lookup for the message form (see the file header's lookup row), over the network's agents client.
func AgentMessageEffectLookup(client func() (*AgentsClient, error)) SidecarEffectLookup {
	return func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		uncertain := func(err error) (*SidecarOutcome, error) {
			return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}, nil
		}
		agents, err := client()
		if err != nil {
			return uncertain(err)
		}
		if len(effectKey) == 0 {
			return uncertain(nil)
		}
		id := AgentMessageIdForEffect(effectKey)
		repoId, thread, found, err := agents.effectRecordFind(id)
		if err != nil {
			return uncertain(err)
		}
		if !found {
			return uncertain(nil)
		}
		repo := agents.args.Repo(repoId)
		if repo == nil {
			return uncertain(ErrAgentsUnavailable)
		}
		sidecarId, err := agents.args.Self()
		if err != nil {
			return uncertain(err)
		}
		// the outbox before the path: its flush writes the path before it drops the message, so one that is in neither
		// never landed, however the flush runs beside this
		holds, holdsErr := agents.outboxHolds(id)
		path := AgentMessagePath(thread, id)
		first, err := agents.readWholeMessageFirst(ctx, repoId, repo, path)
		switch {
		case err == nil:
			message, parseErr := ParseAgentMessage(first.data, agents.settings)
			if parseErr == nil && message.Id == id && bytes.Equal(message.Effect, effectKey) && first.version.SignerSidecarId == sidecarId {
				return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(path)}, nil
			}
			// another message holds the id: this one never landed there
			return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
		case errors.Is(err, ErrEvsPathAbsent):
			if holdsErr != nil {
				return uncertain(holdsErr)
			}
			if holds {
				// composed and kept: its flush lands it
				return uncertain(nil)
			}
			return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
		}
		return uncertain(err)
	}
}

// Registers kind 24's message-form Lookup on every Sidecar of a compute leg for its life (record_effect_send.go).
func init() {
	registerComputeComponent(agentsEffectComponentName, func(sidecar *Sidecar) (*agentsEffectLookupComponent, error) {
		return &agentsEffectLookupComponent{
			unregister: sidecar.RegisterTaintedSendLookup(append(agentTaintedSendTools(), "harness_run", "harness_run_steer", "ur run", "ur run steer"), AgentMessageEffectLookup(sidecar.AgentsClient)),
		}, nil
	}, func(component *agentsEffectLookupComponent) {
		component.unregister()
	})
}

// The component that keeps kind 24's message-form Lookup registered.
const agentsEffectComponentName = "agents-effect"

// Its Lookup's registration.
type agentsEffectLookupComponent struct {
	unregister func()
}
