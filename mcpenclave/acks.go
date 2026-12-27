package mcpenclave

// disclosure_ack and approval_answer (§51.6; Q-AG-20, "Agent acknowledges
// (Recommended)", CO-162; D-AG-6). In an agent-only network, and only there,
// the agent is the person DESIGN §2.8 and §16 ask:
//
//   - It acknowledges a disclosure by an explicit call whose first answer
//     carries the disclosure's whole text and version and records nothing;
//     only a second call naming that version and the text's SHA-256
//     records the acknowledgment, as the agent's. Nothing is acknowledged
//     by default or as a side effect: MCP still never prompts.
//   - An outward action its runs ask for goes back to the session that
//     started the run as approval_pending, and the agent answers it with
//     approval_answer. The answer covers the action as asked: a changed
//     action after the answer runs nothing. Always-ask rules still ask.
//
// Every acknowledgment and answer is in the audit, so a person who attaches
// later sees and acknowledges each again (authority.go).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

// One disclosure's text (`enclave:<provider>`, `search:<engine>`,
// `harness:<binary>`).
type DisclosureText struct {
	Id      string
	Version int
	Text    string
}

// Disclosure texts by id.
type DisclosureTexts interface {
	Disclosure(ctx context.Context, id string) (*DisclosureText, error)
}

// The answers of the two tools.
const (
	AckAnswerText         = "disclosure_text"
	AckAnswerAcknowledged = "acknowledged"
	AckAnswerAllowed      = "allowed"
	AckAnswerDenied       = "denied"
)

type DisclosureAckResult struct {
	Answer     string `json:"answer"`
	Id         string `json:"id"`
	Version    int    `json:"version"`
	Text       string `json:"text,omitempty"`
	TextSha256 string `json:"text_sha256"`
}

var ErrStaleDisclosure = errors.New("the version or text_sha256 is not the disclosure's current text")
var ErrNoApproval = errors.New("no such pending approval for this session")
var ErrChangedAction = errors.New("the action changed after its answer")

// The agent's acknowledgment or answer in the audit, good only while the
// network is still the agent's alone: a person who attached meanwhile may
// have been handed a list without it, and decides from then on.
func (self *AgentAcks) audit(ctx context.Context, entry *AuditEntry) error {
	if err := self.Audit.Append(ctx, entry); err != nil {
		return err
	}
	if !self.Authority.AgentOnly() {
		return ErrNotAgentOnly
	}
	return nil
}

// The agent's acknowledgments and answers.
type AgentAcks struct {
	Authority   *Authority
	Disclosures DisclosureTexts
	Audit       Audit
	// the daemon's clock
	Now func() time.Time

	lock      sync.Mutex
	approvals map[string]*pendingApproval
}

type pendingApproval struct {
	sessionKey   string
	tool         string
	actionDigest string
	// an answer is on its way into the audit, and takes no second one beside it
	answering bool
	answered  bool
	allowed   bool
	used      bool
}

func (self *AgentAcks) now() time.Time {
	return self.Now()
}

func textSha256(text string) string {
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:])
}

// disclosure_ack. Without version and textSha256 it returns the whole text
// and records nothing.
func (self *AgentAcks) DisclosureAck(ctx context.Context, session *Session, id string, version int, digest string) (*DisclosureAckResult, error) {
	if !self.Authority.AgentOnly() {
		return nil, ErrNotAgentOnly
	}
	disclosure, err := self.Disclosures.Disclosure(ctx, id)
	if err != nil {
		return nil, err
	}
	result := &DisclosureAckResult{
		Answer:     AckAnswerText,
		Id:         disclosure.Id,
		Version:    disclosure.Version,
		Text:       disclosure.Text,
		TextSha256: textSha256(disclosure.Text),
	}
	if version == 0 && digest == "" {
		return result, nil
	}
	if version != disclosure.Version || digest != result.TextSha256 {
		return result, ErrStaleDisclosure
	}
	if err := self.audit(ctx, &AuditEntry{
		Kind:     AuditDisclosureAck,
		Subject:  disclosure.Id,
		Version:  disclosure.Version,
		ClientId: session.ClientId,
		Detail:   result.TextSha256,
		Time:     self.now(),
	}); err != nil {
		return nil, err
	}
	return &DisclosureAckResult{Answer: AckAnswerAcknowledged, Id: disclosure.Id, Version: disclosure.Version, TextSha256: result.TextSha256}, nil
}

func sessionKeyOf(session *Session) string {
	return session.NetworkId + "\x00" + session.Subject + "\x00" + session.ClientId
}

func actionDigest(tool string, args []string) string {
	return textSha256(tool + "\x00" + strings.Join(args, "\x00"))
}

// The approval gate of an agent-only network: every outward action waits
// for the asking session's answer, so an always-ask rule always asks. In a network with a person, approvals go
// to the person's approval-capable devices, which this gate does not serve.
func (self *AgentAcks) Request(ctx context.Context, session *Session, tool string, args []string) (string, error) {
	if !self.Authority.AgentOnly() {
		return "", ErrNotAgentOnly
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", err
	}
	id := hex.EncodeToString(idBytes)
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.approvals == nil {
		self.approvals = map[string]*pendingApproval{}
	}
	self.approvals[id] = &pendingApproval{
		sessionKey:   sessionKeyOf(session),
		tool:         tool,
		actionDigest: actionDigest(tool, args),
	}
	return id, nil
}

// approval_answer, from the session that started the run only. The answer
// holds once it is in the audit: nothing runs under one that is not, and
// the agent may answer again.
func (self *AgentAcks) ApprovalAnswer(ctx context.Context, session *Session, approvalId string, allow bool) (string, error) {
	if !self.Authority.AgentOnly() {
		return "", ErrNotAgentOnly
	}
	self.lock.Lock()
	approval, ok := self.approvals[approvalId]
	if !ok || approval.sessionKey != sessionKeyOf(session) || approval.answering || approval.answered {
		self.lock.Unlock()
		return "", ErrNoApproval
	}
	approval.answering = true
	tool := approval.tool
	self.lock.Unlock()
	answer := AckAnswerDenied
	if allow {
		answer = AckAnswerAllowed
	}
	err := self.audit(ctx, &AuditEntry{
		Kind:     AuditApprovalAnswer,
		Subject:  approvalId,
		ClientId: session.ClientId,
		Detail:   tool + " " + answer,
		Time:     self.now(),
	})
	self.lock.Lock()
	defer self.lock.Unlock()
	approval.answering = false
	if err != nil {
		return "", err
	}
	approval.answered = true
	approval.allowed = allow
	return answer, nil
}

// Whether the action, as it is now, may run under its answer: once, and
// only if unchanged since the answer.
func (self *AgentAcks) Consume(approvalId string, tool string, args []string) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	approval, ok := self.approvals[approvalId]
	if !ok || !approval.answered || !approval.allowed || approval.used {
		return ErrNoApproval
	}
	if approval.actionDigest != actionDigest(tool, args) {
		return ErrChangedAction
	}
	approval.used = true
	return nil
}
