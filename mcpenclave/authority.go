package mcpenclave

// An agent-only network's authority (§51.6; Q-AG-5, Q-AG-19, Q-AG-20 as
// CO-158 and CO-162 answered them; D-AG-4, D-AG-5).
//
// Born in the MCP enclave: when an agent-only network with no device
// creates its first MCP enclave, the first incarnation is the network's
// first device. It makes Genesis, base 1, the account's device keys, the
// network's config keys and the account's recovery code inside the VM,
// signs Genesis, and binds the keys in its evidence. The recovery code goes
// once to the agent, in the birth's result, over a session that ends in
// the enclave; the plain front never carries it. Only a verifier of the
// code is kept, sealed in the enclave's own state.
//
// While the network has no other device the enclave holds the account's
// authority: it is a config_signer and approval-capable. It is replaced make
// before break (the running incarnation checks its successor's evidence and
// admits it, then stops), never idle-stops, and after a loss or a
// suspension the agent's recovery code readmits the next incarnation at
// once, with no veto window, since no device could veto. With a device, the
// owner decision 127's 72-hour window applies.
//
// When a person attaches, their device verifies the enclave's evidence
// first (R-ENC-6); a forged one leaves the network agent-only. Then the
// person's device is a config_signer, the enclave is re-admitted as an
// agents' enclave with none of the account's authority (R-ENC-11), the
// keeper and the 72-hour window apply, and the person is shown every
// disclosure the agent acknowledged and every approval it gave, to
// acknowledge again. The person may remove the agent's Owner role; the
// agent may never remove the person's.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"sync"
	"time"
)

// The recovery window with a device to veto (owner decision 127).
const RecoveryVetoWindow = 72 * time.Hour

// What a birth makes inside the VM. The implementation is the enclave
// bootstrap's (DESIGN §5.9; DESIGN-COMPUTE §11.4): Genesis, base 1, the
// account's device keys, the network's config keys and the recovery code,
// all bound in the incarnation's evidence.
type Genesis interface {
	Make(ctx context.Context, incarnation string) (*Birth, error)
}

// A birth's result. RecoveryCode is returned to the agent once and never
// kept: only its digest is.
type Birth struct {
	RecoveryCode string
	// the key ids the evidence binds
	BoundKeys []string
}

// Checks an incarnation's evidence against the published measurement, as a
// verifying device or a keeper does; on Cathedral as offered, the room's
// host key and TLS key against the policy's pins (§51.7).
type EvidenceChecker interface {
	Check(ctx context.Context, incarnation string) error
}

// Records an entry in the network's audit.
type Audit interface {
	Append(ctx context.Context, entry *AuditEntry) error
	Entries(ctx context.Context, kind string) ([]*AuditEntry, error)
}

// One audit entry of the agent's own acts.
type AuditEntry struct {
	Kind string
	// the disclosure or approval
	Subject string
	Version int
	// the agent key's client
	ClientId string
	Detail   string
	Time     time.Time
}

// The audit kinds this package writes.
const (
	AuditDisclosureAck  = "disclosure_ack"
	AuditApprovalAnswer = "approval_answer"
	AuditBirth          = "birth"
	AuditRecovery       = "recovery"
	AuditReplacement    = "replacement"
	AuditPersonAttached = "person_attached"
)

var ErrNotAgentOnly = errors.New("only in an agent-only network")
var ErrFronted = errors.New("the plain front reads this session: a birth and a recovery code need a session that ends in the enclave")
var ErrAlreadyBorn = errors.New("the network is already born")
var ErrNotCurrent = errors.New("the incarnation is not the network's admitted one")
var ErrWrongCode = errors.New("the recovery code admits nothing")
var ErrEvidence = errors.New("the evidence does not check")
var ErrPersonRole = errors.New("the agent can't remove a person's role")

// A recovery's outcome.
type Recovery struct {
	Admitted bool
	// with a device that could veto: the end of the window
	VetoUntil time.Time
}

// What a person attaching hands back: what the agent acknowledged and
// answered, to acknowledge again.
type Attachment struct {
	Acknowledged []*AuditEntry
	Answered     []*AuditEntry
}

// An agent-only network's authority, as the enclave holds it. Safe for
// concurrent use.
type Authority struct {
	Genesis  Genesis
	Evidence EvidenceChecker
	Audit    Audit
	Now      func() time.Time

	lock      sync.Mutex
	agentOnly bool
	born      bool
	// the admitted incarnation
	current string
	lost    bool
	// sha256 of the recovery code; the code itself is never kept
	recoveryDigest []byte
	// devices of a person, config_signers once attached
	personDevices []string
	agentIsOwner  bool
}

// An authority for a new agent-only network. now is the daemon's clock
// (DESIGN-COMPUTE §22.4's clock rule).
func NewAgentOnlyAuthority(genesis Genesis, evidence EvidenceChecker, audit Audit, now func() time.Time) *Authority {
	return &Authority{
		Genesis:      genesis,
		Evidence:     evidence,
		Audit:        audit,
		Now:          now,
		agentOnly:    true,
		agentIsOwner: true,
	}
}

func (self *Authority) AgentOnly() bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.agentOnly
}

// The birth, at the enclave's own address. A session the plain front
// relays is refused, and a second birth is.
func (self *Authority) Birth(ctx context.Context, session *Session, incarnation string) (*Birth, error) {
	if session == nil || session.Fronted {
		return nil, ErrFronted
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if !self.agentOnly {
		return nil, ErrNotAgentOnly
	}
	if self.born {
		return nil, ErrAlreadyBorn
	}
	birth, err := self.Genesis.Make(ctx, incarnation)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(birth.RecoveryCode))
	self.recoveryDigest = digest[:]
	self.born = true
	self.current = incarnation
	self.Audit.Append(ctx, &AuditEntry{Kind: AuditBirth, Subject: incarnation, ClientId: session.ClientId, Time: self.Now()})
	return birth, nil
}

// Whether incarnation holds the account's authority: a config_signer and
// approval-capable, only while the network has no other device.
func (self *Authority) HoldsAuthority(incarnation string) bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.agentOnly && self.born && !self.lost && incarnation == self.current
}

// Whether the enclave may stop when idle: never while agent-only, since no
// keeper could wake it; it runs at the smallest shape while credit lasts.
func (self *Authority) MayIdleStop() bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return !self.agentOnly
}

// A planned replacement, make before break: the running incarnation checks
// its successor's evidence and admits it, then stops.
func (self *Authority) Replace(ctx context.Context, running string, successor string) error {
	if err := self.Evidence.Check(ctx, successor); err != nil {
		return ErrEvidence
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if running != self.current || self.lost {
		return ErrNotCurrent
	}
	self.current = successor
	self.Audit.Append(ctx, &AuditEntry{Kind: AuditReplacement, Subject: successor, Time: self.Now()})
	return nil
}

// The provider reported the incarnation lost, or a suspension stopped it.
func (self *Authority) Lost() {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.lost = true
}

// The agent presents its recovery code to the next incarnation over a
// session that ends there. Alone, it is admitted at once; with a device, it
// waits out the veto window.
func (self *Authority) Recover(ctx context.Context, session *Session, incarnation string, code string) (*Recovery, error) {
	if session == nil || session.Fronted {
		return nil, ErrFronted
	}
	if err := self.Evidence.Check(ctx, incarnation); err != nil {
		return nil, ErrEvidence
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	digest := sha256.Sum256([]byte(code))
	if !self.born || subtle.ConstantTimeCompare(digest[:], self.recoveryDigest) != 1 {
		return nil, ErrWrongCode
	}
	if self.agentOnly && len(self.personDevices) == 0 {
		self.current = incarnation
		self.lost = false
		self.Audit.Append(ctx, &AuditEntry{Kind: AuditRecovery, Subject: incarnation, ClientId: session.ClientId, Time: self.Now()})
		return &Recovery{Admitted: true}, nil
	}
	return &Recovery{VetoUntil: self.Now().Add(RecoveryVetoWindow)}, nil
}

// A person joins as an Owner. Their device verifies the enclave's evidence
// first; with good evidence it becomes a config_signer and the network is
// no longer agent-only.
func (self *Authority) PersonAttaches(ctx context.Context, device string, incarnation string) (*Attachment, error) {
	if err := self.Evidence.Check(ctx, incarnation); err != nil {
		return nil, ErrEvidence
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if !self.agentOnly {
		self.personDevices = append(self.personDevices, device)
		return &Attachment{}, nil
	}
	self.agentOnly = false
	self.personDevices = append(self.personDevices, device)
	acknowledged, _ := self.Audit.Entries(ctx, AuditDisclosureAck)
	answered, _ := self.Audit.Entries(ctx, AuditApprovalAnswer)
	self.Audit.Append(ctx, &AuditEntry{Kind: AuditPersonAttached, Subject: device, Time: self.Now()})
	return &Attachment{Acknowledged: acknowledged, Answered: answered}, nil
}

// The config_signers: the enclave while alone, the person's devices after.
func (self *Authority) ConfigSigners() []string {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.agentOnly {
		if self.born && !self.lost {
			return []string{self.current}
		}
		return nil
	}
	return append([]string{}, self.personDevices...)
}

// The person removes the agent's Owner role.
func (self *Authority) PersonRemovesAgentOwner() error {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.agentOnly {
		return ErrNotAgentOnly
	}
	self.agentIsOwner = false
	return nil
}

// The agent can never remove a person's role.
func (self *Authority) AgentRemovesPerson(device string) error {
	return ErrPersonRole
}

func (self *Authority) AgentIsOwner() bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.agentIsOwner
}
