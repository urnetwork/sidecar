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
// the enclave; the plain front never carries it. Only the recovery binding's
// key hash is kept (sidecar.RecoveryKeys.KeySha256), which the Genesis binds
// as the account's recovery key: a presented code is checked by deriving its
// keys, never by keeping the code or a digest of its text.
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
	cryptorand "crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The authority's tunables.
type AuthoritySettings struct {
	// The recovery window with a device to veto: owner decision 127's 72 hours.
	RecoveryVetoWindow time.Duration
}

// The authority's defaults, the only place one is set.
func DefaultAuthoritySettings() *AuthoritySettings {
	return &AuthoritySettings{
		RecoveryVetoWindow: 72 * time.Hour,
	}
}

// What a birth makes inside the VM. The implementation is the enclave
// bootstrap's (DESIGN §5.9; DESIGN-COMPUTE §11.4): Genesis, base 1, the
// account's device keys, the network's config keys and the recovery code,
// all bound in the incarnation's evidence.
type Genesis interface {
	Make(ctx context.Context, incarnation string) (*Birth, error)
}

// A birth's result. RecoveryCode is returned to the agent once and never
// kept: only the recovery binding's key hash is.
type Birth struct {
	RecoveryCode string
	// SHA-256 of the recovery signing key the Genesis binds (RecoveryKeys.KeySha256)
	RecoveryKeySha256 []byte
	// A_0, the network's Genesis chain value, which every device trusts
	GenesisSha256 []byte
	// the key ids the evidence binds
	BoundKeys []string
}

// The birth's Genesis on the root's own parts (DESIGN §5.9, §7.9; DESIGN-MCP.md §51.6): the account's recovery code
// drawn inside the VM (sidecar.NewRecoveryCode), its keys handed to the network's bootstrap, which this incarnation,
// the network's first device, runs as ur daemon's first device does (sidecar.BootstrapNetwork through the daemon's
// first config draft) and which binds the recovery key in the Genesis. Nothing of the code outlives Make but the
// words it returns once.
type RootGenesis struct {
	// The code's entropy; nil is crypto/rand's.
	Random io.Reader
	// The network's bootstrap as this incarnation's daemon runs it, binding recovery's key: it answers the result of
	// sidecar.BootstrapNetwork, which must be this device's own Genesis.
	Bootstrap func(ctx context.Context, incarnation string, recovery *sidecar.RecoveryKeys) (*sidecar.ConfigBootstrapResult, error)
}

var ErrGenesisLost = errors.New("another device's Genesis won: the network was not born in this enclave")

func (self *RootGenesis) Make(ctx context.Context, incarnation string) (*Birth, error) {
	if self.Bootstrap == nil {
		return nil, errors.New("no network bootstrap")
	}
	random := self.Random
	if random == nil {
		random = cryptorand.Reader
	}
	code, err := sidecar.NewRecoveryCode(random)
	if err != nil {
		return nil, err
	}
	defer code.Erase()
	words, err := code.Words()
	if err != nil {
		return nil, err
	}
	keys, err := code.Keys()
	if err != nil {
		return nil, err
	}
	defer keys.Erase()
	result, err := self.Bootstrap(ctx, incarnation, keys)
	if err != nil {
		return nil, err
	}
	if result == nil || !result.Won {
		return nil, ErrGenesisLost
	}
	return &Birth{
		RecoveryCode:      strings.Join(words, " "),
		RecoveryKeySha256: keys.KeySha256(),
		GenesisSha256:     result.GenesisChain[:],
		BoundKeys:         []string{"genesis", "device", "config", "recovery", "tls:mcp"},
	}, nil
}

// The recovery binding's key hash a code derives (sidecar.ParseRecoveryCode), or an error for a code that is none.
func recoveryKeySha256Of(code string) ([]byte, error) {
	parsed, err := sidecar.ParseRecoveryCode(code)
	if err != nil {
		return nil, err
	}
	defer parsed.Erase()
	keys, err := parsed.Keys()
	if err != nil {
		return nil, err
	}
	defer keys.Erase()
	return keys.KeySha256(), nil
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
	// Nil takes DefaultAuthoritySettings.
	Settings *AuthoritySettings

	stateLock sync.Mutex
	agentOnly bool
	born      bool
	// a Genesis is being made, outside the lock
	birthing bool
	// the admitted incarnation
	current string
	lost    bool
	// the recovery binding's key hash; the code itself is never kept
	recoveryKeySha256 []byte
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.agentOnly
}

// The birth, at the enclave's own address. A session the plain front
// relays is refused, and a second birth is. An error beside a birth is its
// audit entry's alone: the network is born, and the code is shown only here.
func (self *Authority) Birth(ctx context.Context, session *Session, incarnation string) (*Birth, error) {
	if session == nil || session.Fronted {
		return nil, ErrFronted
	}
	// one birth at a time, and the Genesis made with no lock held
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case !self.agentOnly:
			return ErrNotAgentOnly
		case self.born || self.birthing:
			return ErrAlreadyBorn
		}
		self.birthing = true
		return nil
	}()
	if err != nil {
		return nil, err
	}
	birth, err := self.Genesis.Make(ctx, incarnation)
	if err == nil && (len(birth.RecoveryKeySha256) == 0 || birth.RecoveryCode == "") {
		err = errors.New("a birth binds a recovery key")
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.birthing = false
		if err == nil {
			self.recoveryKeySha256 = append([]byte{}, birth.RecoveryKeySha256...)
			self.born = true
			self.current = incarnation
		}
	}()
	if err != nil {
		return nil, err
	}
	return birth, self.Audit.Append(ctx, &AuditEntry{Kind: AuditBirth, Subject: incarnation, ClientId: session.ClientId, Time: self.Now()})
}

// Whether incarnation holds the account's authority: a config_signer and
// approval-capable, only while the network has no other device.
func (self *Authority) HoldsAuthority(incarnation string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.agentOnly && self.born && !self.lost && incarnation == self.current
}

// Whether the enclave may stop when idle: never while agent-only, since no
// keeper could wake it; it runs at the smallest shape while credit lasts.
func (self *Authority) MayIdleStop() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.agentOnly
}

// A planned replacement, make before break: the running incarnation checks
// its successor's evidence and admits it, then stops.
func (self *Authority) Replace(ctx context.Context, running string, successor string) error {
	if err := self.Evidence.Check(ctx, successor); err != nil {
		return ErrEvidence
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if running != self.current || self.lost {
		return ErrNotCurrent
	}
	if err := self.Audit.Append(ctx, &AuditEntry{Kind: AuditReplacement, Subject: successor, Time: self.Now()}); err != nil {
		return err
	}
	self.current = successor
	return nil
}

// The provider reported the incarnation lost, or a suspension stopped it.
func (self *Authority) Lost() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lost = true
}

// The agent presents its recovery code to the next incarnation over a
// session that ends there. Alone, it is admitted at once; with a device, it
// waits out the veto window. An error beside a recovery is its audit entry's
// alone: the incarnation is admitted.
func (self *Authority) Recover(ctx context.Context, session *Session, incarnation string, code string) (*Recovery, error) {
	if session == nil || session.Fronted {
		return nil, ErrFronted
	}
	if err := self.Evidence.Check(ctx, incarnation); err != nil {
		return nil, ErrEvidence
	}
	// derived outside the lock: a code's keys are a KDF away
	presented, err := recoveryKeySha256Of(code)
	if err != nil {
		return nil, ErrWrongCode
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.born || subtle.ConstantTimeCompare(presented, self.recoveryKeySha256) != 1 {
		return nil, ErrWrongCode
	}
	if self.agentOnly && len(self.personDevices) == 0 {
		self.current = incarnation
		self.lost = false
		return &Recovery{Admitted: true}, self.Audit.Append(ctx, &AuditEntry{Kind: AuditRecovery, Subject: incarnation, ClientId: session.ClientId, Time: self.Now()})
	}
	settings := self.Settings
	if settings == nil {
		settings = DefaultAuthoritySettings()
	}
	return &Recovery{VetoUntil: self.Now().Add(settings.RecoveryVetoWindow)}, nil
}

// A person joins as an Owner. Their device verifies the enclave's evidence
// first; with good evidence it becomes a config_signer and the network is
// no longer agent-only. What the agent acknowledged and answered is handed
// back only here, so an audit that can't be read or written attaches no one,
// and the device tries again.
func (self *Authority) PersonAttaches(ctx context.Context, device string, incarnation string) (*Attachment, error) {
	if err := self.Evidence.Check(ctx, incarnation); err != nil {
		return nil, ErrEvidence
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.agentOnly {
		self.personDevices = append(self.personDevices, device)
		return &Attachment{}, nil
	}
	acknowledged, err := self.Audit.Entries(ctx, AuditDisclosureAck)
	if err != nil {
		return nil, err
	}
	answered, err := self.Audit.Entries(ctx, AuditApprovalAnswer)
	if err != nil {
		return nil, err
	}
	if err := self.Audit.Append(ctx, &AuditEntry{Kind: AuditPersonAttached, Subject: device, Time: self.Now()}); err != nil {
		return nil, err
	}
	self.agentOnly = false
	self.personDevices = append(self.personDevices, device)
	return &Attachment{Acknowledged: acknowledged, Answered: answered}, nil
}

// The config_signers: the enclave while alone, the person's devices after.
func (self *Authority) ConfigSigners() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.agentIsOwner
}
