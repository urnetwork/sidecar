// §5.4's outward-action gate (CORE-M3-01, D-CORE-11, R-CORE-14, I-8, I-9, FI-7): every outward method, MCP's,
// control mode's, the CLI's, local SMTP submission's and the sdk remote backend's, calls Sidecar.Authorize, one entry
// point, before its effect. Authorize holds the action to its shape and hands it to the installed SidecarGate, §16's
// ledger and spend check (MCP's track), which passes it under an active approved grant (§8) or a §16.6 decision whose
// spend check passes, the use reserved durably before the effect (D-MCP-11), or writes an ApprovalRequest and answers
// *ApprovalPendingError, which Authorize announces as approval_pending.
//
// Fail closed: every host whose config follower stands hosts §16's gate by one path (SidecarConfigFollower's
// HostApprovals, approval_host.go), ur daemon and an app's own core alike (owner decision 1423). A host that follows its
// config and hosts none may supply it privately to one native SDK mail call (QD-2025). The network's mail enclave hosts
// none either: its own gate passes its receiver's listen alone (enclave_indexer_listen_gate.go). Without any, before the
// follower stands and after it closed, sidecarGateDeny refuses every action. A refusal is logged by its kind and its
// reason (approval_refusal.go), never by what it was to do.
// A kind whose network policy the device reads itself
// (sidecarGatePolicyKinds: kind 28 under the compute block's programs.share, DESIGN-COMPUTE §29.12) is held to it
// before any gate sees it, and refused on a leg that registered no reading of it.
// The run binding (RunId, AgentId) and the decision pass through unchanged, so §16's gate judges a tainted run's
// fresh decision and the requests rule's harness evidence (TS1, owner decision 142); a server-visible action carries
// the decision on to §8.10's gate in its effect. sidecarGateKinds is §5.4's whole list, held equal to record.proto's
// SidecarActionKind by a test, so a kind added there with no row here fails rather than reaching no gate.
//
// On every leg: root Id, no connect type. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No gate has been installed, so every outward action is refused (I-8).
	ErrSidecarGateDenied = errors.New("no outward-action gate is installed, so every outward action is refused")
	// ErrSidecarGateDenied where that is the whole reason: other refusals answer it too.
	errSidecarGateAbsent = fmt.Errorf("%w", ErrSidecarGateDenied)
	// The action is not one Authorize takes: no kind, a kind §5.4 does not list, no canonical bytes, or no risk.
	ErrSidecarActionInvalid = errors.New("the outward action is malformed")
	// The network's policy, as this device reads it, refuses the action's kind before any gate: it is off, unread, or
	// not read on this leg at all. The policy's own error is wrapped beside it.
	ErrSidecarActionPolicy = errors.New("the network's policy refuses this outward action on this device")
)

// The kinds whose network policy the device reads before its gate (DESIGN-COMPUTE §29.12): kind 28, under the compute
// block's programs.share. A kind here with no reading registered on this leg is refused, never passed.
var sidecarGatePolicyKinds = []SidecarActionKind{SidecarActionProgramShare}

// The device's reading of each such kind's policy, nil to pass, registered from its owner's file during the package's
// init (registerSidecarGatePolicy) on the legs that read the policy, so read without a lock after it.
var sidecarGatePolicies = map[SidecarActionKind]func(sidecar *Sidecar) error{}

// Registers policy as kind's reading. A kind sidecarGatePolicyKinds does not name, or one registered twice, is a build
// error, which panics as registerAuthFeature does.
func registerSidecarGatePolicy(kind SidecarActionKind, policy func(sidecar *Sidecar) error) {
	if policy == nil || !slices.Contains(sidecarGatePolicyKinds, kind) || sidecarGatePolicies[kind] != nil {
		panic(fmt.Sprintf("the gate's policy of kind %d is not one to register", kind))
	}
	sidecarGatePolicies[kind] = policy
}

// Nil where kind's network policy, if the device reads one for it, lets the action go on to the gate.
func (self *Sidecar) authorizePolicy(kind SidecarActionKind) error {
	if !slices.Contains(sidecarGatePolicyKinds, kind) {
		return nil
	}
	policy := sidecarGatePolicies[kind]
	if policy == nil {
		return fmt.Errorf("%w: kind %d's policy is not read on this leg", ErrSidecarActionPolicy, kind)
	}
	if err := policy(self); err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarActionPolicy, err)
	}
	return nil
}

// §16's ledger and spend check behind Authorize, which MCP's track installs. Safe for concurrent use.
type SidecarGate interface {
	// Passes action under an active approved grant or decision, a §16.6 ApprovalDecision whose spend check passes,
	// reserving the use before it answers nil; else writes an ApprovalRequest and answers *ApprovalPendingError, or
	// refuses with another error. decision may be nil.
	Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
}

// The gate until one is installed: refuses every action, never an implied allow.
type sidecarGateDeny struct{}

// Refuses.
func (self sidecarGateDeny) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return errSidecarGateAbsent
}

// §5.4's whole list of outward actions, in SidecarActionKind's order, DESIGN-COMPUTE.md §16.3's 19 to 29 appended: a
// kind Authorize takes is one here. Its length is the list's, so a kind appended to SidecarActionKind needs its row,
// which TestEveryKindReachesGate holds against record.proto's enum. A kind here reaches the installed gate, which
// refuses one with no kind row or no effect lookup (record_action_kinds.go, record_effect.go).
var sidecarGateKinds = [...]SidecarActionKind{
	SidecarActionPublish,
	SidecarActionListen,
	SidecarActionForward,
	SidecarActionExpose,
	SidecarActionEgressChange,
	SidecarActionInvite,
	SidecarActionShare,
	SidecarActionAliasCreate,
	SidecarActionAliasDelete,
	SidecarActionAgentConfigWrite,
	SidecarActionAgentConfigDelete,
	SidecarActionDnsSet,
	SidecarActionDnsDelete,
	SidecarActionMail,
	SidecarActionAccessRequest,
	SidecarActionPayment,
	SidecarActionRestore,
	SidecarActionMailTlsUnauthenticated,
	SidecarActionEnclaveCreate,
	SidecarActionEnclaveEgressDirect,
	SidecarActionComputeBudgetRaise,
	SidecarActionEnclaveDelete,
	SidecarActionFetchUnlistedUrl,
	SidecarActionTaintedSend,
	SidecarActionCalendarWrite,
	SidecarActionServiceWrite,
	SidecarActionSupportSend,
	SidecarActionProgramShare,
	SidecarActionProgramSchedule,
	SidecarActionMailUnsubscribe,
	SidecarActionDeliveryReview,
	SidecarActionThreadsFinish,
	SidecarActionGitRepositoryUse,
	SidecarActionGitPush,
	SidecarActionAssistantUse,
	SidecarActionGivenFolderChange,
	SidecarActionRepositoryCreate,
}

// A refusal's reason for the log, set on every leg with a gate to refuse (approval_refusal.go), and read after init.
var sidecarRefusalIdOf = func(err error) string { return "refused" }

// Whether kind is one of §5.4's.
func sidecarGateKindKnown(kind SidecarActionKind) bool {
	for _, known := range sidecarGateKinds {
		if known == kind {
			return true
		}
	}
	return false
}

// The installed gate, under its own lock.
type sidecarGates struct {
	stateLock sync.Mutex
	gate      SidecarGate
}

// An outward action from what the daemon built: action, a CanonicalAction held to its kind's row and stored
// (NewCanonicalAction), never an agent's words; its risk the largest of the policy's, the daemon classifier's and what
// the agent asked, so an agent may only raise it (CanonicalActionRisk); and the run binding a decision binds.
func NewSidecarAction(action *StoredCanonicalAction, policyRisk SidecarRisk, agentAskedRisk SidecarRisk, runId *Id, agentId *Id) (*SidecarAction, error) {
	if action == nil || action.Action == nil || len(action.Bytes) == 0 {
		return nil, ErrSidecarActionInvalid
	}
	kind := SidecarActionKind(action.Action.GetKind())
	if !sidecarGateKindKnown(kind) {
		return nil, fmt.Errorf("%w: kind %d", ErrSidecarActionInvalid, kind)
	}
	sidecarAction := &SidecarAction{
		Kind:      kind,
		Canonical: append([]byte{}, action.Bytes...),
		Risk:      CanonicalActionRisk(action, policyRisk, agentAskedRisk),
	}
	if runId != nil {
		id := *runId
		sidecarAction.RunId = &id
	}
	if agentId != nil {
		id := *agentId
		sidecarAction.AgentId = &id
	}
	return sidecarAction, nil
}

// SHA-256 of the canonical bytes as stored: the payload_sha256 a decision and its use bind (§16.8).
func (self *SidecarAction) PayloadSha256() [sha256.Size]byte {
	return sha256.Sum256(self.Canonical)
}

// Installs gate behind Authorize, replacing any before; the answer removes it, if it is still the installed one, and
// Authorize refuses every action again. nil refuses every action.
func (self *Sidecar) InstallGate(gate SidecarGate) func() {
	return self.installGate(gate, false)
}

// Returns a removal function for this gate, or nil if onlyIfAbsent kept the current gate in place.
func (self *Sidecar) installGate(gate SidecarGate, onlyIfAbsent bool) func() {
	self.gates.stateLock.Lock()
	if onlyIfAbsent && self.gates.gate != nil {
		self.gates.stateLock.Unlock()
		return nil
	}
	self.gates.gate = gate
	self.gates.stateLock.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.gates.stateLock.Lock()
			defer self.gates.stateLock.Unlock()
			if self.gates.gate == gate {
				self.gates.gate = nil
			}
		})
	}
}

// The gate Authorize runs: the installed one, else sidecarGateDeny.
func (self *Sidecar) gate() SidecarGate {
	self.gates.stateLock.Lock()
	defer self.gates.stateLock.Unlock()
	if self.gates.gate == nil {
		return sidecarGateDeny{}
	}
	return self.gates.gate
}

// The single native SDK call carrying a private mail gate when the host has no installed gate (QD-2025).
// Neither the gate nor this key is published. The action pointer and once guard reject copies and replay.
type sidecarMailGate struct {
	owner  *Sidecar
	action *SidecarAction
	gate   SidecarGate
	once   sync.Once
}

// Only the original send, personal address or unsubscribe call has a value under this key.
type sidecarMailGateKey struct{}

// Returns the installed gate, or the one this exact native action provided. A host gate that arrived after
// the call was prepared invalidates the private route. Other calls keep the normal refusal.
func (self *Sidecar) actionGate(ctx context.Context, action *SidecarAction, decision *bridge.Signed) SidecarGate {
	scoped, _ := ctx.Value(sidecarMailGateKey{}).(*sidecarMailGate)
	if scoped == nil {
		return self.gate()
	}
	self.gates.stateLock.Lock()
	defer self.gates.stateLock.Unlock()
	if self.gates.gate != nil || scoped.owner != self || decision != nil || scoped.action != action ||
		!approvalCompletionKind(action.Kind) || ctx.Err() != nil {
		return sidecarGateDeny{}
	}
	var selected SidecarGate = sidecarGateDeny{}
	scoped.once.Do(func() { selected = scoped.gate })
	return selected
}

// §5.4's gate, the one entry point every outward method calls before its effect (D-CORE-11): nil when the installed
// gate passed action under an approved grant or a decision, the use reserved; *ApprovalPendingError while it waits for
// a person, approval_pending raised with its id; any other error refuses. A malformed action, and one its kind's
// network policy refuses on this device (ErrSidecarActionPolicy), is refused before any gate sees it. Without an
// installed gate or the exact native mail call's own gate, every action is refused (I-8). decision may be nil; the run binding passes through unchanged.
func (self *Sidecar) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if action == nil || !sidecarGateKindKnown(action.Kind) || len(action.Canonical) == 0 ||
		(action.Risk != SidecarRiskNormal && action.Risk != SidecarRiskHigh) {
		return ErrSidecarActionInvalid
	}
	if err := self.authorizePolicy(action.Kind); err != nil {
		self.tellAuthorized(action.Kind, err)
		return err
	}
	testHookBarrier("sidecar.authorize.before", fmt.Sprint(int(action.Kind)))
	err := self.actionGate(ctx, action, decision).Authorize(ctx, action, decision)
	testHookBarrier("sidecar.authorize.after", fmt.Sprint(int(action.Kind)))
	self.tellAuthorized(action.Kind, err)
	return err
}

// Announces a request that waits, and logs a refusal by its kind and reason alone.
func (self *Sidecar) tellAuthorized(kind SidecarActionKind, err error) {
	pending := &ApprovalPendingError{}
	switch {
	case err == nil:
	case errors.As(err, &pending):
		if pending.Shared {
			// announced as it was filed
			return
		}
		approvalId := pending.ApprovalId
		self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, ApprovalId: &approvalId})
	default:
		if refusal := sidecarRefusalIdOf(err); refusal != "" {
			loggerOrDefault(self.log).Infof("[approval]an action of kind %d was refused: %s", kind, refusal)
		}
	}
}
