//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A tool may only request the same sealed high-risk review a member
// sees. Only the gate's effect can enter the provisioning client.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// No role, keeper, administrative mode, origin or launch authority.
type EnclaveToolCreate struct {
	Name         string `json:"name"`
	Shape        string `json:"shape"`
	Provider     string `json:"provider,omitempty"`
	Egress       string `json:"egress,omitempty"`
	ReserveMonth *bool  `json:"reserve_month,omitempty"`
}

// Distinguish a proposed create from a restart of existing settings.
func (in EnclaveToolCreate) spec() EnclaveLaunchSpec {
	spec := EnclaveLaunchSpec{Name: in.Name, Shape: in.Shape, Provider: in.Provider, Egress: in.Egress, Role: "agents"}
	if in.ReserveMonth != nil {
		choice := *in.ReserveMonth
		spec.ReserveMonth = &choice
	}
	return spec
}

// A stopped agent enclave also uses kind 19, even at unchanged price
// and shape. There is no call to an unattended restart here.
func (self *EnclaveLauncher) toolLaunch(ctx context.Context, spec EnclaveLaunchSpec, prior *StoredCanonicalAction) (*HarnessAuthorizeRequest, error) {
	if self == nil || self.seal == nil || spec.Store || spec.Role != "" && spec.Role != "agents" {
		return nil, ErrSidecarGateDenied
	}
	id := spec.StartId
	if prior != nil {
		previous, err := IdFromBytes(prior.Action.GetEnclave().GetEnclaveId())
		if err != nil || previous == (Id{}) || id != (Id{}) && id != previous {
			return nil, ErrEnclaveLaunchChanged
		}
		id = previous
	}
	if id == (Id{}) {
		id = NewEnclaveId()
	}
	review, err := self.plan(ctx, spec, id)
	if err != nil {
		return nil, err
	}
	if review.Role != "agents" || review.Store {
		return nil, ErrSidecarGateDenied
	}
	if review.NeedsDisclosure {
		// a policy from before the tiers' page: with it the plan was refused already
		return nil, &DisclosureRequiredError{Id: "enclave:" + review.Provider, Version: review.DisclosureVersion, Scope: ComputeDisclosureScopePerson}
	}
	clear, detail, err := review.actionFields()
	if err != nil {
		return nil, err
	}
	stored := prior
	if stored != nil {
		before, err := canonicalActionClearBytes(stored.Action)
		if err != nil {
			return nil, err
		}
		now, err := canonicalActionClearBytes(clear)
		if err != nil || !bytes.Equal(before, now) {
			return nil, ErrEnclaveLaunchChanged
		}
	} else {
		stored, err = self.seal(ctx, clear, detail)
		if err != nil {
			return nil, err
		}
	}
	if stored == nil || stored.Action.GetScope() {
		return nil, ErrSidecarGateDenied
	}
	effect := &enclaveLaunchEffect{launch: self, spec: spec, review: *review, canonical: bytes.Clone(stored.Bytes)}
	return &HarnessAuthorizeRequest{Kind: SidecarActionEnclaveCreate, Action: stored, Uses: 1, PolicyRisk: SidecarRiskHigh,
		AgentAskedRisk: SidecarRiskNormal, Effect: effect}, nil
}

// Recheck the source and selected room before dispatching the effect.
// The underlying device gate also checks its canonical action and key.
type enclaveToolEffect struct {
	tools      *EnclaveTools
	launch     *EnclaveLauncher
	read       *EnclaveSettingsRead
	disclosure uint32
	effect     SidecarEffect
}

// Only the current originating device may spend this decision.
func (self *enclaveToolEffect) Run(ctx context.Context, key []byte) ([]byte, error) {
	if self.tools.current(ctx) == nil {
		return nil, ErrSidecarEffectNotDone
	}
	installed, err := self.tools.core.EnclaveLauncher()
	if err != nil || installed != self.launch {
		return nil, ErrSidecarEffectNotDone
	}
	if self.read != nil && !self.tools.sameTarget(ctx, self.read, self.disclosure) {
		return nil, ErrSidecarEffectNotDone
	}
	return self.effect.Run(ctx, key)
}

// A create cannot name an existing target or choose a privileged role.
func (self *EnclaveTools) Create(ctx context.Context, in EnclaveToolCreate) (*HarnessAuthorizeRequest, error) {
	return self.prepareLaunch(ctx, in.spec(), nil, 0)
}

// No changes to provider, machine, keeper or monthly terms through a
// start. The review and spend both use the verified stopped boot.
func (self *EnclaveTools) Start(ctx context.Context, name string) (*HarnessAuthorizeRequest, error) {
	if self.current(ctx) == nil {
		return nil, ErrSidecarGateDenied
	}
	// an import's enclave has an opaque name, so a run asks for it by the import's (§43.7); its person's yes is the same
	name = self.core.typedEnclaveName(ctx, name)
	read, v, err := self.named(ctx, name)
	if err != nil {
		return nil, err
	}
	return self.prepareLaunch(ctx, EnclaveLaunchSpec{Name: name, StartId: read.EnclaveId}, read, v)
}

// The same current requester and grant must survive preflight.
func (self *EnclaveTools) prepareLaunch(ctx context.Context, spec EnclaveLaunchSpec, read *EnclaveSettingsRead, version uint32) (*HarnessAuthorizeRequest, error) {
	file := self.current(ctx)
	if file == nil || self.agent == (Id{}) || !enclaveLaunchWord(spec.Name) {
		return nil, ErrSidecarGateDenied
	}
	launch, err := self.core.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	gate, err := self.core.ApprovalGate()
	if err != nil || gate == nil || gate.inbox == nil {
		return nil, ErrSidecarGateDenied
	}
	var prior *StoredCanonicalAction
	var pin *enclaveToolInvocation
	if self.pending != nil {
		pin = self.pending.launch
		if pin == nil || !pin.lock.TryLock() {
			return nil, ErrApprovalRefused
		}
		defer pin.lock.Unlock()
		if pin.id == (Id{}) || !pin.matches(ctx, self, launch, gate, file, spec, read, version) {
			return nil, ErrApprovalRefused
		}
		prior, err = ParseStoredCanonicalAction(bytes.Clone(pin.canonical))
		if err != nil {
			return nil, err
		}
	}
	request, err := launch.toolLaunch(ctx, spec, prior)
	if err != nil {
		return nil, err
	}
	effect := request.Effect.(*enclaveLaunchEffect)
	if pin == nil {
		pin = &enclaveToolInvocation{
			canonical: bytes.Clone(request.Action.Bytes), gate: gate, launch: launch, scope: self.scope,
			run: self.run, agent: self.agent, vault: self.place.vaultId, tainted: file.Tainted, reasons: slices.Clone(file.TaintReasons),
			proposal: self.proposal, spec: spec, review: effect.review, disclosure: version,
		}
		if read != nil {
			pin.writer, pin.version = read.WriterSidecarId, read.Version
		}
		self.pending = &EnclaveToolPending{launch: pin}
	}
	if !pin.matches(ctx, self, launch, gate, self.current(ctx), spec, read, version) || pin.review != effect.review ||
		read != nil && !self.sameTarget(ctx, read, version) {
		return nil, ErrEnclaveLaunchChanged
	}
	request.Summary = pin.proposal
	request.Effect = &enclaveToolLaunchEffect{enclaveToolEffect: &enclaveToolEffect{tools: self, launch: launch, read: read, disclosure: version, effect: effect}, pin: pin}
	return request, nil
}

// Removal uses only kind 22 and the exact subject of the stored
// incarnation. No human confirmation, role or decision is invented.
func (self *EnclaveTools) Delete(ctx context.Context, name string) (*HarnessAuthorizeRequest, error) {
	read, v, err := self.named(ctx, name)
	if err != nil {
		return nil, err
	}
	launch, err := self.core.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	lifecycle := launch.lifecycle
	if !lifecycle.removalAvailable() || lifecycle.Keeper == nil || self.agent == (Id{}) {
		return nil, ErrSidecarGateDenied
	}
	card, err := lifecycle.Keeper.Card(ctx, read.EnclaveId)
	if err != nil || card == nil || !card.CanRemove || card.Indexer {
		return nil, ErrSidecarGateDenied
	}
	stored, err := enclaveRemovalPlan(read.File, self.store.settings)
	if err != nil {
		return nil, err
	}
	target, err := enclaveRemovalTarget(stored.Bytes)
	if err != nil || card.Target != target || !self.sameTarget(ctx, read, v) {
		return nil, ErrEnclaveSettingsConflict
	}
	effect := &enclaveRemovalEffect{lifecycle: lifecycle, canonical: bytes.Clone(stored.Bytes), target: target}
	return &HarnessAuthorizeRequest{Kind: SidecarActionEnclaveDelete, Action: stored, Uses: 1, PolicyRisk: SidecarRiskHigh, AgentAskedRisk: SidecarRiskNormal,
		Effect: &enclaveToolEffect{tools: self, launch: launch, read: read, disclosure: v, effect: effect}}, nil
}

// Explicit and inferred reserve choices are distinct submissions,
// even if both would quote the same monthly amount.
func sameEnclaveToolSpec(a, b EnclaveLaunchSpec) bool {
	if a.ReserveMonth != nil && b.ReserveMonth != nil {
		if *a.ReserveMonth != *b.ReserveMonth {
			return false
		}
		a.ReserveMonth, b.ReserveMonth = nil, nil
	}
	return a == b
}

// An unchanged request still needs the original active enrollment,
// taint and signed stopped settings, including their exact writer.
func (self *enclaveToolInvocation) matches(ctx context.Context, tools *EnclaveTools, launch *EnclaveLauncher, gate *ApprovalGate, run *RunFile, spec EnclaveLaunchSpec, read *EnclaveSettingsRead, disclosure uint32) bool {
	if self.closed || launch != self.launch || gate != self.gate || run == nil ||
		tools.run != self.run || tools.agent != self.agent || run.RunId != self.run ||
		self.tainted != run.Tainted || !enclaveToolReasons(self.reasons, run.TaintReasons) ||
		tools.place.vaultId != self.vault || self.review.DeviceId != tools.place.sidecarId ||
		self.review.MemberId != tools.place.memberId || self.review.Role != "agents" || self.review.Store ||
		!sameEnclaveToolSpec(self.spec, spec) || !tools.stands(ctx, self.scope) || self.disclosure != disclosure {
		return false
	}
	if spec.StartId == (Id{}) {
		return read == nil && self.version == 0 && self.writer == (Id{})
	}
	return read != nil && read.EnclaveId == spec.StartId && self.review.EnclaveId == spec.StartId &&
		self.writer != (Id{}) && read.WriterSidecarId == self.writer && self.version != 0 && read.Version == self.version && read.vaultId == self.vault
}

// Only the private handle from this wait and its exact id can be
// reattached. An absent handle never starts a replacement request.
func (self *EnclaveTools) ContinueLaunch(id Id, pending *EnclaveToolPending) error {
	if self == nil || self.pending != nil || pending == nil || !pending.matches(id) {
		return ErrApprovalRefused
	}
	self.pending = pending
	return nil
}

// A spent, ambiguous or currently presented handle cannot be borrowed.
func (self *EnclaveToolPending) matches(id Id) bool {
	pin := self.launch
	if pin == nil || id == (Id{}) || !pin.lock.TryLock() {
		return false
	}
	defer pin.lock.Unlock()
	return !pin.closed && len(pin.request) > 0 && pin.id == id
}

// Expose no approval or operation bytes to the MCP adapter.
func (self *EnclaveTools) PendingLaunch(id Id) *EnclaveToolPending {
	if self != nil && self.pending != nil && self.pending.matches(id) {
		return self.pending
	}
	return nil
}

// This private gate restriction is absent on removal and person starts.
type enclaveToolLaunchEffect struct {
	*enclaveToolEffect
	pin *enclaveToolInvocation
}

// An admitted action must still be the exact one reviewed by the
// originating session. Neither the approval id nor the tool id is
// sufficient to select a request.
func (self *enclaveToolLaunchEffect) current(ctx context.Context) bool {
	gate, err := self.tools.core.ApprovalGate()
	if err != nil {
		return false
	}
	launch, err := self.tools.core.EnclaveLauncher()
	return err == nil && self.pin.matches(ctx, self.tools, launch, gate, self.tools.current(ctx), self.pin.spec, self.read, self.disclosure) &&
		(self.read == nil || self.tools.sameTarget(ctx, self.read, self.disclosure))
}

// File one fresh request on the first presentation. Subsequent
// presentations resolve only that request. Reject changed private
// bytes, offers or signed evidence before reserving a use.
func (self *enclaveToolLaunchEffect) withLaunchReview(ctx context.Context, gate *ApprovalGate, action *SidecarAction, stored *StoredCanonicalAction, tainted bool, spend func(Id) error) (err error) {
	pin := self.pin
	if pin == nil || !pin.lock.TryLock() {
		return ErrApprovalRefused
	}
	defer pin.lock.Unlock()
	defer func() {
		var pending *ApprovalPendingError
		if !errors.As(err, &pending) || pin.id == (Id{}) || pending.ApprovalId != pin.id {
			pin.closed = true
		}
	}()
	if pin.closed || pin.gate != gate || pin.tainted != tainted || action.RunId == nil || *action.RunId != pin.run ||
		action.AgentId == nil || *action.AgentId != pin.agent || !bytes.Equal(stored.Bytes, pin.canonical) ||
		!self.current(ctx) {
		return ErrApprovalRefused
	}
	detail, err := self.tools.core.OpenActionDetail5(stored)
	if err != nil || !proto.Equal(detail, &protocol.CanonicalActionDetail5{Name: pin.spec.Name, Role: approvalComputeDetailRoleAgents}) {
		return ErrApprovalRefused
	}
	if err := self.launch.recheck(ctx, pin.spec, pin.review); err != nil {
		return err
	}
	if !self.current(ctx) {
		return ErrApprovalRefused
	}
	return pin.present(ctx, action, stored, func() bool { return self.current(ctx) }, spend)
}

// Caller holds the invocation across presentation and spend. No
// lookup by name or previous tool id can select this ledger row.
func (self *enclaveToolInvocation) present(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, current func() bool, spend func(Id) error) error {
	gate := self.gate
	if self.id == (Id{}) {
		filed, err := gate.router.findOrFile(ctx, action, stored, self.tainted, nil)
		if err != nil {
			return err
		}
		self.id = filed.ApprovalId()
		self.request = bytes.Clone(filed.Bytes)
	}
	state, err := gate.args.Ledger.State(self.id)
	if err != nil || state == nil || !bytes.Equal(self.request, state.Request) {
		return ErrApprovalRefused
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil || !self.requestMatches(request) {
		return ErrApprovalRefused
	}
	status := gate.inbox.statusOf(state, request, gate.args.Clock.Now())
	if status.UsedCount != 0 || status.ApprovalId != self.id {
		return ErrApprovalRefused
	}
	switch status.State {
	case ApprovalStatusPending:
		return &ApprovalPendingError{ApprovalId: self.id}
	case ApprovalStatusApproved:
		if status.Uses != 1 || !current() {
			return ErrApprovalRefused
		}
		return spend(self.id)
	default:
		return ErrApprovalRefused
	}
}

// The stored request binds every original byte and this one actor.
func (self *enclaveToolInvocation) requestMatches(request *StoredApprovalRequest) bool {
	uses, named := request.Uses()
	r := request.Request
	return named && uses == 1 && request.ApprovalId() == self.id && self.id != (Id{}) &&
		!request.Action.Action.GetScope() && bytes.Equal(request.Action.Bytes, self.canonical) &&
		bytes.Equal(request.Bytes, self.request) && r.GetTainted() == self.tainted && r.GetRisk() == uint32(SidecarRiskHigh) &&
		bytes.Equal(r.GetRequesterSidecarId(), self.review.DeviceId.Bytes()) &&
		bytes.Equal(r.GetRunId(), self.run.Bytes()) && bytes.Equal(r.GetAgentId(), self.agent.Bytes())
}

// A change between spend and dispatch cannot reach a provider.
func (self *enclaveToolLaunchEffect) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || self.pin == nil || spend.ApprovalId != self.pin.id || !self.current(ctx) {
		return nil, ErrSidecarEffectNotDone
	}
	return self.enclaveToolEffect.Run(ctx, key)
}
