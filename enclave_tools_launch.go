//go:build !ios_extension && !sidecar_http && !js

// A tool may only request the same sealed high-risk review a member
// sees. Only the gate's effect can enter the provisioning client.
package sidecar

import (
	"bytes"
	"context"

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

// A parked call rebuilds its request, but resealing an unchanged
// action would randomize it. Select only this actor's ledger rows.
// Reopen the role outside the inbox lock using the local key.
func (self *EnclaveTools) priorLaunch(ctx context.Context, spec EnclaveLaunchSpec, run *RunFile) ([]*StoredCanonicalAction, error) {
	gate, err := self.core.ApprovalGate()
	if err != nil || gate == nil || gate.inbox == nil {
		return nil, ErrSidecarGateDenied
	}
	inbox := gate.inbox
	if err := inbox.ensureLoaded(); err != nil {
		return nil, err
	}
	var candidates []*StoredApprovalRequest
	inbox.stateLock.Lock()
	for _, indexed := range inbox.approvalIdRequests {
		if indexed.runId != self.run || indexed.agentId != self.agent {
			continue
		}
		request := indexed.request
		a := request.Action.Action
		if a.GetKind() != uint32(SidecarActionEnclaveCreate) || a.GetEnclave().GetRegion() != "" ||
			!bytes.Equal(request.Request.GetRequesterSidecarId(), self.place.sidecarId.Bytes()) {
			continue
		}
		if spec.StartId == (Id{}) && a.GetEnclave().GetIncarnation() != 1 ||
			spec.StartId != (Id{}) && !bytes.Equal(a.GetEnclave().GetEnclaveId(), spec.StartId.Bytes()) {
			continue
		}
		candidates = append(candidates, request)
	}
	inbox.stateLock.Unlock()
	var prior []*StoredCanonicalAction
	for _, r := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		status, err := inbox.Status(r.ApprovalId())
		if err != nil || status == nil {
			return nil, ErrSidecarGateDenied
		}
		if status.State == ApprovalStatusExpired || status.State == ApprovalStatusSpent {
			continue
		}
		detail, err := self.core.OpenActionDetail5(r.Action)
		if err != nil || detail == nil {
			return nil, ErrSidecarGateDenied
		}
		if detail.Name != spec.Name {
			continue
		}
		uses, named := r.Uses()
		if !named || uses != 1 || r.Action.Action.GetScope() || r.Request.GetTainted() != run.Tainted ||
			status.UsedCount != 0 || status.State != ApprovalStatusPending && status.State != ApprovalStatusApproved ||
			!proto.Equal(detail, &protocol.CanonicalActionDetail5{Name: spec.Name, Role: approvalComputeDetailRoleAgents}) {
			return nil, ErrSidecarGateDenied
		}
		if len(prior) > 0 && !bytes.Equal(prior[0].Action.GetEnclave().GetEnclaveId(), r.Action.Action.GetEnclave().GetEnclaveId()) {
			return nil, ErrEnclaveLaunchChanged
		}
		prior = append(prior, r.Action)
	}
	return prior, nil
}

// A stopped agent enclave also uses kind 19, even at unchanged price
// and shape. There is no call to an unattended restart here.
func (self *EnclaveLauncher) toolLaunch(ctx context.Context, spec EnclaveLaunchSpec, prior []*StoredCanonicalAction) (*HarnessAuthorizeRequest, error) {
	if self == nil || self.seal == nil || spec.Store || spec.Role != "" && spec.Role != "agents" {
		return nil, ErrSidecarGateDenied
	}
	id := spec.StartId
	if len(prior) != 0 {
		previous, err := IdFromBytes(prior[0].Action.GetEnclave().GetEnclaveId())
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
		return nil, &DisclosureRequiredError{Id: "enclave:" + review.Provider, Version: review.DisclosureVersion, Scope: ComputeDisclosureScopePerson}
	}
	clear, detail, err := review.actionFields()
	if err != nil {
		return nil, err
	}
	var stored *StoredCanonicalAction
	for _, candidate := range prior {
		before, err := canonicalActionClearBytes(candidate.Action)
		if err != nil {
			return nil, err
		}
		now, err := canonicalActionClearBytes(clear)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(before, now) {
			if stored != nil {
				return nil, ErrEnclaveLaunchChanged
			}
			stored = candidate
		}
	}
	if stored == nil {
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
	prior, err := self.priorLaunch(ctx, spec, file)
	if err != nil {
		return nil, err
	}
	request, err := launch.toolLaunch(ctx, spec, prior)
	if err != nil {
		return nil, err
	}
	if self.current(ctx) == nil || read != nil && !self.sameTarget(ctx, read, version) {
		return nil, ErrSidecarGateDenied
	}
	request.Effect = &enclaveToolEffect{tools: self, launch: launch, read: read, disclosure: version, effect: request.Effect}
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
