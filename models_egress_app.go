//go:build !ios_extension && !sidecar_http

// An app's dedicated model exit (§30.8). Compile only the person's selected
// link, never install routes, and discard the authority on a config change.
package sidecar

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A single target on one verified config and client generation. The host
// owns the window until Close. Signing never accepts a different target.
type ModelExitWindow struct {
	ctx        context.Context
	close      func()
	sidecar    *Sidecar
	generation *sidecarEgressGeneration
	compiled   *BridgeCompiled
	link       *bridge.BridgeRuleLink
	subjectId  Id
	targetId   Id
	networkId  Id
}

// Ask only for the chosen sidecar's binding. The app runs no bridge or
// forwarding role here. Config, network and generation must agree throughout.
func (self *Sidecar) OpenModelExit(ctx context.Context, selector string) (*ModelExitWindow, error) {
	id, err := ParseId(strings.TrimPrefix(selector, "sidecar:"))
	if err != nil || id == (Id{}) || selector != "sidecar:"+id.String() || ctx.Err() != nil {
		return nil, ErrServiceEgressUnavailable
	}
	// as the call's route waited for it (modelEgressRoute): what was read since may have taken a while
	state, installed, err := self.settledPolicySnapshot(ctx)
	if err != nil || id == installed.self.Id || !slices.Contains(self.ModelExitIds(ctx), id) {
		return nil, ErrServiceEgressUnavailable
	}
	now := self.clock.Now()
	if _, ok := state.standingSidecar(id, now.UnixMilli()); !ok {
		return nil, ErrServiceEgressUnavailable
	}
	if _, ok := state.standingSidecar(installed.self.Id, now.UnixMilli()); !ok {
		return nil, ErrServiceEgressUnavailable
	}
	if !slices.ContainsFunc(installed.state.ExitRules(installed.self, AclSidecarSubject(id), now), func(rule AclReachRule) bool { return rule.Internet }) {
		return nil, ErrServiceEgressUnavailable
	}
	generation, err := self.egressGeneration()
	if err != nil {
		return nil, ErrServiceEgressUnavailable
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrServiceEgressUnavailable
	}
	client := follower.Client()
	if client == nil || client.State() != state {
		return nil, ErrServiceEgressUnavailable
	}
	windowCtx, cancel := context.WithCancel(ctx)
	stopGeneration := context.AfterFunc(generation.ctx, cancel)
	stopConfig := context.AfterFunc(client.ctx, cancel)
	remove := client.AddEntryCallback(func(*SidecarAuthorityEntry) { cancel() })
	closeWindow := sync.OnceFunc(func() {
		cancel()
		remove()
		stopConfig()
		stopGeneration()
	})
	ready := false
	defer func() {
		if !ready {
			closeWindow()
		}
	}()

	held, head, ok := self.computeConfigHead()
	if !ok || held != state {
		return nil, ErrServiceEgressUnavailable
	}
	view, err := NewBridgeConfigView(state, head, installed.local, follower.RepoKeyAt, nil)
	if err != nil {
		return nil, ErrServiceEgressUnavailable
	}
	bindings := &bridgeBindingSnapshot{}
	if forwarding := state.ForwardingDelegation(id); len(forwarding.GetHostClientId()) == 0 {
		record, err := generation.api.GetIdentity(windowCtx, id, 0)
		if err != nil {
			return nil, ErrServiceEgressUnavailable
		}
		binding, err := VerifyBridgeBinding(record.Binding, state.NetworkId(), id, state.IdentityKey(id))
		if err != nil {
			return nil, ErrServiceEgressUnavailable
		}
		bindings.current = map[Id]*BridgeBinding{id: binding}
	}
	compiled, link, err := compileModelExit(view, installed.self.Id, id, bindings)
	if err != nil {
		return nil, err
	}
	current, policy, err := self.computePolicySnapshot()
	if err != nil || current != state || policy != installed || !slices.Contains(self.ModelExitIds(windowCtx), id) || windowCtx.Err() != nil {
		return nil, ErrServiceEgressUnavailable
	}
	ready = true
	return &ModelExitWindow{ctx: windowCtx, close: closeWindow, sidecar: self, generation: generation, compiled: compiled, link: link, subjectId: installed.self.Id, targetId: id, networkId: state.NetworkId()}, nil
}

// Separate the one-link compile from device routes, services and shares.
// The same signed exit advertisement, standing and reach rules apply.
func compileModelExit(view BridgeConfigView, subjectId, targetId Id, bindings BridgeBindingView) (*BridgeCompiled, *bridge.BridgeRuleLink, error) {
	compiled, err := CompileBridgeState(view, &BridgeCompileLocal{
		SidecarId: subjectId, Bindings: bindings, Sources: []Id{targetId},
		LinkComputeExits: true, ModelExitIds: []Id{targetId}, modelExitOnly: true,
		StorageModeUnverified: true,
	}, nil)
	if err != nil || len(compiled.LinkTargets) != 1 || compiled.LinkTargets[0] != targetId {
		return nil, nil, ErrServiceEgressUnavailable
	}
	rules := &bridge.BridgeRules{}
	if proto.Unmarshal(compiled.State.GetRules(), rules) != nil || len(rules.GetComputeExits()) != 1 {
		return nil, nil, ErrServiceEgressUnavailable
	}
	exit := rules.GetComputeExits()[0]
	if exit.GetExit() != "sidecar:"+targetId.String() || len(exit.GetLinks()) != 1 {
		return nil, nil, ErrServiceEgressUnavailable
	}
	return compiled, exit.GetLinks()[0], nil
}

// A clone of the approved link and its subject. No signing authority
// escapes through the host's copy.
func (self *ModelExitWindow) Link() (*bridge.BridgeRuleLink, Id, Id, Id) {
	return proto.Clone(self.link).(*bridge.BridgeRuleLink), self.networkId, self.subjectId, self.generation.clientId
}

// Ends on a new config entry, a generation change, cancellation or Close.
func (self *ModelExitWindow) Context() context.Context { return self.ctx }

// Release the config subscription even after the generation ended.
func (self *ModelExitWindow) Close() { self.close() }

// The dedicated link checks the returned binding against the pinned key.
func (self *ModelExitWindow) TargetKey(ctx context.Context, sidecarId, clientId connect.Id) ([]byte, error) {
	if self.ctx.Err() != nil || Id(sidecarId) != self.targetId || !bytes.Equal(clientId.Bytes(), self.link.GetTargetClientId()) {
		return nil, ErrBridgeDelegationRefused
	}
	record, err := self.generation.api.GetIdentityByClient(ctx, Id(clientId))
	if err != nil || record.SidecarId != self.targetId || self.ctx.Err() != nil {
		return nil, ErrBridgeDelegationRefused
	}
	return record.Binding, nil
}

// The ordinary delegation check and signer over this window's private compile.
func (self *ModelExitWindow) Sign(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
	windowId, err := IdFromBytes(delegation.GetWindowClientId())
	if err != nil || self.ctx.Err() != nil || ctx.Err() != nil ||
		len(delegation.GetShareId()) != 0 || !bytes.Equal(self.networkId.Bytes(), delegation.GetNetworkId()) ||
		!bytes.Equal(self.subjectId.Bytes(), delegation.GetSubjectSidecarId()) || !bytes.Equal(self.targetId.Bytes(), delegation.GetTargetSidecarId()) {
		return nil, ErrBridgeDelegationRefused
	}
	state, _, err := self.sidecar.computePolicySnapshot()
	if err != nil || !proto.Equal(state.Pin(), self.compiled.State.GetAuth()) {
		return nil, ErrBridgeDelegationRefused
	}
	request := &BridgeDelegationRequest{NetworkId: self.networkId, SubjectSidecarId: self.subjectId, TargetSidecarId: self.targetId,
		WindowClientId: windowId, WindowClientPublicKey: delegation.GetWindowClientPublicKey(), NotAfter: time.UnixMilli(delegation.GetNotAfterMs())}
	return bridgeSignWindowDelegation(request, self.sidecar.currentIdentity(), self.compiled, DefaultBridgeComponentSettings().WindowDelegationMaxLifetime,
		self.sidecar.clock.Now(), func(purpose string, kind bridge.SignedType, body []byte) (*bridge.Signed, error) {
			if self.ctx.Err() != nil || ctx.Err() != nil {
				return nil, ErrBridgeDelegationRefused
			}
			return self.sidecar.Sign(purpose, kind, body, nil)
		}, nil)
}

// Mint only a no-egress child of this generation, to the exact exit client.
// The host wraps the generator to carry a signed delegation on every contract.
func (self *ModelExitWindow) Generator(ctx context.Context, target connect.Id) (connect.MultiClientGenerator, error) {
	if self.ctx.Err() != nil || ctx.Err() != nil || !bytes.Equal(target.Bytes(), self.link.GetTargetClientId()) {
		return nil, ErrServiceEgressUnavailable
	}
	generation := self.generation
	sourceId := connect.Id(generation.clientId)
	settings := sidecarEgressGeneratorSettings(generation.api, generation.serviceKeyExchange)
	settings.ClientCredentials = &sidecarEgressCredentials{api: generation.api, bridgeLink: true}
	return connect.NewApiMultiClientGenerator(ctx, []*connect.ProviderSpec{{ClientId: &target}}, generation.strategy, nil,
		generation.apiUrl, generation.byJwt, generation.platformUrl, sidecarEgressDeviceDescription, sidecarEgressDeviceSpec, Version, &sourceId,
		func() *connect.ClientSettings {
			return connect.NewOperatorClientSettings(nil, generation.apiUrl, generation.strategy)
		}, settings), nil
}
