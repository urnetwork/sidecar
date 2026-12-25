//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// Only the correct registered relay and an admitted device can host a session.
func TestAttachedRelayAndOrigin(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	place := &agentsPlace{authority: &testAgentsAuthority{world: world}, memberId: world.member, sidecarId: world.laptop}
	relay := &attachedRelay{binary: "claude", clientName: "claude-code", version: "2.1.334", agent: "claude-laptop", networkId: testConfigId("network"), sidecarId: world.laptop, live: true}
	hook := &attachedHookSession{binary: relay.binary, agent: relay.agent, networkId: relay.networkId, version: relay.version, session: "project-session"}
	if !relay.binds(place, hook) {
		t.Fatal("registered session could not attach")
	}
	for _, change := range []func(*attachedRelay, *attachedHookSession){
		func(r *attachedRelay, h *attachedHookSession) { r.binary = "" },
		func(r *attachedRelay, h *attachedHookSession) { r.clientName = "codex-mcp-client" },
		func(r *attachedRelay, h *attachedHookSession) { r.agent = "claude" },
		func(r *attachedRelay, h *attachedHookSession) { r.live = false },
		func(r *attachedRelay, h *attachedHookSession) { h.version = "later" },
		func(r *attachedRelay, h *attachedHookSession) { h.networkId = testConfigId("other") },
		func(r *attachedRelay, h *attachedHookSession) { h.grant = true },
		func(r *attachedRelay, h *attachedHookSession) { h.runHandle = true },
		func(r *attachedRelay, h *attachedHookSession) { h.ended = true },
	} {
		r, h := *relay, *hook
		change(&r, &h)
		if r.binds(place, &h) {
			t.Fatal("invalid binding offered")
		}
	}
	if place.attachedWriter(world.cloud, true) || place.attachedWriter(world.otherDevice, true) {
		t.Fatal("tagged sidecar or another member admitted")
	}
	world.enclaves[world.cloud] = &AgentsEnclave{SponsorId: world.member}
	if place.attachedWriter(world.cloud, false) || !place.attachedWriter(world.cloud, true) {
		t.Fatal("an agent enclave can ask but cannot host or answer")
	}
	delete(world.members, world.cloud)
	if place.attachedWriter(world.cloud, true) {
		t.Fatal("revoked incarnation admitted")
	}
	read := &AgentMessageRead{
		attachedOrigin: true, SignerSidecarId: world.phone, Message: &AgentMessage{From: AgentMessageFrom{Person: true}},
		Trust: &AgentMessageTrust{Class: AgentMessageTrustPerson, FromVerified: true, Sender: AgentMessageSender{SidecarId: world.phone, MemberId: world.member}},
	}
	if !place.attachedSender(read, true) {
		t.Fatal("refused consented personal input")
	}
	read.Trust.Deposited = true
	if place.attachedSender(read, true) {
		t.Fatal("admitted deposit")
	}
	read.Trust.Deposited = false
	read.attachedOrigin = false
	if place.attachedSender(read, true) {
		t.Fatal("admitted missing direct provenance")
	}
}

// A harness selector is independent of the gateway. Its actions always wait for a person.
func TestAttachedModelGateAndRule(t *testing.T) {
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{Allow: []string{"harness:codex"}}}
	network := DefaultComputeNetworkModels()
	network.Providers = []string{"harness:codex"}
	if !aclComputeProviderSelector("harness:codex") || aclComputeProviderSlug("harness:codex") || aclComputeProviderSelector("harness:unknown") {
		t.Fatal("provider and selector grammars crossed")
	}
	gate := NewComputeModelGate(network, key, nil)
	if gate.allowsAttached("codex") != nil || gate.allowsAttached("claude") == nil || gate.Allows("harness/codex/gpt", ComputeLabelNone) == nil {
		t.Fatal("attached selector became an inference endpoint or widened policy")
	}
	limits := &harnessModelsLimits{settings: DefaultModelsKeySettings(), infer: DefaultInferSettings()}
	wild := *gate
	wild.allow = []string{"harness:*"}
	if limits.checkGlob("harness:*") != nil || limits.checkGlob("harness:co*") == nil || aclComputeProviderSelector("harness:*") ||
		wild.allowsAttached("codex") != nil || wild.allowsAttached("claude") == nil {
		t.Fatal("personal wildcard broadened the network providers")
	}
	for _, change := range []func(*ComputeModelGate){
		func(g *ComputeModelGate) { g.unreadable = true },
		func(g *ComputeModelGate) { g.providers = []string{"openai"} },
		func(g *ComputeModelGate) { g.tiers = []ModelTier{ModelTierEnterprise, ModelTierLight} },
		func(g *ComputeModelGate) { g.floor = ComputeLabelAp },
		func(g *ComputeModelGate) { g.allow = []string{} },
	} {
		current := *gate
		change(&current)
		if !errors.Is(current.allowsAttached("codex"), ErrComputeModelRefused) {
			t.Fatal("policy bypass")
		}
	}
	fields := SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{HarnessRun: true}, nil)
	if !slices.Contains(fields.GetRules(), uint32(17)) || !approvalComputeAutoRuleAllowed(SidecarActionTaintedSend, 17) || approvalComputeAutoRuleAllowed(SidecarActionSupportSend, 17) {
		t.Fatal("wrong always-ask rule")
	}
}
