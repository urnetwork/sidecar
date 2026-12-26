//go:build !ios_extension && !sidecar_http

// Synthetic local senders exercise the boundary of a sponsored enclave.
package sidecar

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A live sponsored incarnation can read the sponsor's device offers.
// Another member's device and a revoked incarnation cannot issue tasks.
func TestEnclaveHarnessRunsReadSponsorOffers(t *testing.T) {
	ctx := t.Context()
	env := newTestAgentsEnclaveEnv(t)
	writer := testAttachedVault(t, env.laptop)
	reader := testAttachedVault(t, env.world.client(env.first))
	if err := writer.publish(ctx, "laptop", []*attachedSession{testAttachedSession()}); err != nil {
		t.Fatal(err)
	}
	offers, err := reader.offers(ctx)
	if err != nil || len(offers) != 1 || offers[0].hostId != env.world.laptop {
		t.Fatal(offers, err)
	}
	place := reader.place
	if place.memberId != env.world.member || !place.attachedWriter(env.first, true) || place.attachedWriter(env.world.otherDevice, true) {
		t.Fatal("wrong sponsor")
	}
	env.world.revoke(env.first)
	if place.attachedWriter(env.first, true) {
		t.Fatal("old incarnation admitted")
	}
}

// DESIGN-MCP.md §51.11. A session in the person's own live enclave may ask for the models, as one on their device may, though
// compute_spend refuses it there; in a revoked one it may not.
func TestEnclaveHarnessModelsFollowItsPerson(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	net.agentRepos(net.sponsorDevice, "the sponsor's")
	_, runner := net.sponsorVaultRunner(true)
	client, err := NewAgentsClient(&AgentsClientArgs{
		Self:      func() (Id, error) { return runner.sidecarId, nil },
		Authority: func() (AgentsAuthority, error) { return NewAgentsAuthority(net.log.State()) },
		Repo:      func(Id) AgentsRepoAccess { return &EvsRepo{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	core := &Sidecar{}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{{
		registration: &sidecarComputeRegistration{name: agentsComponentName}, component: client}}})
	if _, err := core.captureComputeSpendPermission(); !errors.Is(err, ErrComputeSpendNotConsentedDevice) {
		t.Fatalf("an enclave's spend: %v", err)
	}
	if err := core.HarnessModelsDevice(); err != nil {
		t.Fatalf("the models in the person's own enclave: %v", err)
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if err := core.HarnessModelsDevice(); !errors.Is(err, ErrComputeSpendNotConsentedDevice) {
		t.Fatalf("the models in a revoked enclave: %v", err)
	}
}

// No container login is a personal host, even with all synthetic paths
// available. A person cannot be impersonated by the enclave's writer.
func TestEnclaveDaemonWritesNoOffers(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	vault := testAttachedVault(t, env.world.client(env.first))
	if err := vault.publish(t.Context(), "remote", []*attachedSession{testAttachedSession()}); err == nil {
		t.Fatal("enclave published an offer")
	}
	if _, err := vault.postPerson(t.Context(), "fix", nil, &AgentAttachedRun{Op: "request", Task: "review"}); err == nil {
		t.Fatal("enclave posed as a person")
	}
}

// The request and its steer carry both sealed taint and the corresponding
// kind-24 effect identity. An answer never comes from the enclave.
func TestEnclavePromptsGoToPersonsDevices(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	place := testAttachedVault(t, env.laptop).place
	signer := env.first
	agent := env.builder.AgentId
	message := &AgentMessage{Kind: AgentMessageKindRun, Run: &AgentAttachedRun{Op: "request"}, Effect: []byte{1}}
	message.Id = AgentMessageIdForEffect(message.Effect)
	read := &AgentMessageRead{Message: message, SignerSidecarId: signer, attachedOrigin: true, attachedTaint: true,
		Trust: &AgentMessageTrust{Class: AgentMessageTrustUntrusted, FromVerified: true, Sender: AgentMessageSender{
			SidecarId: signer, MemberId: env.world.member, AgentId: &agent, Verified: true, Name: "builder"}}}
	for _, op := range []string{"request", "steer"} {
		message.Run.Op = op
		if !place.attachedSender(read, false) || place.attachedSender(read, true) {
			t.Fatal(op, "wrong sender class")
		}
		read.attachedTaint = false
		if place.attachedSender(read, false) {
			t.Fatal(op, "missing taint")
		}
		read.attachedTaint = true
		message.Effect[0]++
		if place.attachedSender(read, false) {
			t.Fatal(op, "changed effect")
		}
		message.Effect[0]--
	}
	message.Run.Op = "answer"
	if place.attachedSender(read, false) || place.attachedSender(read, true) || place.attachedWriter(signer, false) ||
		!place.attachedWriter(env.world.phone, false) {
		t.Fatal("permission route escaped the person")
	}
}

// Fresh and already marked enclave runs both pass through kind 24 for
// start and steer. Wait and stop do not acquire an approval or an answer.
func TestEnclaveTaintedRunFilesKind24(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	if run.Tainted() {
		t.Fatal("fresh run already tainted")
	}
	for _, spec := range AttachedTaskSpecs() {
		tool := &harnessAgentsTool{spec: spec, skill: &AgentsHarnessSkill{}}
		local := NewHarnessCall(&HarnessCallArgs{Profile: HarnessProfileLocal, Run: run})
		enclave := NewHarnessCall(&HarnessCallArgs{Profile: HarnessProfileEnclave, Run: run})
		if tool.RunTier(local, nil) != spec.Tier {
			t.Fatal(spec.Name, "personal run changed")
		}
		if spec.Name != "harness_run" && spec.Name != "harness_run_steer" {
			if tool.RunTier(enclave, nil) != spec.Tier {
				t.Fatal(spec.Name, "unexpected review")
			}
			continue
		}
		caller := tool.caller(enclave, "synthetic")
		if tool.RunTier(enclave, nil) != HarnessToolTierOutward || !caller.tainted() ||
			!slices.Contains(caller.TaintReasons(), RunTaintReason("enclave_request")) || run.Tainted() {
			t.Fatal(spec.Name, "ungated or altered the unrelated run mark")
		}
		env := newTestAgentsEnclaveEnv(t)
		vault := testAttachedVault(t, env.world.client(env.first))
		offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: testAttachedSession()}
		choices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, nil)
		if err != nil || len(choices) != 2 {
			t.Fatal(err)
		}
		choice := choices[0]
		start := &AgentAttachedRun{Op: "request", Offer: offer.name(), Task: "read the fixture", Model: choice.Name, Effort: choice.Effort}
		action := &attachedAction{caller: caller, vault: vault, choice: choice, prepared: &agentPreparedSend{message: &AgentMessage{Run: start}}, review: "registration"}
		text := start.Task
		if spec.Name == "harness_run_steer" {
			text = "check the second fixture"
			action.opening = &AgentMessageRead{Message: action.prepared.message}
			action.prepared = &agentPreparedSend{message: &AgentMessage{Run: &AgentAttachedRun{Op: "steer", Text: &text}}}
		}
		gated, err := action.approval()
		if err != nil {
			t.Fatal(err)
		}
		request := gated.Request()
		review := request.Action.Action.GetDeviceAction()
		if request.Kind != SidecarActionTaintedSend || review.Tool != spec.Name || review.Target != offer.name() ||
			string(review.Body) != text || !slices.Contains(review.TaintReasons, "enclave_request") {
			t.Fatal("review differs from task", review)
		}
	}
	if err := run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	reasons := attachedEnclaveReasons(run.TaintReasons())
	if !slices.Contains(reasons, RunTaintUntrustedData) || !slices.Equal(reasons, run.TaintReasons()) {
		t.Fatal("lost an existing reason")
	}
}
