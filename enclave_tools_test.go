//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// No shape change or price increase is necessary to require kind 19.
func TestEnclaveToolStartIsKind19(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.vault.save(t, test.net.sponsorDevice.sidecarId, file.EnclaveId, file.Name)
	test.vault.put(EnclaveSettingsPath(file.EnclaveId), test.net.sponsorDevice.sidecarId, data)
	test.quote.StoppedIncarnation = file.Incarnations[0].Incarnation
	spec := EnclaveLaunchSpec{Name: file.Name, StartId: file.EnclaveId}
	req, err := test.launch.toolLaunch(t.Context(), spec, nil)
	if err != nil || req.Kind != SidecarActionEnclaveCreate || req.PolicyRisk != SidecarRiskHigh || req.Uses != 1 ||
		req.Action.Action.GetEnclave().GetIncarnation() != test.quote.StoppedIncarnation+1 || test.request != nil || test.done != nil {
		t.Fatal("not the normal launch gate", err)
	}
	again, err := test.launch.toolLaunch(t.Context(), spec, req.Action)
	if err != nil || !bytes.Equal(again.Action.Bytes, req.Action.Bytes) {
		t.Fatal("changed sealed approval", err)
	}
	if _, err := req.Effect.Run(t.Context(), make([]byte, sha256.Size)); !errors.Is(err, ErrSidecarEffectNotDone) || test.done != nil {
		t.Fatal("tool invoked a provider without a decision", err)
	}
	test.quote.HourNanoUsd++
	again, err = test.launch.toolLaunch(t.Context(), spec, req.Action)
	if !errors.Is(err, ErrEnclaveLaunchChanged) || again != nil {
		t.Fatal("new price received a replacement review", err)
	}
	fresh, err := test.launch.toolLaunch(t.Context(), spec, nil)
	if err != nil || bytes.Equal(fresh.Action.Bytes, req.Action.Bytes) {
		t.Fatal("independent request had old terms", err)
	}
}

// A create has no role in its schema or in its accepted argument set.
// The only role enters the approval from the verified device itself.
func TestEnclaveToolCreateTakesNoRole(t *testing.T) {
	var in EnclaveToolCreate
	for _, body := range []string{`{"name":"studio","shape":"cpu-1","role":"indexer"}`, `{"name":"studio","shape":"cpu-1","role":"agents"}`,
		`{"name":"studio","shape":"cpu-1","Role":"agents"}`, `{"name":"studio","shape":"cpu-1","store":true}`} {
		if sshControlFields([]byte(body), &in, "name", "shape", "provider", "egress", "reserve_month") {
			t.Fatal("role accepted", body)
		}
	}
	test := newTestEnclaveLaunch(t, false)
	spec := EnclaveToolCreate{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1"}.spec()
	request, err := test.launch.toolLaunch(t.Context(), spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := OpenCanonicalActionDetail5(request.Action, test.net.networkId, func(generation uint64) *EvsRepoKey { return testConfigSealKey(generation) })
	if err != nil || detail.GetRole() != approvalComputeDetailRoleAgents || detail.GetName() != "studio" || test.done != nil {
		t.Fatal("role", err)
	}
}

// The same role check protects status, stop, start and removal. A
// launch request cannot name an indexer even on an admin device.
func TestEnclaveToolsRefuseIndexer(t *testing.T) {
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	read := &EnclaveSettingsRead{EnclaveId: file.EnclaveId, File: file, Version: 2, base: 2}
	file.Role = "agents"
	if !enclaveToolFile(read, file.EnclaveId, file.Name) {
		t.Fatal("agents not admitted")
	}
	file.Role = "indexer"
	if enclaveToolFile(read, file.EnclaveId, file.Name) {
		t.Fatal("indexer admitted")
	}
	file.Role = "agents"
	read.base++
	if enclaveToolFile(read, file.EnclaveId, file.Name) {
		t.Fatal("stale role admitted")
	}
	test := newTestEnclaveLaunch(t, true)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "indexer"}
	if _, err := test.launch.toolLaunch(t.Context(), spec, nil); err == nil || test.request != nil || test.done != nil {
		t.Fatal("launched indexer")
	}
}

// The actual K-30 queue parks the call and compares its private
// witness on resume. No RPC can answer it or consume a later question.
func TestEnclaveToolTaintedStopWaitsForPerson(t *testing.T) {
	var applied atomic.Int32
	var generation atomic.Uint32
	generation.Store(1)
	tool := harnessLoopTool("enclave_stop", "", HarnessToolTierWrite, func(ctx context.Context, _ []byte) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		request := &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Stop an enclave?", Message: "Stop the selected enclave?",
			stopWitness: sha256.Sum256([]byte{byte(generation.Load())})}
		if err := enclaveStopConfirm(ctx, call, request); err != nil {
			return nil, err
		}
		applied.Add(1)
		return &HarnessToolResult{Text: "requested", Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"enclave_stop": tool}, nil)
	agent := world.agent(t, nil)
	if err := agent.Run().Taint(t.Context(), RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	broker := world.harness.UiBroker()
	t.Cleanup(broker.AttachPerson(agent.Run().Id()))
	world.router.script(harnessToolsCall([3]string{"stop", "enclave_stop", `{"name":"studio"}`}), harnessTextCall("waiting"), harnessTextCall("finished"))
	harnessPromptIdle(t, agent, "stop the enclave")
	events := log.until(t, HarnessEventAgentSettled)
	if !slices.ContainsFunc(events, func(event *HarnessEvent) bool {
		parked := event.ParkedCall()
		return parked != nil && parked.Row == "K-30"
	}) {
		t.Fatal("stop did not park")
	}
	if !slices.ContainsFunc(events, func(event *HarnessEvent) bool { return event.Type == HarnessEventUiRequest }) {
		log.until(t, HarnessEventUiRequest)
	}
	respond := func() {
		pending := broker.Pending(agent.Run().Id())
		if len(pending) != 1 || harnessRelayedDialog(pending[0]) != nil || applied.Load() != 0 {
			t.Fatal("not a protected prompt")
		}
		yes := true
		reply := &HarnessUiResponse{Id: pending[0].Id, Confirmed: &yes}
		if broker.Respond(reply) == nil || broker.RespondOnDevice(NewId().String(), reply) == nil {
			t.Fatal("unbound response accepted")
		}
		if err := broker.RespondOnDevice(agent.Id().String(), reply); err != nil {
			t.Fatal(err)
		}
		if broker.RespondOnDevice(agent.Id().String(), reply) == nil {
			t.Fatal("confirmation used twice")
		}
	}
	generation.Store(2)
	respond()
	log.until(t, HarnessEventUiRequest)
	respond()
	log.until(t, HarnessEventCallResumed)
	log.until(t, HarnessEventAgentSettled)
	if applied.Load() != 1 {
		t.Fatal("stale or duplicate stop", applied.Load())
	}
}

// Identical input describes two separate operations. A stopped
// machine has a fixed id too, so even an exact ciphertext collision
// must not hand the first request to another invocation.
func TestEnclaveToolPendingInvocation(t *testing.T) {
	ctx := t.Context()
	world := newTestApprovalWorld(t)
	fixture := newTestEnclaveLaunch(t, false)
	spec := EnclaveToolCreate{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1"}.spec()
	build := func() (*enclaveToolInvocation, *SidecarAction, *StoredCanonicalAction) {
		req, err := fixture.launch.toolLaunch(ctx, spec, nil)
		if err != nil {
			t.Fatal(err)
		}
		pin := &enclaveToolInvocation{gate: world.gate, canonical: bytes.Clone(req.Action.Bytes), run: world.runId, agent: world.agentId,
			review: EnclaveLaunchReview{DeviceId: world.args.SidecarId}}
		action := world.action(req.Action)
		action.Risk, action.Uses, action.Effect = SidecarRiskHigh, 1, &enclaveToolLaunchEffect{pin: pin}
		return pin, action, req.Action
	}
	current := true
	live := func() bool { return current }
	var spent Id
	spend := func(id Id) error { spent = id; return nil }
	pin, action, stored := build()
	request := world.pendingRequest(pin.present(ctx, action, stored, live, spend))
	if !pin.requestMatches(request) || spent != (Id{}) {
		t.Fatal("a fresh request must wait")
	}
	other, otherAction, otherStored := build()
	otherRequest := world.pendingRequest(other.present(ctx, otherAction, otherStored, live, spend))
	if request.ApprovalId() == otherRequest.ApprovalId() || pin.requestMatches(otherRequest) || spent != (Id{}) {
		t.Fatal("aliased invocation")
	}
	if _, err := world.router.FindOrFile(ctx, action); !errors.Is(err, ErrApprovalRefused) {
		t.Fatal("reused private ciphertext", err)
	}
	handle := &EnclaveToolPending{launch: pin}
	if (&EnclaveTools{}).ContinueLaunch(other.id, handle) == nil || (&EnclaveTools{}).ContinueLaunch(pin.id, nil) == nil {
		t.Fatal("wrong handle")
	}
	pin.lock.Lock()
	if (&EnclaveTools{}).ContinueLaunch(pin.id, handle) == nil {
		t.Fatal("duplicate use")
	}
	pin.lock.Unlock()
	if err := (&EnclaveTools{}).ContinueLaunch(pin.id, handle); err != nil {
		t.Fatal(err)
	}
	if _, err := world.inbox.Receive(ctx, world.approve(request)); err != nil {
		t.Fatal(err)
	}
	refuse := func() {
		t.Helper()
		if err := pin.present(ctx, action, stored, live, spend); !errors.Is(err, ErrApprovalRefused) || spent != (Id{}) {
			t.Fatal("continued a changed or reserved request", err)
		}
	}
	current = false
	refuse()
	current = true
	pin.tainted = true
	refuse()
	pin.tainted = false
	pin.request[0] ^= 1
	refuse()
	pin.request[0] ^= 1
	pin.canonical[0] ^= 1
	refuse()
	pin.canonical[0] ^= 1
	if err := pin.present(ctx, action, stored, live, spend); err != nil || spent != pin.id {
		t.Fatal("exact use was refused", err)
	}
	spent = Id{}
	world.reserveDirect(request, stored)
	refuse()
	pin.closed = true
	if (&EnclaveTools{}).ContinueLaunch(pin.id, handle) == nil {
		t.Fatal("reopened a terminal handle")
	}
	world.inbox.stateLock.Lock()
	defer world.inbox.stateLock.Unlock()
	if len(world.inbox.approvalIdRequests) != 2 {
		t.Fatal("filed a replacement request")
	}
}

// Neither a different reserve choice nor a change from an omitted to
// an explicit matching default can update the waiting invocation.
func TestEnclaveToolPendingReserve(t *testing.T) {
	choice := true
	in := EnclaveToolCreate{Name: "studio", Shape: "cpu-1", ReserveMonth: &choice}
	first := in.spec()
	if !sameEnclaveToolSpec(first, in.spec()) {
		t.Fatal("changed original")
	}
	choice = false
	if sameEnclaveToolSpec(first, in.spec()) {
		t.Fatal("changed choice")
	}
	in.ReserveMonth = nil
	if sameEnclaveToolSpec(first, in.spec()) {
		t.Fatal("omitted choice")
	}
	in.ReserveMonth = &choice
	choice = true
	in.Provider = EnclaveProviderCathedral
	if sameEnclaveToolSpec(first, in.spec()) {
		t.Fatal("changed seller")
	}
}

// The device's own keychain write, which holds a lock the member's scope reads, is no answer about the person, so an
// agent's enclave request waits for it. A write that outlasts ReviewCheckTimeout refuses the request.
func TestEnclaveToolsWaitForAKeychainWrite(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	fixture.clock.firesWaits = true
	tools := &EnclaveTools{core: fixture.host, scope: fixture.scope}
	gate := fixture.scope.keychain.persistLock
	// one check begun with the write held, once it has set its bound
	check := func() <-chan bool {
		t.Helper()
		gate.Lock()
		waits, _ := fixture.clock.waitCount.Get()
		checked := make(chan bool, 1)
		go func() { checked <- tools.stands(t.Context(), tools.scope) }()
		fixture.clock.awaitWaitCount(waits + 1)
		return checked
	}

	checked := check()
	gate.Unlock()
	if !<-checked {
		t.Fatal("a keychain write that ended refused the agent's request")
	}

	checked = check()
	fixture.clock.Advance(fixture.host.settings.Program.ReviewCheckTimeout)
	if <-checked {
		t.Fatal("the agent's request went on while the keychain write was held")
	}
	gate.Unlock()
}

// A new repo moves the signed configuration under a call that has begun, as an agent's own does when it starts. It takes
// no right from the member, so the call goes on. A device's revoked key ends it.
func TestEnclaveToolsStandWhenARepoIsMade(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	core.settings = DefaultSidecarSettings()
	first := net.admitRemoteHarnessDevice("first")
	key := net.registerRemoteHarnessKey(first, "first key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.member)
	if err != nil {
		t.Fatal(err)
	}
	tools := &EnclaveTools{core: core, scope: scope}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(),
		RepoId: testConfigId("a later repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	if scope.Current() || !tools.stands(t.Context(), scope) {
		t.Fatal("a new repo refused the agent's call, or did not move the configuration")
	}
	net.mustPost(first, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: key.KeyId})
	if tools.stands(t.Context(), scope) {
		t.Fatal("the call went on after a key was revoked")
	}
}

// The card an agent's tool shows says the egress in force, as the person's own card does: the network's none stands over
// the auto its enclave was made with (§11.8).
func TestEnclaveToolsCardShowsTheEgressInForce(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	core.settings = DefaultSidecarSettings()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	guest := net.incarnation("the incarnation of a card")
	file.Provider, file.Label, file.Egress = EnclaveProviderCathedral, "", string(EnclaveEgressAuto)
	file.Incarnations[0].SidecarId = &guest.sidecarId
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, file.EnclaveId))
	rows, err := bridgeRowsWithEgress(nil, EnclaveTagAtom(), bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE)
	if err != nil {
		t.Fatal(err)
	}
	net.withAclRows(func(acl *protocol.AclRows) { acl.Bridge = rows })

	member := newTestEnclaveStoreWorld()
	deviceId := net.sponsorDevice.sidecarId
	member.authority.members[deviceId], member.authority.consented[deviceId] = net.member, true
	member.authority.vaults[net.member] = member.vaultId
	store, directory := testEnclaveDirectoryStore(t, member, deviceId)
	data, err := MarshalEnclaveSettingsFile(file, store.settings)
	if err != nil {
		t.Fatal(err)
	}
	directory.save(t, deviceId, file.EnclaveId, file.Name)
	directory.put(EnclaveSettingsPath(file.EnclaveId), deviceId, data)

	disclosures := newTestDisclosureAckWorld(t)
	// the enclave's disclosure counts from its second version on
	disclosures.source.policy.Disclosure(EnclaveCathedralDisclosureId).Version = 2
	terms, err := disclosures.registry.Disclosure(EnclaveCathedralDisclosureId)
	if err != nil {
		t.Fatal(err)
	}
	if err := disclosures.acks.Ack(t.Context(), testDisclosureConfirmed(EnclaveCathedralDisclosureId, terms.Version())); err != nil {
		t.Fatal(err)
	}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		testAreasEntry(computeDisclosureComponentName, &computeDisclosureComponent{check: disclosures.check}),
	}})
	runs, err := core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	run := &RunFile{RunId: NewId(), Harness: "claude"}
	if err := runs.Create(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.member)
	if err != nil {
		t.Fatal(err)
	}
	place, err := store.place()
	if err != nil {
		t.Fatal(err)
	}
	tools := &EnclaveTools{core: core, store: store, place: place, scope: scope, run: run.RunId, live: func(context.Context) bool { return true }}
	cards, err := tools.Cards(t.Context(), file.Name)
	if err != nil || len(cards) != 1 {
		t.Fatalf("the agent's enclaves are %+v, %v", cards, err)
	}
	if cards[0].Egress != string(EnclaveEgressNone) {
		t.Fatalf("the card says %s where the network lets no enclave out", cards[0].Egress)
	}
}
