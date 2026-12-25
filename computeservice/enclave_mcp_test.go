package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// compute_mcp_enclave and its count in memory, as the Postgres store keeps them: a claim and its count step together.
type testMcpEnclaveStore struct {
	stateLock    sync.Mutex
	rows         map[sidecar.Id]*McpEnclaveRow
	createdCount int64
}

func newTestMcpEnclaveStore() *testMcpEnclaveStore {
	return &testMcpEnclaveStore{rows: map[sidecar.Id]*McpEnclaveRow{}}
}

func (self *testMcpEnclaveStore) Claim(ctx context.Context, row *McpEnclaveRow) (*McpEnclaveRow, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if existing := self.rows[row.NetworkId]; existing != nil {
		copy := *existing
		return &copy, false, nil
	}
	copy := *row
	self.rows[row.NetworkId] = &copy
	self.createdCount++
	answer := copy
	return &answer, true, nil
}

func (self *testMcpEnclaveStore) Read(ctx context.Context, networkId sidecar.Id) (*McpEnclaveRow, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.rows[networkId]
	if row == nil {
		return nil, ErrMcpEnclaveNotFound
	}
	copy := *row
	return &copy, nil
}

func (self *testMcpEnclaveStore) Update(ctx context.Context, networkId sidecar.Id, change func(row *McpEnclaveRow) error) (*McpEnclaveRow, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.rows[networkId]
	if row == nil {
		return nil, ErrMcpEnclaveNotFound
	}
	next := *row
	if err := change(&next); err != nil {
		return nil, err
	}
	self.rows[networkId] = &next
	copy := next
	return &copy, nil
}

func (self *testMcpEnclaveStore) Remove(ctx context.Context, networkId sidecar.Id, enclaveId sidecar.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if row := self.rows[networkId]; row != nil && row.EnclaveId == enclaveId {
		delete(self.rows, networkId)
	}
	return nil
}

func (self *testMcpEnclaveStore) Idle(ctx context.Context, before time.Time, limit int) ([]*McpEnclaveRow, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	out := []*McpEnclaveRow{}
	for _, row := range self.rows {
		if !row.AgentOnly && !row.IdleStopped && row.LastSessionTime.Before(before) && len(out) < limit {
			copy := *row
			out = append(out, &copy)
		}
	}
	return out, nil
}

func (self *testMcpEnclaveStore) CreatedCount(ctx context.Context) (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.createdCount, nil
}

// What the account work answers: Team plans, agent-only networks and acknowledged disclosures, by network.
type testMcpEnclaveAccounts struct {
	stateLock    sync.Mutex
	teams        map[sidecar.Id]bool
	agentOnly    map[sidecar.Id]bool
	acknowledged map[sidecar.Id]map[string]bool
}

func newTestMcpEnclaveAccounts() *testMcpEnclaveAccounts {
	return &testMcpEnclaveAccounts{teams: map[sidecar.Id]bool{}, agentOnly: map[sidecar.Id]bool{}, acknowledged: map[sidecar.Id]map[string]bool{}}
}

func (self *testMcpEnclaveAccounts) TeamLive(ctx context.Context, networkId sidecar.Id) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.teams[networkId], nil
}

func (self *testMcpEnclaveAccounts) AgentOnly(ctx context.Context, networkId sidecar.Id) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.agentOnly[networkId], nil
}

func (self *testMcpEnclaveAccounts) Acknowledged(ctx context.Context, networkId sidecar.Id, disclosureId string) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.acknowledged[networkId][disclosureId], nil
}

// A network ready for an MCP enclave: a Team plan and enclave:cathedral acknowledged.
func (self *testMcpEnclaveAccounts) ready(networkId sidecar.Id, agentOnly bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.teams[networkId] = true
	self.agentOnly[networkId] = agentOnly
	self.acknowledged[networkId] = map[string]bool{McpEnclaveCathedralDisclosureId: true}
}

// The broker over the real orchestrator, its fixture store and provider (enclave_orchestrator_test.go).
type testMcpEnclaveScene struct {
	t            *testing.T
	orchestrator *EnclaveOrchestrator
	store        *testEnclaveLifecycleStore
	provider     *testEnclaveLifecycleProvider
	clock        *sidecartest.FakeClock
	request      *EnclaveLaunchRequest
	mcpStore     *testMcpEnclaveStore
	accounts     *testMcpEnclaveAccounts
	metrics      *sidecartest.FakeMetrics
	broker       *McpEnclaveBroker
}

func newTestMcpEnclaveScene(t *testing.T) *testMcpEnclaveScene {
	t.Helper()
	orchestrator, store, provider, _, clock, request := newTestEnclaveLifecycle(t)
	scene := &testMcpEnclaveScene{
		t: t, orchestrator: orchestrator, store: store, provider: provider, clock: clock, request: request,
		mcpStore: newTestMcpEnclaveStore(), accounts: newTestMcpEnclaveAccounts(), metrics: sidecartest.NewFakeMetrics(nil),
	}
	broker, err := NewMcpEnclaveBroker(&McpEnclaveBrokerArgs{
		Launcher: orchestrator, Store: scene.mcpStore, Plans: scene.accounts, Networks: scene.accounts,
		Disclosures: scene.accounts, Metrics: scene.metrics, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	scene.broker = broker
	return scene
}

// The device's launch for the scene's network: its fixture request, B its own.
func (self *testMcpEnclaveScene) launchArgs() *McpEnclaveCreateArgs {
	return &McpEnclaveCreateArgs{
		NetworkId: self.request.NetworkId, Provider: ComputeProviderIdCathedral, Launch: self.request,
		EnclaveSidecarId: sidecar.NewId(),
	}
}

// An agent's birth in the scene's network.
func (self *testMcpEnclaveScene) birthArgs(idempotencyKey string) *McpEnclaveCreateArgs {
	return &McpEnclaveCreateArgs{
		NetworkId: self.request.NetworkId, Provider: ComputeProviderIdCathedral,
		Birth: &McpEnclaveBirth{
			ClientId: "agent-client-synthetic", IdempotencyKey: idempotencyKey, ImageVersion: "synthetic",
			PayloadRootSha256: make([]byte, sha256.Size), BrokerUrl: "https://compute.example",
			Shape: &ComputeProviderShape{ShapeId: "cpu-2", Label: sidecar.ComputeLabelNone}, PricePerHourNanoUsd: 24_000_000,
			VmToken: []byte("synthetic-vm-token"),
		},
	}
}

// Moves the incarnation through its readiness to running, as the relay and the verifying device do.
func (self *testMcpEnclaveScene) run(ref EnclaveIncarnation) {
	self.t.Helper()
	for _, state := range []protocol.EnclaveState{enclaveAttesting, enclaveProvisioned, enclaveJoining} {
		if _, err := self.orchestrator.Transition(self.t.Context(), ref, state); err != nil {
			self.t.Fatalf("to %s: %v", state, err)
		}
	}
	joining, err := self.orchestrator.Read(self.t.Context(), ref)
	if err != nil {
		self.t.Fatal(err)
	}
	caller, report := testEnclaveReadiness(joining)
	if _, err := self.orchestrator.Ready(self.t.Context(), caller, report); err != nil {
		self.t.Fatalf("to %s: %v", enclaveRunning, err)
	}
}

// AGENT-4 (DESIGN-MCP.md §51.8; R-AG-5, D-AG-9): with no live Team plan the create answers team_required and nothing
// is claimed, counted or launched; with one it launches.
func TestMcpEnclaveNeedsATeamPlan(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	scene.accounts.ready(scene.request.NetworkId, false)
	scene.accounts.teams[scene.request.NetworkId] = false
	if _, err := scene.broker.Create(t.Context(), scene.launchArgs()); !errors.Is(err, ErrMcpEnclaveTeamRequired) {
		t.Fatalf("no Team plan answered %v", err)
	}
	if count, _ := scene.broker.CreatedCount(t.Context()); count != 0 || scene.provider.createCount != 0 {
		t.Fatalf("a refused create counted %d and launched %d", count, scene.provider.createCount)
	}
	scene.accounts.teams[scene.request.NetworkId] = true
	status, err := scene.broker.Create(t.Context(), scene.launchArgs())
	if err != nil || status.Record == nil || status.Record.State != enclaveCreating || scene.provider.createCount != 1 {
		t.Fatalf("a Team network's create: %+v, %v", status, err)
	}
}

// AGENT-26 (§51.7; Q-AG-7, Q-AG-22, CO-161, D-AG-8): never the reference provider; on Cathedral as offered the
// disclosure first, then the enclave, its status saying the room has no attestation of its own with the owner's badge.
func TestMcpEnclaveRunsOnCathedralWithItsDisclosureFirst(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	scene.accounts.ready(networkId, false)
	args := scene.launchArgs()
	args.Provider = ComputeProviderIdReference
	if _, err := scene.broker.Create(t.Context(), args); !errors.Is(err, ErrMcpEnclaveProvider) {
		t.Fatalf("the reference provider answered %v", err)
	}
	delete(scene.accounts.acknowledged[networkId], McpEnclaveCathedralDisclosureId)
	if _, err := scene.broker.Create(t.Context(), scene.launchArgs()); !errors.Is(err, ErrMcpEnclaveDisclosureRequired) {
		t.Fatalf("no acknowledgment answered %v", err)
	}
	if scene.provider.createCount != 0 {
		t.Fatal("a room was made before the disclosure was acknowledged")
	}
	scene.accounts.acknowledged[networkId][McpEnclaveCathedralDisclosureId] = true
	status, err := scene.broker.Create(t.Context(), scene.launchArgs())
	if err != nil {
		t.Fatal(err)
	}
	if !status.NoAttestationOfItsOwn || status.Badge != sidecar.EnclaveCathedralBadge {
		t.Fatalf("the status says %+v", status)
	}
	if sidecar.EnclaveCathedralBadge != "Cathedral: URnetwork and Cathedral can run commands inside" {
		t.Fatalf("the badge reads %q", sidecar.EnclaveCathedralBadge)
	}
	read, err := scene.broker.Status(t.Context(), networkId)
	if err != nil || !read.NoAttestationOfItsOwn || read.Badge != sidecar.EnclaveCathedralBadge {
		t.Fatalf("enclave_status says %+v, %v", read, err)
	}
}

// AGENT-7, the broker's half (§51.6; Q-AG-5, D-AG-4): an agent-only network with no device is born from the agent's
// call. The broker's B names the enclave's own sidecar, which the row keeps, and a retried call is the same birth;
// another call is another enclave the network can't have; a network with a person has no birth.
func TestMcpEnclaveBirthInAnAgentOnlyNetwork(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	scene.accounts.ready(networkId, true)
	status, err := scene.broker.Create(t.Context(), scene.birthArgs("first"))
	if err != nil {
		t.Fatal(err)
	}
	row := status.Row
	if row == nil || !row.AgentOnly || row.SidecarId == (sidecar.Id{}) || row.BirthKey == ([sha256.Size]byte{}) {
		t.Fatalf("the birth's row %+v", row)
	}
	record := status.Record
	if record.SponsorSidecarId != row.SidecarId || record.Ref.EnclaveId != row.EnclaveId || record.Ref.Incarnation != 1 ||
		record.Authorization == nil || record.Role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
		t.Fatalf("the birth's record %+v", record)
	}
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: row.EnclaveId, Incarnation: 1, NetworkId: networkId, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		ImageVersion: "synthetic", PayloadRootSha256: make([]byte, sha256.Size), BrokerUrl: "https://compute.example",
		SidecarId: row.SidecarId,
	}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil || record.BootstrapSha256 != sidecar.EnclaveBootstrapSha256(bootstrap) {
		t.Fatalf("B is not the one the row's ids make: %v", err)
	}

	replay, err := scene.broker.Create(t.Context(), scene.birthArgs("first"))
	if err != nil || replay.Record.Ref != record.Ref || scene.provider.createCount != 1 {
		t.Fatalf("a retried birth: %+v, %v, %d rooms", replay, err, scene.provider.createCount)
	}
	if _, err := scene.broker.Create(t.Context(), scene.birthArgs("second")); !errors.Is(err, ErrMcpEnclaveExists) {
		t.Fatalf("a second birth answered %v", err)
	}
	if count, _ := scene.broker.CreatedCount(t.Context()); count != 1 {
		t.Fatalf("one birth counted %d", count)
	}

	person := newTestMcpEnclaveScene(t)
	person.accounts.ready(person.request.NetworkId, false)
	if _, err := person.broker.Create(t.Context(), person.birthArgs("first")); !errors.Is(err, ErrMcpEnclaveNotAgentOnly) {
		t.Fatalf("a birth in a network with a person answered %v", err)
	}
}

// §51.7 and AGENT-8 step 1 (Q-AG-19, D-AG-5): in a network with a person an idle MCP enclave stops after
// IdleStopAfter, and its next session wakes it with the next incarnation while the session waits, answered starting
// with Retry-After (K-141); an agent-only network's, idle for a day, keeps running.
func TestMcpEnclaveIdleStopsOnlyWithAPersonAndWakes(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	scene.accounts.ready(networkId, false)
	status, err := scene.broker.Create(t.Context(), scene.launchArgs())
	if err != nil {
		t.Fatal(err)
	}
	first := status.Record.Ref
	scene.run(first)
	scene.clock.Advance(scene.broker.settings.IdleStopAfter - time.Minute)
	if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != 0 {
		t.Fatalf("stopped %d before its idle time: %v", stopped, err)
	}
	scene.clock.Advance(2 * time.Minute)
	if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != 1 {
		t.Fatalf("stopped %d past its idle time: %v", stopped, err)
	}
	if record, _ := scene.orchestrator.Read(t.Context(), first); record.State != enclaveStopped {
		t.Fatalf("the idle incarnation is %s", record.State)
	}

	// the wake: the keeper's start of the next incarnation
	second := EnclaveIncarnation{NetworkId: networkId, EnclaveId: first.EnclaveId, Incarnation: 2}
	sidecarId := sidecar.NewId()
	start := &EnclaveLaunchRequest{
		NetworkId: networkId, SidecarId: sidecarId, Role: scene.request.Role, PricePerHourNanoUsd: scene.request.PricePerHourNanoUsd,
		Shape: scene.request.Shape, Spec: testEnclaveLaunchSpec(t, second, sidecarId, scene.request.Role, scene.orchestrator.settings.Enclave.Formats),
	}
	sessionStart := scene.clock.Now()
	woken, err := scene.broker.Session(t.Context(), networkId, start)
	if err != nil {
		t.Fatal(err)
	}
	if !woken.Starting || woken.RetryAfter != 5*time.Second || woken.Row.Incarnation != 2 || woken.Row.IdleStopped ||
		woken.Row.SidecarId != sidecarId {
		t.Fatalf("the wake answered %+v", woken)
	}
	if deadline := scene.broker.WakeDeadline(sessionStart); deadline != sessionStart.Add(3*time.Minute) {
		t.Fatalf("K-141's wait ends at %v", deadline)
	}
	if count, _ := scene.broker.CreatedCount(t.Context()); count != 1 {
		t.Fatalf("a wake counted: %d", count)
	}

	agent := newTestMcpEnclaveScene(t)
	agent.accounts.ready(agent.request.NetworkId, true)
	born, err := agent.broker.Create(t.Context(), agent.birthArgs("first"))
	if err != nil {
		t.Fatal(err)
	}
	agent.run(born.Record.Ref)
	agent.clock.Advance(24 * time.Hour)
	if stopped, err := agent.broker.IdleSweep(t.Context()); err != nil || stopped != 0 {
		t.Fatalf("an agent-only network's enclave idle-stopped: %d, %v", stopped, err)
	}
	if record, _ := agent.orchestrator.Read(t.Context(), born.Record.Ref); record.State != enclaveRunning {
		t.Fatalf("the agent-only enclave is %s after a day idle", record.State)
	}
}

// AGENT-8 step 2, the broker's half (§51.6, D-AG-5): make before break in an agent-only network. The successor is
// another enclave of the network beside the running one, counted nowhere; once admitted the row names it and the
// predecessor is stopped and deleted. A network with a person has no such replacement.
func TestMcpEnclaveMakeBeforeBreak(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	scene.accounts.ready(networkId, true)
	born, err := scene.broker.Create(t.Context(), scene.birthArgs("first"))
	if err != nil {
		t.Fatal(err)
	}
	predecessor := born.Record.Ref
	scene.run(predecessor)

	successorRef := EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	successorSidecarId := sidecar.NewId()
	launch := &EnclaveLaunchRequest{
		NetworkId: networkId, SidecarId: successorSidecarId, Role: scene.request.Role,
		PricePerHourNanoUsd: scene.request.PricePerHourNanoUsd, Shape: scene.request.Shape,
		Authorization: &EnclaveAuthorization{ApprovalId: sidecar.NewId(), EffectKey: sha256.Sum256([]byte("synthetic successor"))},
		Spec:          testEnclaveLaunchSpec(t, successorRef, successorSidecarId, scene.request.Role, scene.orchestrator.settings.Enclave.Formats),
	}
	if _, err := scene.broker.Successor(t.Context(), networkId, launch, successorSidecarId); err != nil {
		t.Fatal(err)
	}
	if record, _ := scene.orchestrator.Read(t.Context(), predecessor); record.State != enclaveRunning {
		t.Fatalf("the predecessor is %s while its successor starts", record.State)
	}
	row, err := scene.broker.Replaced(t.Context(), networkId, successorRef.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if row.EnclaveId != successorRef.EnclaveId || row.SidecarId != successorSidecarId || row.SuccessorEnclaveId != (sidecar.Id{}) {
		t.Fatalf("the row after the replacement %+v", row)
	}
	if record, _ := scene.orchestrator.Read(t.Context(), predecessor); record.State != enclaveDeleted {
		t.Fatalf("the predecessor is %s after the replacement", record.State)
	}
	if count, _ := scene.broker.CreatedCount(t.Context()); count != 1 {
		t.Fatalf("a replacement counted: %d", count)
	}

	if _, err := scene.broker.PersonAttached(t.Context(), networkId); err != nil {
		t.Fatal(err)
	}
	if _, err := scene.broker.Successor(t.Context(), networkId, launch, successorSidecarId); !errors.Is(err, ErrMcpEnclaveNotAgentOnly) {
		t.Fatalf("a replacement after a person attached answered %v", err)
	}
}

// AGENT-39 step 1 (§51.27; UI-95, Q-AG-27, D-AG-35): each MCP enclave counts once, at its first claim. Three creations
// across two networks make 3, the created counter with them; a replay, a stop and a delete add and lower nothing, and
// a network's second MCP enclave while it has one is refused.
func TestMcpEnclavesEverCreatedCountOnce(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	scene.accounts.ready(networkId, false)
	if _, err := scene.broker.Create(t.Context(), scene.launchArgs()); err != nil {
		t.Fatal(err)
	}
	if _, err := scene.broker.Create(t.Context(), scene.launchArgs()); err != nil {
		t.Fatalf("a replay: %v", err)
	}
	other := *scene.request
	otherRef := EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	other.Spec = testEnclaveLaunchSpec(t, otherRef, other.SidecarId, other.Role, scene.orchestrator.settings.Enclave.Formats)
	other.Authorization = &EnclaveAuthorization{ApprovalId: sidecar.NewId()}
	testBindEnclaveApproval(t, &other, &protocol.EnclaveFields{EnclaveId: otherRef.EnclaveId.Bytes(), Incarnation: 1,
		Provider: sidecar.EnclaveProviderCathedral, Shape: other.Shape.ShapeId, PricePerHour: uint64(other.PricePerHourNanoUsd)})
	otherArgs := scene.launchArgs()
	otherArgs.Launch = &other
	if _, err := scene.broker.Create(t.Context(), otherArgs); !errors.Is(err, ErrMcpEnclaveExists) {
		t.Fatalf("a second MCP enclave answered %v", err)
	}
	if _, err := scene.broker.Stop(t.Context(), networkId); err != nil {
		t.Fatal(err)
	}
	if err := scene.broker.Delete(t.Context(), networkId); err != nil {
		t.Fatal(err)
	}
	// the network makes another once its first is deleted
	if _, err := scene.broker.Create(t.Context(), otherArgs); err != nil {
		t.Fatalf("a new MCP enclave after a delete: %v", err)
	}

	second := newTestMcpEnclaveScene(t)
	second.mcpStore, second.metrics = scene.mcpStore, scene.metrics
	broker, err := NewMcpEnclaveBroker(&McpEnclaveBrokerArgs{
		Launcher: second.orchestrator, Store: scene.mcpStore, Plans: second.accounts, Networks: second.accounts,
		Disclosures: second.accounts, Clock: second.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	second.accounts.ready(second.request.NetworkId, true)
	if _, err := broker.Create(t.Context(), second.birthArgs("first")); err != nil {
		t.Fatal(err)
	}
	if count, err := scene.broker.CreatedCount(t.Context()); err != nil || count != 3 {
		t.Fatalf("three creations counted %d: %v", count, err)
	}
	// this process's counter saw the two its broker made
	if value := scene.metrics.Value(McpEnclavesCreatedMetric); value != 2 {
		t.Fatalf("%s = %v", McpEnclavesCreatedMetric, value)
	}
	if violations := scene.metrics.Violations(); len(violations) != 0 {
		t.Fatalf("metrics violations %v", violations)
	}
}
