package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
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
	// whether ref or a newer incarnation of its enclave, started before before, runs: Postgres reads it in compute_enclave
	running func(ref EnclaveIncarnation, before time.Time) bool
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
	row := self.rows[networkId]
	if row != nil && (row.EnclaveId != enclaveId || row.SuccessorEnclaveId != (sidecar.Id{}) || row.PredecessorEnclaveId != (sidecar.Id{})) {
		return ErrEnclaveConflict
	}
	delete(self.rows, networkId)
	return nil
}

func (self *testMcpEnclaveStore) Idle(ctx context.Context, before time.Time, limit int) ([]*McpEnclaveRow, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	out := []*McpEnclaveRow{}
	for _, row := range self.rows {
		if !row.AgentOnly && row.LastSessionTime.Before(before) && self.running(row.ref(), before) {
			copy := *row
			out = append(out, &copy)
		}
	}
	slices.SortFunc(out, func(a, b *McpEnclaveRow) int { return a.LastSessionTime.Compare(b.LastSessionTime) })
	return out[:min(limit, len(out))], nil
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
	scene.mcpStore.running = func(ref EnclaveIncarnation, before time.Time) bool {
		for _, record := range store.records {
			if record.Ref.NetworkId == ref.NetworkId && record.Ref.EnclaveId == ref.EnclaveId && ref.Incarnation <= record.Ref.Incarnation &&
				record.State == enclaveRunning && record.CreatedTime.Before(before) {
				return true
			}
		}
		return false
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
	record, err := self.orchestrator.Read(self.t.Context(), ref)
	if err != nil {
		self.t.Fatal(err)
	}
	testEnclaveAdvanceMilestones(self.t, self.orchestrator, record, enclaveRunning)
}

// A device's launch of ref, another incarnation than the scene's own, under an approval of exactly its terms.
func (self *testMcpEnclaveScene) launch(ref EnclaveIncarnation) *EnclaveLaunchRequest {
	self.t.Helper()
	sidecarId := sidecar.NewId()
	request := &EnclaveLaunchRequest{
		NetworkId: ref.NetworkId, SidecarId: sidecarId, Role: self.request.Role,
		PricePerHourNanoUsd: self.request.PricePerHourNanoUsd, Shape: self.request.Shape,
		Authorization: &EnclaveAuthorization{ApprovalId: sidecar.NewId()},
		Spec:          testEnclaveLaunchSpec(self.t, ref, sidecarId, self.request.Role, self.orchestrator.settings.Enclave.Formats),
	}
	testPrepareEnclaveApproval(self.t, request)
	return request
}

// The MCP enclave of the scene's network, which has no person, born of an agent's call and running.
func (self *testMcpEnclaveScene) agentEnclave() EnclaveIncarnation {
	self.t.Helper()
	self.accounts.ready(self.request.NetworkId, true)
	status, err := self.broker.Create(self.t.Context(), self.birthArgs(sidecar.NewId().String()))
	if err != nil {
		self.t.Fatal(err)
	}
	self.run(status.Record.Ref)
	return status.Record.Ref
}

// A device's launch in the scene's network, of a new enclave.
func (self *testMcpEnclaveScene) deviceLaunch() (EnclaveIncarnation, *EnclaveLaunchRequest) {
	self.t.Helper()
	ref := EnclaveIncarnation{NetworkId: self.request.NetworkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	return ref, self.launch(ref)
}

// The MCP enclave the scene's network's row names, as the broker authenticates its running incarnation: the network's
// ordinary first device, which no agents' enclave is.
func (self *testMcpEnclaveScene) runningCaller() *ComputeCaller {
	self.t.Helper()
	row, err := self.mcpStore.Read(self.t.Context(), self.request.NetworkId)
	if err != nil {
		self.t.Fatal(err)
	}
	return &ComputeCaller{
		NetworkId: row.NetworkId, SidecarId: row.SidecarId, MemberId: sidecar.NewId(), Consented: true,
	}
}

// A successor's launch in the scene's network, of a new enclave, as the running incarnation asks for it: its own B,
// and no approval.
func (self *testMcpEnclaveScene) successorLaunch() (EnclaveIncarnation, *EnclaveLaunchRequest) {
	self.t.Helper()
	sponsor := self.runningCaller().SidecarId
	ref := EnclaveIncarnation{NetworkId: self.request.NetworkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	return ref, &EnclaveLaunchRequest{
		NetworkId: ref.NetworkId, SidecarId: sponsor, Role: self.request.Role,
		PricePerHourNanoUsd: self.request.PricePerHourNanoUsd, Shape: self.request.Shape,
		Spec: testEnclaveLaunchSpec(self.t, ref, sponsor, self.request.Role, self.orchestrator.settings.Enclave.Formats),
	}
}

// A person's MCP enclave running in a network of its own.
func (self *testMcpEnclaveScene) personEnclave() EnclaveIncarnation {
	self.t.Helper()
	ref := EnclaveIncarnation{NetworkId: sidecar.NewId(), EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	self.accounts.ready(ref.NetworkId, false)
	if _, err := self.broker.Create(self.t.Context(), &McpEnclaveCreateArgs{
		NetworkId: ref.NetworkId, Provider: ComputeProviderIdCathedral, Launch: self.launch(ref), EnclaveSidecarId: sidecar.NewId(),
	}); err != nil {
		self.t.Fatal(err)
	}
	self.run(ref)
	return ref
}

// Launches a new successor, which must be taken.
func (self *testMcpEnclaveScene) successor() EnclaveIncarnation {
	self.t.Helper()
	ref, launch := self.successorLaunch()
	if _, err := self.broker.Successor(self.t.Context(), self.runningCaller(), launch, sidecar.NewId()); err != nil {
		self.t.Fatal(err)
	}
	return ref
}

// Starts the incarnation after ref beside the broker, as a sponsor's device does by compute/v1/enclaves, and as a wake
// whose row was not written leaves it, and runs it.
func (self *testMcpEnclaveScene) restart(ref EnclaveIncarnation) (EnclaveIncarnation, sidecar.Id) {
	self.t.Helper()
	ref.Incarnation++
	launch := self.launch(ref)
	if _, err := self.orchestrator.Start(self.t.Context(), launch); err != nil {
		self.t.Fatal(err)
	}
	self.run(ref)
	return ref, launch.SidecarId
}

// Requires that exactly refs of the scene's enclaves are starting or running, each of them charged or about to be.
func (self *testMcpEnclaveScene) requireLive(refs ...EnclaveIncarnation) {
	self.t.Helper()
	for ref, record := range self.store.records {
		if live := record.State <= enclaveRunning; live != slices.Contains(refs, ref) {
			self.t.Errorf("%+v is %s, among %d that may run", ref, record.State, len(refs))
		}
	}
}

// Holds enclaveId's lease, as its interval meter does, until the answer is called.
func (self *testMcpEnclaveScene) holdLease(enclaveId sidecar.Id) func() {
	self.t.Helper()
	lease, err := self.orchestrator.tryLease(self.t.Context(), enclaveId)
	if err != nil || lease == nil {
		self.t.Fatalf("no lease: %v", err)
	}
	return func() { self.orchestrator.releaseLease(self.t.Context(), lease) }
}

// The orchestrator, with an act of another caller's just before it holds a launch, or a removal.
type testMcpEnclaveRacingLauncher struct {
	McpEnclaveLauncher
	beforeCreate func()
	beforeDelete func()
}

func (self *testMcpEnclaveRacingLauncher) Delete(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	if act := self.beforeDelete; act != nil {
		self.beforeDelete = nil
		act()
	}
	return self.McpEnclaveLauncher.Delete(ctx, ref)
}

func (self *testMcpEnclaveRacingLauncher) Create(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error) {
	if act := self.beforeCreate; act != nil {
		self.beforeCreate = nil
		act()
	}
	return self.McpEnclaveLauncher.Create(ctx, request)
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

// AGENT-7 (§51.6): a retried birth answers the enclave its first try launched, on the terms that one was launched on,
// though the price or the policy's image moved in between. A try that launched nothing holds a retry to no older terms.
func TestMcpEnclaveBirthRetriedOnMovedTerms(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	scene.accounts.ready(scene.request.NetworkId, true)
	first := scene.birthArgs("first")
	scene.orchestrator.chainStop = &testEnclaveChainStop{stopped: true}
	if _, err := scene.broker.Create(t.Context(), first); !errors.Is(err, ErrEnclavePaused) || len(scene.store.records) != 0 {
		t.Fatalf("a paused birth answered %v with %d records", err, len(scene.store.records))
	}

	scene.orchestrator.chainStop = &testEnclaveChainStop{}
	dearer := scene.birthArgs("first")
	dearer.Birth.PricePerHourNanoUsd++
	born, err := scene.broker.Create(t.Context(), dearer)
	if err != nil || born.Record.PricePerHourNanoUsd != dearer.Birth.PricePerHourNanoUsd || scene.provider.createCount != 1 {
		t.Fatalf("a birth retried after a pause: %+v, %v, %d rooms", born, err, scene.provider.createCount)
	}

	newer := scene.birthArgs("first")
	newer.Birth.ImageVersion = "synthetic-2"
	for _, moved := range []*McpEnclaveCreateArgs{first, newer} {
		replay, err := scene.broker.Create(t.Context(), moved)
		if err != nil || replay.Row == nil || !replay.Starting || replay.Record.Ref != born.Record.Ref ||
			replay.Record.PricePerHourNanoUsd != dearer.Birth.PricePerHourNanoUsd || replay.Record.BootstrapSha256 != born.Record.BootstrapSha256 {
			t.Errorf("a birth retried on moved terms: %+v, %v", replay, err)
		}
	}
	if count, _ := scene.broker.CreatedCount(t.Context()); count != 1 || len(scene.store.records) != 1 || scene.provider.createCount != 1 {
		t.Fatalf("one birth counted %d, with %d records and %d rooms", count, len(scene.store.records), scene.provider.createCount)
	}
}

// The broker's launch for an agent's birth in the scene's network, as Create makes it once the row is claimed.
func (self *testMcpEnclaveScene) birthRequest(provider ComputeProviderId) *EnclaveLaunchRequest {
	self.t.Helper()
	birth := self.birthArgs("first").Birth
	request, err := self.broker.birthRequest(self.request.NetworkId, provider, &McpEnclaveRow{
		NetworkId: self.request.NetworkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1, SidecarId: sidecar.NewId(),
		AgentOnly: true, BirthKey: mcpEnclaveBirthKey(birth),
	}, birth)
	if err != nil {
		self.t.Fatal(err)
	}
	return request
}

// AGENT-7 (§51.6): the agent's call authorizes exactly the launch it asks for. On any other terms the orchestrator
// refuses it as it refuses a launch past its approval: nothing is recorded, held, reserved or sent to a provider.
func TestMcpEnclaveBirthIsExactlyItsCall(t *testing.T) {
	changes := []string{"", "shape", "price", "terms", "provider", "egress", "enclave", "network", "bootstrap", "call", "action", "month", "kept", "role"}
	for _, change := range changes {
		scene := newTestMcpEnclaveScene(t)
		calls := []string{}
		scene.orchestrator.monthly = &testEnclaveMonthReserve{calls: &calls}
		holds := scene.orchestrator.firstHold.(*testEnclaveFirstHold)
		formats := scene.orchestrator.settings.Enclave.Formats
		request := scene.birthRequest(ComputeProviderIdCathedral)
		switch change {
		case "shape":
			request.Shape = &ComputeProviderShape{ShapeId: "cpu-4", Label: sidecar.ComputeLabelNone}
			request.Spec.ShapeId = "cpu-4"
		case "price":
			request.PricePerHourNanoUsd++
		case "terms":
			// a launch and an action that agree, on a price the call did not name
			request.PricePerHourNanoUsd++
			ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: request.Spec.EnclaveId, Incarnation: 1}
			action, err := mcpEnclaveCallAction(ref, ComputeProviderIdCathedral, request.Shape, request.PricePerHourNanoUsd, request.Egress)
			if err != nil {
				t.Fatal(err)
			}
			request.ApprovedAction = action
		case "provider":
			request = scene.birthRequest(ComputeProviderIdReference)
		case "egress":
			request.Egress = sidecar.EnclaveEgressNone
		case "enclave":
			ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
			request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, formats)
		case "network":
			request.NetworkId = sidecar.NewId()
			ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: request.Spec.EnclaveId, Incarnation: 1}
			request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, formats)
		case "bootstrap":
			// the launch's own enclave, told of another broker
			bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
				EnclaveId: request.Spec.EnclaveId, Incarnation: 1, NetworkId: request.NetworkId, SidecarId: request.SidecarId,
				Role: request.Role, ImageVersion: request.Spec.ImageVersion, BrokerUrl: "https://other-broker.example",
				PayloadRootSha256: make([]byte, sha256.Size),
			}, formats)
			if err != nil {
				t.Fatal(err)
			}
			bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
			request.Spec.Bootstrap, request.Spec.BootstrapSha256 = bootstrap, bootstrapSha256[:]
		case "call":
			request.birthKey = mcpEnclaveBirthKey(scene.birthArgs("second").Birth)
		case "action":
			request.ApprovedAction = nil
		case "month":
			request.ReserveMonth = new(true)
		case "kept":
			request.Kept = true
		case "role":
			request.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		}
		record, err := scene.orchestrator.Create(t.Context(), request)
		if change == "" {
			if err != nil || record.State != enclaveCreating || scene.provider.createCount != 1 || len(calls) != 0 {
				t.Fatalf("the call's own launch: %+v, %v, %d rooms, months %v", record, err, scene.provider.createCount, calls)
			}
			continue
		}
		if !errors.Is(err, ErrEnclaveInvalid) || len(scene.store.records) != 0 || scene.provider.createCount != 0 || holds.holds != 0 || len(calls) != 0 {
			t.Errorf("another %s: %v, %d records, %d rooms, %d holds, months %v", change, err, len(scene.store.records), scene.provider.createCount, holds.holds, calls)
		}
	}
}

// §51.6 and §51.7: a network with a person starts its MCP enclave on that person's approval alone. A launch with none is
// refused, and so is one that shows an agent's call in its place, which no parser takes as an approval.
func TestMcpEnclaveWithAPersonNeedsTheirApproval(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	scene.accounts.ready(scene.request.NetworkId, false)
	birth := scene.birthRequest(ComputeProviderIdCathedral)
	unapproved := *birth
	unapproved.Authorization, unapproved.ApprovedAction, unapproved.birthKey = nil, nil, [sha256.Size]byte{}
	call := *birth
	call.birthKey = [sha256.Size]byte{}
	named := call
	approvalId := named.Authorization.ApprovalId
	named.Authorization = &EnclaveAuthorization{
		ApprovalId: approvalId, EffectKey: sidecar.ApprovalEffectKey(approvalId, sidecar.ApprovalActionId(approvalId, named.ApprovedAction)),
	}
	for name, launch := range map[string]*EnclaveLaunchRequest{"no approval": &unapproved, "an agent's call": &call, "a call keyed as an approval": &named} {
		args := scene.launchArgs()
		args.Launch = launch
		if _, err := scene.broker.Create(t.Context(), args); !errors.Is(err, ErrEnclaveInvalid) {
			t.Errorf("%s answered %v", name, err)
		}
	}
	if len(scene.store.records) != 0 || scene.provider.createCount != 0 {
		t.Fatalf("%d records and %d rooms with no approval", len(scene.store.records), scene.provider.createCount)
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
	lasting := agent.agentEnclave()
	agent.clock.Advance(24 * time.Hour)
	if stopped, err := agent.broker.IdleSweep(t.Context()); err != nil || stopped != 0 {
		t.Fatalf("an agent-only network's enclave idle-stopped: %d, %v", stopped, err)
	}
	if record, _ := agent.orchestrator.Read(t.Context(), lasting); record.State != enclaveRunning {
		t.Fatalf("the agent-only enclave is %s after a day idle", record.State)
	}
}

// AGENT-8 step 2, the broker's half (§51.6, D-AG-5): make before break in an agent-only network. The successor is
// another enclave of the network beside the running one, counted nowhere; once admitted the row names it and the
// predecessor is stopped and deleted. A network with a person has no such replacement.
func TestMcpEnclaveMakeBeforeBreak(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	predecessor := scene.agentEnclave()

	successorRef, launch := scene.successorLaunch()
	successorSidecarId := sidecar.NewId()
	caller := scene.runningCaller()
	if _, err := scene.broker.Successor(t.Context(), caller, launch, successorSidecarId); err != nil {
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
	if _, err := scene.broker.Successor(t.Context(), caller, launch, successorSidecarId); !errors.Is(err, ErrMcpEnclaveNotAgentOnly) {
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
	otherArgs := scene.launchArgs()
	otherArgs.Launch = scene.launch(EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1})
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
	if _, err := broker.Create(t.Context(), second.launchArgs()); err != nil {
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

// The idle sweep passes enclaves that stopped long ago, however many there are: it once read its whole page of them
// and never reached the one behind that runs, and is charged.
func TestMcpEnclaveIdleSweepPassesStoppedEnclaves(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	scene.broker.settings.IdleSweepMaxCount = 1
	ended := scene.personEnclave()
	if _, err := scene.broker.Stop(t.Context(), ended.NetworkId); err != nil {
		t.Fatal(err)
	}
	scene.clock.Advance(time.Hour)
	idle := scene.personEnclave()
	scene.clock.Advance(scene.broker.settings.IdleStopAfter + time.Minute)
	if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != 1 {
		t.Fatalf("stopped %d behind a stopped enclave: %v", stopped, err)
	}
	if record, _ := scene.orchestrator.Read(t.Context(), idle); record.State != enclaveStopped {
		t.Fatalf("the idle enclave is %s", record.State)
	}
}

// An idle stop that meets the enclave's lease is made again by the next sweep, and holds off no other enclave's. Until
// then a session finds its enclave running, and after it the next one wakes it. The sweep once passed a marked
// enclave for good, which ran on, charged, with every wake refused.
func TestMcpEnclaveIdleStopIsMadeAgain(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	other := scene.personEnclave()
	held := scene.personEnclave()
	scene.clock.Advance(time.Minute)
	if _, err := scene.broker.Session(t.Context(), other.NetworkId, nil); err != nil {
		t.Fatal(err)
	}
	scene.clock.Advance(scene.broker.settings.IdleStopAfter + time.Minute)
	release := scene.holdLease(held.EnclaveId)
	if stopped, err := scene.broker.IdleSweep(t.Context()); !errors.Is(err, ErrEnclaveLease) || stopped != 1 {
		t.Fatalf("stopped %d beside a held lease: %v", stopped, err)
	}
	release()
	scene.requireLive(held)

	wake := scene.launch(EnclaveIncarnation{NetworkId: held.NetworkId, EnclaveId: held.EnclaveId, Incarnation: 2})
	status, err := scene.broker.Session(t.Context(), held.NetworkId, wake)
	if err != nil || status.Starting || status.Record == nil || status.Record.Ref != held || status.Record.State != enclaveRunning {
		t.Fatalf("a session on the enclave that still runs: %+v, %v", status, err)
	}
	if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != 0 {
		t.Fatalf("stopped %d just after a session: %v", stopped, err)
	}
	scene.clock.Advance(scene.broker.settings.IdleStopAfter + time.Minute)
	if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != 1 {
		t.Fatalf("stopped %d once the lease was free: %v", stopped, err)
	}
	scene.requireLive()
	status, err = scene.broker.Session(t.Context(), held.NetworkId, wake)
	if err != nil || !status.Starting || status.Row.Incarnation != 2 || status.Row.IdleStopped {
		t.Fatalf("the wake after the stop: %+v, %v", status, err)
	}
}

// A session that comes while an idle stop's room is not gone yet waits for the wake, which no incarnation can start
// before, and is not refused.
func TestMcpEnclaveSessionWaitsForAStoppingRoom(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	idle := scene.personEnclave()
	scene.clock.Advance(scene.broker.settings.IdleStopAfter + time.Minute)
	scene.provider.deletePending = true
	if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != 1 {
		t.Fatalf("stopped %d: %v", stopped, err)
	}
	wake := scene.launch(EnclaveIncarnation{NetworkId: idle.NetworkId, EnclaveId: idle.EnclaveId, Incarnation: 2})
	status, err := scene.broker.Session(t.Context(), idle.NetworkId, wake)
	if err != nil || !status.Starting || status.RetryAfter != scene.broker.settings.StartingRetryAfter || status.Row.Incarnation != 1 {
		t.Fatalf("a session beside a room that stops: %+v, %v", status, err)
	}
	scene.provider.deletePending = false
	if record, err := scene.orchestrator.Reconcile(t.Context(), idle); err != nil || record.State != enclaveStopped {
		t.Fatalf("the room's end: %+v, %v", record, err)
	}
	status, err = scene.broker.Session(t.Context(), idle.NetworkId, wake)
	if err != nil || !status.Starting || status.Row.Incarnation != 2 {
		t.Fatalf("the wake once the room is gone: %+v, %v", status, err)
	}
}

// The broker acts on the incarnation that runs, also where it started beside the broker or its wake's row was lost. The
// row once named the ended one for good: the sweep never stopped the enclave, which ran on, charged, a stop and the
// status met the ended one, a wake was refused, and a delete was too.
func TestMcpEnclaveFollowsAnIncarnationStartedBesideIt(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	idleAfter := scene.broker.settings.IdleStopAfter + time.Minute
	sweep := func(want int) {
		t.Helper()
		if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != want {
			t.Fatalf("stopped %d, want %d: %v", stopped, want, err)
		}
	}
	ref := scene.personEnclave()
	networkId := ref.NetworkId
	scene.clock.Advance(idleAfter)
	sweep(1)

	// it is idle from its start, not from a session before it
	ref, _ = scene.restart(ref)
	sweep(0)
	scene.requireLive(ref)
	scene.clock.Advance(idleAfter)
	sweep(1)
	scene.requireLive()
	row, err := scene.mcpStore.Read(t.Context(), networkId)
	if err != nil || row.Incarnation != ref.Incarnation || !row.IdleStopped {
		t.Fatalf("the row after the second idle stop: %+v, %v", row, err)
	}

	// a session finds it, whatever start it brings
	ref, sidecarId := scene.restart(ref)
	status, err := scene.broker.Session(t.Context(), networkId, scene.launch(ref))
	if err != nil || status.Starting || status.Record == nil || status.Record.Ref != ref || status.Record.State != enclaveRunning ||
		status.Row.Incarnation != ref.Incarnation || status.Row.SidecarId != sidecarId || status.Row.IdleStopped {
		t.Fatalf("a session on the restarted enclave: %+v, %v", status, err)
	}

	// so do the sponsor's stop, the status and the delete
	for _, act := range []string{"stop", "status", "delete"} {
		if _, err := scene.orchestrator.Stop(t.Context(), ref); err != nil {
			t.Fatal(err)
		}
		ref, _ = scene.restart(ref)
		var err error
		switch act {
		case "stop":
			status, err = scene.broker.Stop(t.Context(), networkId)
			scene.requireLive()
		case "status":
			status, err = scene.broker.Status(t.Context(), networkId)
			scene.requireLive(ref)
		case "delete":
			err = scene.broker.Delete(t.Context(), networkId)
			scene.requireLive()
		}
		if err != nil || act != "delete" && status.Record.Ref != ref {
			t.Fatalf("%s: %+v, %v", act, status, err)
		}
	}

	// and a replacement, of the enclave it leaves behind
	agent := newTestMcpEnclaveScene(t)
	predecessor := agent.agentEnclave()
	successor := agent.successor()
	if _, err := agent.orchestrator.Stop(t.Context(), predecessor); err != nil {
		t.Fatal(err)
	}
	predecessor, _ = agent.restart(predecessor)
	agent.requireLive(predecessor, successor)
	if _, err := agent.broker.Replaced(t.Context(), successor.NetworkId, successor.EnclaveId); err != nil {
		t.Fatal(err)
	}
	agent.requireLive(successor)
}

// A wake whose room its provider refused does not end the waking: the next session wakes the enclave with the
// incarnation after it, and no later wake is refused for that one.
func TestMcpEnclaveWakesAgainAfterAWakeThatFailed(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	ref := scene.personEnclave()
	scene.clock.Advance(scene.broker.settings.IdleStopAfter + time.Minute)
	if stopped, err := scene.broker.IdleSweep(t.Context()); err != nil || stopped != 1 {
		t.Fatalf("stopped %d: %v", stopped, err)
	}
	ref.Incarnation++
	scene.provider.createErr = ErrCathedralRefused
	if _, err := scene.broker.Session(t.Context(), ref.NetworkId, scene.launch(ref)); !errors.Is(err, ErrEnclaveProvider) {
		t.Fatalf("a wake its provider refused: %v", err)
	}
	scene.provider.createErr = nil
	status, err := scene.broker.Status(t.Context(), ref.NetworkId)
	if err != nil || status.Record.Ref != ref || status.Record.State != enclaveFailed || !status.Row.IdleStopped {
		t.Fatalf("the status after it: %+v, %v", status, err)
	}
	ref.Incarnation++
	status, err = scene.broker.Session(t.Context(), ref.NetworkId, scene.launch(ref))
	if err != nil || !status.Starting || status.Record.Ref != ref || status.Row.Incarnation != ref.Incarnation || status.Row.IdleStopped {
		t.Fatalf("the next wake: %+v, %v", status, err)
	}
}

// A successor that never ran gives its place to the next one: its provider refused the room, the orchestrator refused
// the launch, or the room failed. It once held the place for good, so the enclave could not be replaced.
func TestMcpEnclaveSuccessorThatEndedIsReplaced(t *testing.T) {
	for label, end := range map[string]func(scene *testMcpEnclaveScene, ref EnclaveIncarnation, launch *EnclaveLaunchRequest) error{
		"its room refused": func(scene *testMcpEnclaveScene, ref EnclaveIncarnation, launch *EnclaveLaunchRequest) error {
			scene.provider.createErr = ErrCathedralRefused
			defer func() { scene.provider.createErr = nil }()
			_, err := scene.broker.Successor(t.Context(), scene.runningCaller(), launch, sidecar.NewId())
			return err
		},
		"its launch refused": func(scene *testMcpEnclaveScene, ref EnclaveIncarnation, launch *EnclaveLaunchRequest) error {
			launch.PricePerHourNanoUsd = 0
			_, err := scene.broker.Successor(t.Context(), scene.runningCaller(), launch, sidecar.NewId())
			return err
		},
		"its room failed": func(scene *testMcpEnclaveScene, ref EnclaveIncarnation, launch *EnclaveLaunchRequest) error {
			if _, err := scene.broker.Successor(t.Context(), scene.runningCaller(), launch, sidecar.NewId()); err != nil {
				t.Fatal(err)
			}
			if _, err := scene.orchestrator.Transition(t.Context(), ref, enclaveFailed); err != nil {
				t.Fatal(err)
			}
			return ErrEnclaveProvider
		},
	} {
		scene := newTestMcpEnclaveScene(t)
		running := scene.agentEnclave()
		failed, launch := scene.successorLaunch()
		if err := end(scene, failed, launch); err == nil {
			t.Fatalf("%s: launched", label)
		}
		next := scene.successor()
		scene.requireLive(running, next)
		if row, err := scene.mcpStore.Read(t.Context(), next.NetworkId); err != nil || row.SuccessorEnclaveId != next.EnclaveId {
			t.Fatalf("%s: the row names %+v, %v", label, row, err)
		}
		// one that starts keeps its place
		_, otherLaunch := scene.successorLaunch()
		if _, err := scene.broker.Successor(t.Context(), scene.runningCaller(), otherLaunch, sidecar.NewId()); !errors.Is(err, ErrMcpEnclaveExists) {
			t.Fatalf("%s: a second successor beside one that starts: %v", label, err)
		}
		scene.requireLive(running, next)
	}
}

// A replacement whose predecessor could not be removed keeps its name until a repeat, or the next successor, removes
// it. The row once forgot it, and it ran on, charged.
func TestMcpEnclaveReplacementRemovesItsPredecessor(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	predecessor := scene.agentEnclave()
	networkId := predecessor.NetworkId
	successor := scene.successor()
	scene.run(successor)
	release := scene.holdLease(predecessor.EnclaveId)
	if row, err := scene.broker.Replaced(t.Context(), networkId, successor.EnclaveId); !errors.Is(err, ErrEnclaveLease) ||
		row.EnclaveId != successor.EnclaveId || row.PredecessorEnclaveId != predecessor.EnclaveId || row.PredecessorIncarnation != 1 {
		t.Fatalf("a replacement beside a held lease: %+v, %v", row, err)
	}
	next, launch := scene.successorLaunch()
	if _, err := scene.broker.Successor(t.Context(), scene.runningCaller(), launch, sidecar.NewId()); !errors.Is(err, ErrEnclaveLease) {
		t.Fatalf("a successor before the last replacement ended: %v", err)
	}
	release()
	// the second repeat finds nothing left to do
	for range 2 {
		row, err := scene.broker.Replaced(t.Context(), networkId, successor.EnclaveId)
		if err != nil || row.EnclaveId != successor.EnclaveId || row.PredecessorEnclaveId != (sidecar.Id{}) || row.PredecessorIncarnation != 0 {
			t.Fatalf("a repeated replacement: %+v, %v", row, err)
		}
		scene.requireLive(successor)
	}
	if _, err := scene.broker.Replaced(t.Context(), networkId, next.EnclaveId); !errors.Is(err, ErrMcpEnclaveInvalid) {
		t.Fatalf("a replacement by an enclave never recorded: %v", err)
	}
}

// A person attaching while a successor starts leaves one enclave, not two: the replacement still ends.
func TestMcpEnclaveReplacementEndsAfterAPersonAttaches(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	predecessor := scene.agentEnclave()
	successor := scene.successor()
	scene.run(successor)
	if _, err := scene.broker.PersonAttached(t.Context(), predecessor.NetworkId); err != nil {
		t.Fatal(err)
	}
	if _, err := scene.broker.Replaced(t.Context(), predecessor.NetworkId, sidecar.NewEnclaveId()); !errors.Is(err, ErrMcpEnclaveNotAgentOnly) {
		t.Fatalf("a replacement that never began: %v", err)
	}
	row, err := scene.broker.Replaced(t.Context(), predecessor.NetworkId, successor.EnclaveId)
	if err != nil || row.EnclaveId != successor.EnclaveId || row.AgentOnly {
		t.Fatalf("the replacement: %+v, %v", row, err)
	}
	scene.requireLive(successor)
}

// A delete ends every enclave the network's row names: a successor that starts, or a predecessor not removed yet.
func TestMcpEnclaveDeleteEndsItsReplacementToo(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		scene := newTestMcpEnclaveScene(t)
		predecessor := scene.agentEnclave()
		successor := scene.successor()
		if replaced {
			release := scene.holdLease(predecessor.EnclaveId)
			if _, err := scene.broker.Replaced(t.Context(), predecessor.NetworkId, successor.EnclaveId); !errors.Is(err, ErrEnclaveLease) {
				t.Fatalf("a replacement beside a held lease: %v", err)
			}
			release()
		}
		if err := scene.broker.Delete(t.Context(), predecessor.NetworkId); err != nil {
			t.Fatalf("replaced %v: %v", replaced, err)
		}
		scene.requireLive()
		if row, err := scene.mcpStore.Read(t.Context(), predecessor.NetworkId); !errors.Is(err, ErrMcpEnclaveNotFound) {
			t.Fatalf("replaced %v: the row after its delete %+v, %v", replaced, row, err)
		}
	}
}

// A replacement that begins or ends while its network's enclave is deleted leaves no enclave the row does not name, and
// no row a delete said it freed.
func TestMcpEnclaveDeleteBesideAReplacement(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.agentEnclave().NetworkId
	launcher := &testMcpEnclaveRacingLauncher{McpEnclaveLauncher: scene.orchestrator}
	scene.broker.launcher = launcher
	var began EnclaveIncarnation
	launcher.beforeDelete = func() { began = scene.successor() }
	if err := scene.broker.Delete(t.Context(), networkId); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("a delete a replacement began beside: %v", err)
	}
	if row, err := scene.mcpStore.Read(t.Context(), networkId); err != nil || row.SuccessorEnclaveId != began.EnclaveId {
		t.Fatalf("the row names %+v, %v", row, err)
	}
	if err := scene.broker.Delete(t.Context(), networkId); err != nil {
		t.Fatalf("the delete's repeat: %v", err)
	}
	scene.requireLive()

	scene.agentEnclave()
	ended := scene.successor()
	launcher.beforeDelete = func() {
		if _, err := scene.broker.Replaced(t.Context(), networkId, ended.EnclaveId); err != nil {
			t.Error(err)
		}
	}
	if err := scene.broker.Delete(t.Context(), networkId); err != nil {
		t.Fatalf("a delete a replacement ended beside: %v", err)
	}
	scene.requireLive()
	if row, err := scene.mcpStore.Read(t.Context(), networkId); !errors.Is(err, ErrMcpEnclaveNotFound) {
		t.Fatalf("the row after its delete %+v, %v", row, err)
	}
}

// A launch the orchestrator refused before it held it leaves a row a delete can free, so the network may make another.
func TestMcpEnclaveDeleteFreesARefusedLaunch(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	scene.accounts.ready(networkId, false)
	args := scene.launchArgs()
	refused := *scene.request
	refused.PricePerHourNanoUsd = 0
	args.Launch = &refused
	if _, err := scene.broker.Create(t.Context(), args); !errors.Is(err, ErrEnclaveInvalid) {
		t.Fatalf("a launch at no price: %v", err)
	}
	if err := scene.broker.Delete(t.Context(), networkId); err != nil {
		t.Fatal(err)
	}
	ref, launch := scene.deviceLaunch()
	args.Launch = launch
	if _, err := scene.broker.Create(t.Context(), args); err != nil {
		t.Fatalf("a create after the delete: %v", err)
	}
	scene.requireLive(ref)
}

// A launch whose place was deleted, or went to another enclave or successor, before the orchestrator held it does not
// run on with no row naming it.
func TestMcpEnclaveLaunchThatLostItsPlaceEnds(t *testing.T) {
	scene := newTestMcpEnclaveScene(t)
	networkId := scene.request.NetworkId
	scene.accounts.ready(networkId, true)
	launcher := &testMcpEnclaveRacingLauncher{McpEnclaveLauncher: scene.orchestrator}
	scene.broker.launcher = launcher
	launcher.beforeCreate = func() {
		if err := scene.broker.Delete(t.Context(), networkId); err != nil {
			t.Error(err)
		}
	}
	if _, err := scene.broker.Create(t.Context(), scene.launchArgs()); !errors.Is(err, ErrMcpEnclaveNotFound) {
		t.Fatalf("an enclave deleted as it launched: %v", err)
	}
	scene.requireLive()

	lost, other := scene.launchArgs(), scene.launchArgs()
	_, lost.Launch = scene.deviceLaunch()
	kept, launch := scene.deviceLaunch()
	other.Launch = launch
	launcher.beforeCreate = func() {
		err := scene.broker.Delete(t.Context(), networkId)
		if err == nil {
			_, err = scene.broker.Create(t.Context(), other)
		}
		if err != nil {
			t.Error(err)
		}
	}
	if status, err := scene.broker.Create(t.Context(), lost); !errors.Is(err, ErrMcpEnclaveExists) || status == nil || status.Record.Ref != kept {
		t.Fatalf("an enclave whose place went to another: %+v, %v", status, err)
	}
	scene.requireLive(kept)
	if err := scene.broker.Delete(t.Context(), networkId); err != nil {
		t.Fatal(err)
	}

	running := scene.agentEnclave()
	var next EnclaveIncarnation
	launcher.beforeCreate = func() { next = scene.successor() }
	_, launch = scene.successorLaunch()
	if _, err := scene.broker.Successor(t.Context(), scene.runningCaller(), launch, sidecar.NewId()); !errors.Is(err, ErrMcpEnclaveExists) {
		t.Fatalf("a successor whose place went to another: %v", err)
	}
	scene.requireLive(running, next)
}
