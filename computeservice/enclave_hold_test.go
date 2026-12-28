package computeservice

// An operator's hold on the network's computers (DESIGN-COMPUTE §17.2, §11.11; owner decision 1456): the agents' one is
// stopped as by the person's own Stop and says why, the network's own search and mail computer goes on and starts again
// during the hold, and a hold that ended stops nothing. The stores' own queries are server/computet3's.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The lifecycle fake with its one network's hold, which a test sets.
type testEnclaveHoldStore struct {
	*testEnclaveLifecycleStore

	stateLock sync.Mutex
	held      bool
	err       error
}

func (self *testEnclaveHoldStore) set(held bool, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held, self.err = held, err
}

func (self *testEnclaveHoldStore) read() (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held, self.err
}

func (self *testEnclaveHoldStore) heldIncarnations(ctx context.Context, network *sidecar.Id, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error) {
	held, err := self.read()
	record := self.record
	if err != nil || !held || record == nil || network != nil && *network != record.Ref.NetworkId ||
		record.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || record.State < enclaveRequested || enclaveRunning < record.State {
		return nil, err
	}
	return []EnclaveIncarnation{record.Ref}, nil
}

func (self *testEnclaveHoldStore) holdStands(ctx context.Context, network sidecar.Id) (bool, error) {
	return self.read()
}

// One created agents' room under a store that knows holds.
func newTestEnclaveHold(t *testing.T) (*EnclaveOrchestrator, *testEnclaveHoldStore, *testEnclaveLifecycleProvider, *EnclaveRecord) {
	t.Helper()
	rooms, lifecycle, provider, _, _, request := newTestEnclaveLifecycle(t)
	store := &testEnclaveHoldStore{testEnclaveLifecycleStore: lifecycle}
	rooms.store = store
	rooms.holdCursor, rooms.balanceCursor = new(atomic.Pointer[EnclaveIncarnation]), new(atomic.Pointer[EnclaveIncarnation])
	created, err := rooms.Create(t.Context(), request)
	if err != nil || created.State != enclaveCreating {
		t.Fatalf("create: %+v, %v", created, err)
	}
	return rooms, store, provider, created
}

// A pass stops the held network's room, once, and its card says the hold, in words that name no class. When the hold
// ends the card is an ordinary stopped one. A pass with no hold stops nothing.
func TestAHoldStopsTheNetworksComputers(t *testing.T) {
	rooms, store, provider, created := newTestEnclaveHold(t)
	broker, err := NewEnclaveBroker(rooms, &testEnclaveBrokerAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	pass := func() *EnclaveRecord {
		t.Helper()
		if err := rooms.ReconcileHoldStops(t.Context()); err != nil {
			t.Fatal(err)
		}
		row, err := rooms.Read(t.Context(), created.Ref)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	if row := pass(); row.State != enclaveCreating || provider.deleteCount != 0 {
		t.Fatalf("a network nobody holds: %+v", row)
	}
	store.set(true, nil)
	row := pass()
	if row.State != enclaveStopped || !row.VmGone || !row.RemovedTime.IsZero() || provider.deleteCount != 1 {
		t.Fatalf("held: %+v, %d deletes", row, provider.deleteCount)
	}
	if failure := broker.failure(t.Context(), row); failure != sidecar.EnclaveFailureHold {
		t.Fatalf("its card says %q", failure)
	}
	if pass(); provider.deleteCount != 1 {
		t.Fatal("a stopped room was stopped again")
	}
	indexer := *row
	indexer.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	if failure := broker.failure(t.Context(), &indexer); failure != "" {
		t.Fatalf("the indexer's card says %q", failure)
	}
	store.set(false, errors.New("the store is away"))
	if failure := broker.failure(t.Context(), row); failure != "" {
		t.Fatalf("with the hold unread its card says %q", failure)
	}
	store.set(false, nil)
	if failure := broker.failure(t.Context(), row); failure != "" {
		t.Fatalf("after the hold its card says %q", failure)
	}
}

// The network's own search and mail computer runs on under a hold.
func TestAHoldLeavesTheIndexerRunning(t *testing.T) {
	rooms, store, provider, created := newTestEnclaveHold(t)
	store.record.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	store.set(true, nil)
	if err := rooms.ReconcileHoldStops(t.Context()); err != nil {
		t.Fatal(err)
	}
	if row, err := rooms.Read(t.Context(), created.Ref); err != nil || row.State != enclaveCreating || provider.deleteCount != 0 {
		t.Fatalf("the held network's indexer: %+v, %v", row, err)
	}
}

// Under a hold the start of the stored indexer passes the admission, and no other: not an agents' computer, one the
// network has not, or a first create. A store that can't say which it is refuses.
func TestAHoldAdmitsTheIndexersStartAlone(t *testing.T) {
	rooms, store, _, created := newTestEnclaveHold(t)
	broker, err := NewEnclaveBroker(rooms, &testEnclaveBrokerAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	counting := &countingComputeHandler{}
	fixture := newComputeFixture(t, &computeFixtureOptions{
		handlers: countingComputeHandlers(counting), approvalGate: &fakeComputeApprovalGate{},
		editDeps: func(deps *ComputeEngineDeps) { deps.enclaves = broker },
	})
	enclaveId := created.Ref.EnclaveId
	store.record.Ref.NetworkId = fixture.networkId
	store.records[store.record.Ref] = store.record
	start := func(id sidecar.Id) string { return "/v1/enclaves/" + sidecar.EvsKeyId(id) + "/start" }
	key := map[string]string{ComputeIdempotencyKeyHeader: "effect-key-1"}
	refused := func(path string) {
		t.Helper()
		before := counting.count()
		recorder := fixture.serve(http.MethodPost, path, fixture.token(), "", key)
		requireComputeRefusal(t, recorder, http.StatusForbidden, ComputeRefusalSuspended)
		if reason := testComputeRefusalReason(recorder); reason != ComputeSuspendedReasonHold || counting.count() != before {
			t.Fatalf("%s: reason %q", path, reason)
		}
	}
	testAbuseHoldAct(t, fixture, model.ComputeAbuseHoldReasonMining, true)
	refused(start(enclaveId))
	store.record.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	refused(start(sidecar.NewEnclaveId()))
	refused("/v1/enclaves")
	refused("/v1/infer")
	if recorder := fixture.serve(http.MethodPost, start(enclaveId), fixture.token(), "", key); recorder.Code != http.StatusOK || counting.count() != 1 {
		t.Fatalf("the indexer's start answered %d %s", recorder.Code, recorder.Body.String())
	}
	store.record.RemovedTime = fixture.clock.Now()
	refused(start(enclaveId))

	testAbuseHoldAct(t, fixture, model.ComputeAbuseHoldReasonMining, false)
	if recorder := fixture.serve(http.MethodPost, "/v1/infer", fixture.token(), "", nil); recorder.Code != http.StatusOK {
		t.Fatalf("after the hold: %d", recorder.Code)
	}
}

// The compute block itself stops a held network's rooms as it starts. It asks again before each stop, and stops none
// while a restored deployment's recovery isn't confirmed.
func TestTheComputeBlockStopsHeldComputers(t *testing.T) {
	for _, c := range []struct {
		name     string
		held     bool
		recovery bool
		deletes  int
	}{
		{name: "held", held: true, deletes: 1},
		{name: "ended since the page was read"},
		{name: "in recovery", held: true, recovery: true},
	} {
		func() {
			t.Log(c.name)
			rooms, store, provider, created := newTestEnclaveHold(t)
			rooms.store = &testEnclaveListedStore{testEnclaveHoldStore: store, refs: []EnclaveIncarnation{created.Ref}}
			store.set(c.held, nil)
			broker, err := NewEnclaveBroker(rooms, &testEnclaveBrokerAuthority{})
			if err != nil {
				t.Fatal(err)
			}
			settings := DefaultComputeEngineSettings()
			settings.Providers = testComputeProviderSettings("main", ComputeDeploymentProduction, ComputeProviderIdCathedral)
			fixture := newComputeFixture(t, &computeFixtureOptions{settings: settings, handlers: computeRouteHandlers})
			engine := fixture.engine
			// no room is deleted at a seller that the installation doesn't reach
			engine.providers.statuses = &testEnclaveGatedStatuses{}
			seller, ok := engine.providers.adapters[ComputeProviderIdCathedral].(*CathedralEnclaveProvider)
			if !ok {
				t.Fatal("the engine has no adapter of the rooms' seller")
			}
			engine.deps.enclaves = broker
			engine.deps.EnclaveRecoveryHeld = func(context.Context) bool { return c.recovery }
			rooms.installation = &enclaveBrokerInstallation{engine: engine, provider: seller}
			// a turn of a length that no other timer has: both loops wait for their next one, so the first is over
			rooms.settings.BalanceStopInterval = 1234567 * time.Microsecond
			next := fixture.clock.Now().Add(rooms.settings.BalanceStopInterval)
			engine.startEnclaveStops()
			for {
				pending, added := fixture.clock.WatchTimers()
				if len(slices.DeleteFunc(pending, func(at time.Time) bool { return !at.Equal(next) })) == 2 {
					break
				}
				select {
				case <-added:
				case <-t.Context().Done():
					t.Fatal("the block never looked for held computers")
				}
			}
			if provider.deleteCount != c.deletes {
				t.Fatalf("%d rooms were stopped, want %d", provider.deleteCount, c.deletes)
			}
		}()
	}
}

// A page read just before its holds ended.
type testEnclaveListedStore struct {
	*testEnclaveHoldStore
	refs []EnclaveIncarnation
}

func (self *testEnclaveListedStore) heldIncarnations(ctx context.Context, network *sidecar.Id, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error) {
	return self.refs, nil
}

// api's answer to the operator: at once where nothing runs, once the block has begun the stops, or that it hasn't.
func TestTheOperatorsActWaitsForTheStops(t *testing.T) {
	_, store, _, created := newTestEnclaveHold(t)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	network := created.Ref.NetworkId
	settings := &EnclaveHoldWaitSettings{Timeout: time.Second, PollInterval: time.Second}
	held := NewEnclaveHoldWait(settings)
	if err := held.wait(t.Context(), clock, store, network); err != nil {
		t.Fatalf("with nothing to stop: %v", err)
	}
	store.set(true, nil)
	wait := func() chan error {
		done := make(chan error, 1)
		go func() { done <- held.wait(t.Context(), clock, store, network) }()
		if err := clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		return done
	}
	done := wait()
	store.set(false, nil)
	clock.Advance(time.Second)
	if err := <-done; err != nil {
		t.Fatalf("once the stops began: %v", err)
	}
	store.set(true, nil)
	done = wait()
	clock.Advance(time.Second)
	if err := <-done; !errors.Is(err, ErrEnclaveHoldWait) {
		t.Fatalf("with no block stopping them: %v", err)
	}
}

type testEnclaveGatedStatuses struct{}

func (self *testEnclaveGatedStatuses) Statuses(context.Context) (map[ComputeProviderId]ComputeProviderStatus, error) {
	return map[ComputeProviderId]ComputeProviderStatus{ComputeProviderIdCathedral: ComputeProviderStatusGated}, nil
}
