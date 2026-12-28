package computeservice

// compute_provider_prices as a taskworker runs it (provider_prices_run.go): what it does without a policy, with a
// provider that doesn't answer, and with two workers at once.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A run over engy's and saygm's catalogs as the test sets them, a store of versions and a database that keeps every
// statement.
type testPricesRun struct {
	t      *testing.T
	clock  *sidecartest.FakeClock
	db     *recordingComputeDb
	store  *fakeComputeCatalogStore
	policy *sidecar.ComputePolicy
	// the newest worker's
	statuses *fakeComputeProviderStatuses

	stateLock sync.Mutex
	catalogs  map[ComputeProviderId]*ComputeProviderCatalog
	readCount int
}

func newTestPricesRun(t *testing.T) *testPricesRun {
	engy := testCatalogRead(ComputeProviderIdEngy, 1_000_000_000, testCatalogProviderModel("engy-one", sidecar.ComputeLabelNone, 100_000_000, 200_000_000, 10_000_000))
	saygm := testCatalogRead(ComputeProviderIdSaygm, 1_000_000_000, testCatalogProviderModel("saygm-one", sidecar.ComputeLabelNone, 300_000_000, 400_000_000, 30_000_000))
	return &testPricesRun{
		t: t, clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), db: &recordingComputeDb{empty: true}, store: &fakeComputeCatalogStore{},
		policy:   &sidecar.ComputePolicy{},
		catalogs: map[ComputeProviderId]*ComputeProviderCatalog{ComputeProviderIdEngy: engy.Catalog, ComputeProviderIdSaygm: saygm.Catalog},
	}
}

// One worker's run, with a registry of its own.
func (self *testPricesRun) worker() func(context.Context) error {
	self.t.Helper()
	self.statuses = &fakeComputeProviderStatuses{}
	self.statuses.set(map[ComputeProviderId]ComputeProviderStatus{
		ComputeProviderIdEngy: ComputeProviderStatusGated, ComputeProviderIdSaygm: ComputeProviderStatusGated,
	}, nil)
	registrations := []*computeProviderRegistration{}
	for _, id := range []ComputeProviderId{ComputeProviderIdEngy, ComputeProviderIdSaygm} {
		registrations = append(registrations, testCatalogRegistration(id, func(ctx context.Context) (*ComputeProviderCatalog, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.readCount += 1
			if self.catalogs[id] == nil {
				return nil, errors.New("the provider does not answer")
			}
			return self.catalogs[id], nil
		}))
	}
	run, err := NewComputeProviderPricesRun(&ComputeProviderPricesRunArgs{
		Env:    &testEnclaveWindowEnv{db: self.db},
		Policy: func() *sidecar.ComputePolicy { return self.policy },
		Providers: testComputeProviderSettings("main", ComputeDeploymentProduction,
			ComputeProviderIdEngy, ComputeProviderIdSaygm),
		Clock: self.clock, testRegistrations: registrations, testStatuses: self.statuses, testStore: self.store,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return run
}

func (self *testPricesRun) answer(id ComputeProviderId, catalog *ComputeProviderCatalog) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.catalogs[id] = catalog
}

// Without a policy nothing is read, stored or published, and what stands stands.
func TestComputeProviderPricesRunNeedsAPolicy(t *testing.T) {
	world := newTestPricesRun(t)
	run := world.worker()
	policy := world.policy
	world.policy = nil
	if err := run(t.Context()); !errors.Is(err, ErrComputePricesNoPolicy) {
		t.Fatalf("a run without a policy: %v", err)
	}
	if world.readCount != 0 || len(world.db.recorded()) != 0 || len(world.store.versions) != 0 {
		t.Fatalf("a run without a policy read %d catalogs, wrote %d statements and published %d versions",
			world.readCount, len(world.db.recorded()), len(world.store.versions))
	}
	world.policy = policy
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	standing := world.store.newest(t)
	if standing.Version != 1 || len(standing.Answer.GetModels()) != 2 {
		t.Fatalf("version %d of %d models", standing.Version, len(standing.Answer.GetModels()))
	}
	statementCount := len(world.db.recorded())
	world.policy = nil
	world.clock.Advance(DefaultComputeBrokerSettings().CatalogRebuildInterval + time.Hour)
	if err := run(t.Context()); !errors.Is(err, ErrComputePricesNoPolicy) {
		t.Fatalf("a run after the policy lapsed: %v", err)
	}
	if after := world.store.newest(t); after.Version != 1 || !proto.Equal(after.Answer, standing.Answer) || len(world.db.recorded()) != statementCount {
		t.Fatal("a run without a policy changed what stood")
	}
}

// A provider that doesn't answer keeps its models at the prices they stood at, in an hourly run and through the daily
// rebuild, and is never listed at 0; another's change is still published, and its own prices follow once it answers.
func TestComputeProviderPricesRunKeepsAFailedProvidersPrices(t *testing.T) {
	world := newTestPricesRun(t)
	run := world.worker()
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	engy := testCatalogModel(world.store.newest(t).Answer, string(ComputeProviderIdEngy), "engy-one")
	if engy == nil || engy.GetInputNanoUsdPerMillion() <= 100_000_000 || engy.GetOutputNanoUsdPerMillion() <= 200_000_000 {
		t.Fatalf("engy's model at first: %+v", engy)
	}
	world.answer(ComputeProviderIdEngy, nil)
	world.answer(ComputeProviderIdSaygm, testCatalogRead(ComputeProviderIdSaygm, 1_000_000_000,
		testCatalogProviderModel("saygm-one", sidecar.ComputeLabelNone, 600_000_000, 800_000_000, 60_000_000)).Catalog)
	for _, wait := range []time.Duration{time.Hour, DefaultComputeBrokerSettings().CatalogRebuildInterval + time.Hour} {
		world.clock.Advance(wait)
		if err := run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if kept := testCatalogModel(world.store.newest(t).Answer, string(ComputeProviderIdEngy), "engy-one"); kept == nil || !proto.Equal(kept, engy) {
			t.Fatalf("after %s the silent provider's model reads %+v", wait, kept)
		}
	}
	saygm := testCatalogModel(world.store.newest(t).Answer, string(ComputeProviderIdSaygm), "saygm-one")
	if saygm == nil || saygm.GetInputNanoUsdPerMillion() < 600_000_000 {
		t.Fatalf("the provider that answered was not repriced: %+v", saygm)
	}

	// past the limit from its last good read its models leave at the next hourly run, and no rebuild brings them back
	world.clock.Advance(DefaultComputeBrokerSettings().CatalogStandingMaxAge - DefaultComputeBrokerSettings().CatalogRebuildInterval - 2*time.Hour)
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept := testCatalogModel(world.store.newest(t).Answer, string(ComputeProviderIdEngy), "engy-one"); kept == nil {
		t.Fatal("the silent provider's models left at the limit, not past it")
	}
	world.clock.Advance(time.Hour)
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sold := testCatalogModel(world.store.newest(t).Answer, string(ComputeProviderIdEngy), "engy-one"); sold != nil {
		t.Fatalf("a price nobody could read for %s is still sold: %+v", DefaultComputeBrokerSettings().CatalogStandingMaxAge+time.Hour, sold)
	}
	world.clock.Advance(DefaultComputeBrokerSettings().CatalogRebuildInterval)
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sold := testCatalogModel(world.store.newest(t).Answer, string(ComputeProviderIdEngy), "engy-one"); sold != nil {
		t.Fatalf("a rebuild brought an unread price back: %+v", sold)
	}

	world.answer(ComputeProviderIdEngy, testCatalogRead(ComputeProviderIdEngy, 1_000_000_000,
		testCatalogProviderModel("engy-one", sidecar.ComputeLabelNone, 200_000_000, 300_000_000, 20_000_000),
		testCatalogProviderModel("engy-free", sidecar.ComputeLabelNone, 0, 300_000_000, 0)).Catalog)
	world.clock.Advance(DefaultComputeBrokerSettings().CatalogRebuildInterval)
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	answer := world.store.newest(t).Answer
	if model := testCatalogModel(answer, string(ComputeProviderIdEngy), "engy-one"); model == nil || model.GetInputNanoUsdPerMillion() < 200_000_000 {
		t.Fatalf("the provider that answers again: %+v", model)
	}
	if model := testCatalogModel(answer, string(ComputeProviderIdEngy), "engy-free"); model != nil {
		t.Fatalf("a model with no price is listed: %+v", model)
	}
}

// A provider taken out of service while its catalog doesn't read leaves at once: a price is kept only for one that serves.
func TestComputeProviderPricesRunDropsASuspendedProvider(t *testing.T) {
	world := newTestPricesRun(t)
	run := world.worker()
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.answer(ComputeProviderIdEngy, nil)
	world.statuses.set(map[ComputeProviderId]ComputeProviderStatus{
		ComputeProviderIdEngy: ComputeProviderStatusSuspended, ComputeProviderIdSaygm: ComputeProviderStatusGated,
	}, nil)
	world.clock.Advance(time.Hour)
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	answer := world.store.newest(t).Answer
	if testCatalogModel(answer, string(ComputeProviderIdEngy), "engy-one") != nil || testCatalogModel(answer, string(ComputeProviderIdSaygm), "saygm-one") == nil {
		t.Fatalf("after a suspension: %+v", answer.GetModels())
	}
}

// Two workers whose schedules meet publish one version; the one that lost is tried again and changes nothing.
func TestComputeProviderPricesRunPublishesOneVersion(t *testing.T) {
	world := newTestPricesRun(t)
	runs := []func(context.Context) error{world.worker(), world.worker()}
	outcomes := make([]error, len(runs))
	var started sync.WaitGroup
	for i, run := range runs {
		started.Go(func() { outcomes[i] = run(t.Context()) })
	}
	started.Wait()
	for i, err := range outcomes {
		if err != nil && !errors.Is(err, ErrComputeCatalogRace) {
			t.Fatalf("worker %d: %v", i, err)
		}
	}
	for _, run := range runs {
		if err := run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(world.store.versions) != 1 {
		t.Fatalf("%d versions were published", len(world.store.versions))
	}
}
