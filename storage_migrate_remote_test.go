//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The migration's driver and mover apart (storage_migrate_remote.go; STORAGE-814 T48; §11.13.1's driver and bar rows;
// QD-1557): the mover's route answers only a driver its Sidecar admits, the driver's client lists the mover's records
// as the bar, sends the person's acts alone, and hears each refusal as the engine's own error; the runs it starts go
// on as jobs on the mover and end with the route.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// A store's stream as the mover's service hands the route a request: the caller's peer in its context.
type storageMigrateDriverTestTransport struct {
	route http.Handler
	peer  *StoragePeer
	calls atomic.Int64
	// the last act sent, which again sends once more
	act []byte
}

// An act's bytes come to the mover a second time, as after a stream that died with its answer (askStoreAgain). The
// mover's answer.
func (self *storageMigrateDriverTestTransport) again(t *testing.T, act []byte) *StorageMigrateDriverAnswer {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, StorageServiceUrl+StorageStoreMigrateRoute, bytes.NewReader(act))
	response, err := self.RoundTrip(request)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("an act that came again: %v, %v", response, err)
	}
	answer := &StorageMigrateDriverAnswer{}
	if err := json.NewDecoder(response.Body).Decode(answer); err != nil {
		t.Fatal(err)
	}
	return answer
}

func (self *storageMigrateDriverTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.calls.Add(1)
	act, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	self.act = act
	request.Body = io.NopCloser(bytes.NewReader(act))
	recorder := httptest.NewRecorder()
	ctx := request.Context()
	if self.peer != nil {
		ctx = WithStoragePeer(ctx, self.peer)
	}
	self.route.ServeHTTP(recorder, request.WithContext(ctx))
	return recorder.Result(), nil
}

// A route over engine that admits driverId alone, and a move act that answers moveErr.
func newStorageMigrateDriverTestRoute(engine *StorageMigrationEngine, driverId Id, moveErr error) *storageMigrateDriverRoute {
	ctx, cancel := context.WithCancel(context.Background())
	return &storageMigrateDriverRoute{
		admits: func(peer *StoragePeer) bool {
			return peer != nil && !peer.InProcess && peer.SidecarId == driverId
		},
		engine: func() *StorageMigrationEngine { return engine },
		move: func(ctx context.Context, params *StorageMoveParams, driverId Id, driverKey []byte) (*SidecarMigration, error) {
			return nil, moveErr
		},
		requestMaxByteCount: DefaultSidecarStorageSettings().Migrate.DriverRequestMaxByteCount,
		actCount:            DefaultSidecarStorageSettings().Migrate.DriverActCount,
		ctx:                 ctx,
		cancel:              cancel,
	}
}

// An engine whose stores answer nothing: a run started here stops at its first dial.
func newStorageMigrateDriverTestEngine(t *testing.T) *StorageMigrationEngine {
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
		Store: newTestMemoryStore(),
		Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
			return nil, ErrStorageStoreUnreachable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// Who reaches the route: a peer the store admits that the Sidecar judges a driver; never another peer, a request no
// stream carried, or another method than POST.
func TestStorageMigrateDriverRouteRefusesAnyoneButADriver(t *testing.T) {
	engine := newStorageMigrateDriverTestEngine(t)
	driverId := NewId()
	route := newStorageMigrateDriverTestRoute(engine, driverId, nil)
	defer route.close()
	if !StorageRouteDriver.allows(StoragePeerAdmitted) || StorageRouteDriver.allows(StoragePeerUnadmitted) ||
		StorageRouteDriver.allows(StoragePeerMemberDevice) || StorageRouteDriver.allows(StoragePeerPaired) {
		t.Fatal("the route's access: an admitted peer alone")
	}
	serve := func(method string, peer *StoragePeer, body []byte) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(method, StorageServiceUrl+StorageStoreMigrateRoute, bytes.NewReader(body))
		if peer != nil {
			request = request.WithContext(WithStoragePeer(request.Context(), peer))
		}
		route.ServeHTTP(recorder, request)
		return recorder
	}
	list, _ := json.Marshal(&StorageMigrateDriverRequest{Method: StorageMigrateDriverMigrations})
	driver := &StoragePeer{SidecarId: driverId, IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted}
	if recorder := serve(http.MethodPost, driver, list); recorder.Code != http.StatusOK {
		t.Fatalf("the driver: %d", recorder.Code)
	}
	for name, peer := range map[string]*StoragePeer{
		"another peer":    {SidecarId: NewId(), IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted},
		"no stream":       nil,
		"in process":      {SidecarId: driverId, InProcess: true, Class: StoragePeerAdmitted},
		"another network": {SidecarId: NewId(), NetworkId: NewId(), IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted},
	} {
		recorder := serve(http.MethodPost, peer, list)
		answer := &StorageMigrateDriverAnswer{}
		if recorder.Code != http.StatusForbidden || json.Unmarshal(recorder.Body.Bytes(), answer) != nil ||
			answer.Refusal != StorageMigrateDriverRefused || answer.Migrations != nil {
			t.Errorf("%s: %d %s", name, recorder.Code, recorder.Body.String())
		}
	}
	if recorder := serve(http.MethodGet, driver, nil); recorder.Code != http.StatusMethodNotAllowed {
		t.Errorf("a GET: %d", recorder.Code)
	}
	if recorder := serve(http.MethodPost, driver, []byte("not json")); recorder.Code != http.StatusBadRequest {
		t.Errorf("a body that is no call: %d", recorder.Code)
	}
	if recorder := serve(http.MethodPost, driver, make([]byte, route.requestMaxByteCount+1)); recorder.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body past the limit: %d", recorder.Code)
	}
	route.engine = func() *StorageMigrationEngine { return nil }
	if recorder := serve(http.MethodPost, driver, list); recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("no engine: %d", recorder.Code)
	}
}

// The driver's acts on the mover: its records listed as the bar, a whole move's start refused at once with its record,
// another start run as a job, a pause and a resume, and every refusal the engine's own error; an act no person
// confirmed is never sent.
func TestStorageMigrateDriverDrivesTheMoversEngine(t *testing.T) {
	ctx := t.Context()
	engine := newStorageMigrateDriverTestEngine(t)
	driverId := NewId()
	route := newStorageMigrateDriverTestRoute(engine, driverId, ErrStorageMoveNotHeld)
	defer route.close()
	transport := &storageMigrateDriverTestTransport{
		route: route,
		peer:  &StoragePeer{SidecarId: driverId, IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted},
	}
	driver, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: transport}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if migrations, err := driver.Migrations(ctx); err != nil || len(migrations) != 0 {
		t.Fatalf("an empty mover's list: %v, %v", migrations, err)
	}
	holderId, destinationId := NewId(), NewId()
	genesis := bytes.Repeat([]byte{6}, 32)
	whole, err := engine.ProposeWhole(ctx, &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationStoreMoved,
		Source:       StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: genesis},
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &destinationId}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}, {RepoId: NewId(), AdminDeviceId: &holderId}},
	})
	if err != nil {
		t.Fatal(err)
	}
	merge, err := engine.Propose(ctx, &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationDesignated,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId},
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &destinationId}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := driver.Migrations(ctx)
	if err != nil || len(migrations) != 2 || migrations[0].MigrationId != whole.MigrationId || !migrations[0].Whole ||
		len(migrations[0].Repos) != 2 || migrations[0].Repos[1].Admin || migrations[0].Repos[1].AdminDeviceId == nil ||
		*migrations[0].Repos[1].AdminDeviceId != holderId {
		t.Fatalf("the mover's list, naming the device that can move what it cannot: %+v, %v", migrations, err)
	}
	if record, err := driver.Start(ctx, whole.MigrationId, destinationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) ||
		record == nil || record.State != SidecarMigrationPending {
		t.Fatalf("a whole move's start: %+v, %v", record, err)
	}
	sent := transport.calls.Load()
	if _, err := driver.Start(ctx, merge.MigrationId, destinationId, SidecarActUnconfirmed); !errors.Is(err, ErrStorageRefused) ||
		transport.calls.Load() != sent {
		t.Fatalf("an unconfirmed act: %v", err)
	}
	if _, err := driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationState) {
		t.Fatalf("the pause of a pending migration: %v", err)
	}
	started, err := driver.Start(ctx, merge.MigrationId, destinationId, SidecarActConfirmed)
	if err != nil || started.MigrationId != merge.MigrationId {
		t.Fatalf("a start: %+v, %v", started, err)
	}
	route.jobs.Wait()
	// the job ran the engine's Start, which recorded the destination and stopped at the store it could not dial
	held, err := engine.Get(merge.MigrationId)
	if err != nil || held.State != SidecarMigrationRunning || held.Destination == nil || storageMigrateHolder(*held.Destination) != destinationId {
		t.Fatalf("the start's job: %+v, %v", held, err)
	}
	paused, err := driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed)
	if err != nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("a pause: %+v, %v", paused, err)
	}
	pause := transport.act
	if _, err := driver.Resume(ctx, merge.MigrationId, SidecarActConfirmed); err != nil {
		t.Fatalf("a resume: %v", err)
	}
	route.jobs.Wait()
	resume := transport.act
	stands := func(want SidecarMigrationState) {
		t.Helper()
		route.jobs.Wait()
		if held, err := engine.Get(merge.MigrationId); err != nil || held.State != want {
			t.Fatalf("the migration, which should be %v: %+v, %v", want, held, err)
		}
	}
	stands(SidecarMigrationRunning)
	// each act is one act of the person's however often it comes, so one that comes again after a later one undoes nothing
	transport.again(t, pause)
	stands(SidecarMigrationRunning)
	if paused, err := driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed); err != nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("a second pause: %+v, %v", paused, err)
	}
	transport.again(t, transport.act)
	transport.again(t, resume)
	stands(SidecarMigrationPaused)
	if _, err := driver.Resume(ctx, merge.MigrationId, SidecarActConfirmed); err != nil {
		t.Fatalf("a second resume: %v", err)
	}
	stands(SidecarMigrationRunning)
	if _, err := driver.Resolve(ctx, NewId(), NewId(), SidecarMigrationSkip, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationUnknown) {
		t.Fatalf("a migration the mover does not hold: %v", err)
	}
	if _, err := driver.ResolveClash(ctx, merge.MigrationId, NewId(), SidecarMigrationMerge, SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("a clash the migration does not hold: %v", err)
	}
	if _, err := driver.act(ctx, &StorageMigrateDriverRequest{Method: StorageMigrateDriverResolve, MigrationId: &merge.MigrationId}, SidecarActConfirmed); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("a resolution naming neither a repo nor a clash: %v", err)
	}
	if _, err := driver.act(ctx, &StorageMigrateDriverRequest{Method: "erase", MigrationId: &merge.MigrationId}, SidecarActConfirmed); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("a method the route does not take: %v", err)
	}
	if _, err := driver.ProposeMove(ctx, &StorageMoveParams{Reason: SidecarMigrationStoreMoved, HolderId: destinationId, Mode: StorageModeNetwork}, SidecarActConfirmed); !errors.Is(err, ErrStorageMoveNotHeld) {
		t.Fatalf("a move the mover does not hold the store for: %v", err)
	}
	transport.peer = &StoragePeer{SidecarId: NewId(), IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted}
	if _, err := driver.Migrations(ctx); !errors.Is(err, ErrStorageRefused) {
		t.Fatalf("a peer that is no driver: %v", err)
	}
}

// An iPhone's or iPad's answer gives no room of its own store, which follows from its disk's free space: another device
// reads it as not known. The hosted store's room, api's word, stays.
func TestStorageMigrateDriverKeepsAPhonesRoom(t *testing.T) {
	holderId, driverId := NewId(), NewId()
	engine := newStorageMigrateDriverTestEngine(t)
	route := newStorageMigrateDriverTestRoute(engine, driverId, nil)
	defer route.close()
	driver, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: &storageMigrateDriverTestTransport{
		route: route,
		peer:  &StoragePeer{SidecarId: driverId, IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	island, hosted := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId}, StorageStoreRef{Mode: StorageModeHosted}
	for _, test := range []struct {
		source, destination StorageStoreRef
		stays               bool
		room                int64
	}{
		{source: hosted, destination: island, stays: false, room: 4096},
		{source: hosted, destination: island, stays: true, room: -1},
		{source: island, destination: hosted, stays: true, room: 4096},
	} {
		migration, err := engine.Propose(t.Context(), &StorageMigrationProposal{
			MigrationId: NewId(), Reason: SidecarMigrationDesignated, Source: test.source,
			Destinations: []StorageStoreRef{test.destination}, Repos: []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		migration.Destination, migration.RoomByteCount = &test.destination, 4096
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
		route.diskStaysHere = test.stays
		migrations, err := driver.Migrations(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(migrations, func(listed *SidecarMigration) bool { return listed.MigrationId == migration.MigrationId })
		if index < 0 || migrations[index].RoomByteCount != test.room {
			t.Errorf("into %s, kept %t: %+v", test.destination.Mode, test.stays, migrations)
		}
		if held, err := engine.Get(migration.MigrationId); err != nil || held.RoomByteCount != 4096 {
			t.Errorf("the phone's own record: %+v, %v", held, err)
		}
	}
}

// An act the mover took, whose answer was lost and which comes again, is answered as the move stands then: never refused
// for what it did itself, a clash it resolved that is gone, or a pause made before the holder restarted, whose new route
// remembers no act.
func TestStorageMigrateDriverAnswersAnActThatDidItsPart(t *testing.T) {
	ctx := t.Context()
	engine := newStorageMigrateDriverTestEngine(t)
	driverId := NewId()
	route := newStorageMigrateDriverTestRoute(engine, driverId, nil)
	defer route.close()
	transport := &storageMigrateDriverTestTransport{
		route: route,
		peer:  &StoragePeer{SidecarId: driverId, IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted},
	}
	driver, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: transport}, nil)
	if err != nil {
		t.Fatal(err)
	}
	holderId, destinationId, repoId, clashId := NewId(), NewId(), NewId(), NewId()
	merge, err := engine.Propose(ctx, &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationDesignated,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId},
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &destinationId}},
		Repos:        []*SidecarMigrationRepo{{RepoId: repoId, Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := driver.Start(ctx, merge.MigrationId, destinationId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	route.jobs.Wait()
	clashes := func(clashes ...*SidecarMigrationClash) {
		t.Helper()
		migration, err := engine.Get(merge.MigrationId)
		if err != nil {
			t.Fatal(err)
		}
		migration.Clashes = clashes
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
	}
	clashes(&SidecarMigrationClash{ClashId: &clashId, RepoId: repoId, Reason: "name", Choices: []SidecarMigrationResolution{SidecarMigrationSkip}})
	if _, err := driver.ResolveClash(ctx, merge.MigrationId, clashId, SidecarMigrationSkip, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	route.jobs.Wait()
	resolved := transport.act
	// the run went past it
	clashes()
	if answer := transport.again(t, resolved); answer.Refusal != "" || answer.Migration == nil {
		t.Errorf("the answer to a clash that is resolved, come again: %+v", answer)
	}

	if paused, err := driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed); err != nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("a pause: %+v, %v", paused, err)
	}
	pause := transport.act
	restarted := newStorageMigrateDriverTestRoute(engine, driverId, nil)
	defer restarted.close()
	transport.route = restarted
	if answer := transport.again(t, pause); answer.Refusal != "" || answer.Migration == nil || answer.Migration.State != SidecarMigrationPaused {
		t.Errorf("the pause a holder took before it restarted, come again: %+v", answer)
	}
	if _, err := driver.Resume(ctx, merge.MigrationId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	restarted.jobs.Wait()
	transport.again(t, pause)
	if held, err := engine.Get(merge.MigrationId); err != nil || held.State != SidecarMigrationRunning {
		t.Errorf("a pause that came again paused the move that was resumed since: %+v, %v", held, err)
	}
}

// A store that has the next file it is given wait, telling that it was reached.
type storageMigrateDriverHeldStore struct {
	SidecarStore
	once    sync.Once
	reached chan struct{}
	release chan struct{}
}

func (self *storageMigrateDriverHeldStore) Create(name string) (SidecarStoreWriter, error) {
	self.once.Do(func() {
		close(self.reached)
		<-self.release
	})
	return self.SidecarStore.Create(name)
}

// A pause that comes after a resume holds, however far the resume's job came: the record reads paused until the job
// recorded that the move runs. Where that job took the move, the pause stops its run. Where it has yet to take it, the
// person hears that the pause was not taken, and not that the move is paused, which it would be no longer.
func TestStorageMigrateDriverPausesAMoveWhoseResumeIsUnderWay(t *testing.T) {
	ctx := t.Context()
	engine := newStorageMigrateDriverTestEngine(t)
	driverId := NewId()
	route := newStorageMigrateDriverTestRoute(engine, driverId, nil)
	defer route.close()
	driver, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: &storageMigrateDriverTestTransport{
		route: route,
		peer:  &StoragePeer{SidecarId: driverId, IdentityPublicKey: []byte{1}, Class: StoragePeerAdmitted},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	holderId, destinationId := NewId(), NewId()
	merge, err := engine.Propose(ctx, &StorageMigrationProposal{
		MigrationId:  NewId(),
		Reason:       SidecarMigrationDesignated,
		Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId},
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &destinationId}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := driver.Start(ctx, merge.MigrationId, destinationId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	route.jobs.Wait()
	if paused, err := driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed); err != nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("a pause: %+v, %v", paused, err)
	}

	// the resume's job took the move and is about to record that it runs
	held := &storageMigrateDriverHeldStore{SidecarStore: engine.args.Store, reached: make(chan struct{}), release: make(chan struct{})}
	engine.args.Store = held
	if _, err := driver.Resume(ctx, merge.MigrationId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	<-held.reached
	_, err = driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed)
	close(held.release)
	route.jobs.Wait()
	if err != nil {
		t.Errorf("a pause while the resume before it starts its run: %v", err)
	}
	if standing, err := engine.Get(merge.MigrationId); err != nil || standing.State != SidecarMigrationPaused {
		t.Errorf("the move that was paused after its resume: %+v, %v", standing, err)
	}

	// a job of the move's that has yet to take it
	begin := make(chan struct{})
	route.job(&StorageMigrateDriverRequest{MigrationId: &merge.MigrationId}, func(ctx context.Context) { <-begin })
	_, err = driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed)
	close(begin)
	route.jobs.Wait()
	if !errors.Is(err, ErrStorageMigrationState) {
		t.Errorf("a pause ahead of the run it would have to stop: %v", err)
	}
	if paused, err := driver.Pause(ctx, merge.MigrationId, SidecarActConfirmed); err != nil || paused.State != SidecarMigrationPaused {
		t.Errorf("the pause asked for again once no job is under way: %+v, %v", paused, err)
	}
}

// The route's jobs end with it, as a kill would: a run under way stops, and the record keeps where it stood.
func TestStorageMigrateDriverJobsEndWithTheRoute(t *testing.T) {
	engine := newStorageMigrateDriverTestEngine(t)
	route := newStorageMigrateDriverTestRoute(engine, NewId(), nil)
	started := make(chan struct{})
	ended := make(chan error, 1)
	route.job(&StorageMigrateDriverRequest{}, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		ended <- ctx.Err()
	})
	<-started
	route.close()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the job's end: %v", err)
	}
	if _, err := NewStorageMigrateDriver(StorageEndpoint{}, nil); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("a driver with no endpoint: %v", err)
	}
}
