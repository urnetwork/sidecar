//go:build !ios_extension && !sidecar_http

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A whole move over two real evs engines (§11.13.1's moves, copy and verify rows; §7.9's upgrade row): the source a
// store this device holds, the destination the network's empty hosted store. The log's handover and the clients'
// switch are counted in place of api and a Sidecar; the arrival, its binding to the frozen source and its copy are the
// product's.
type wholeWorld struct {
	*migrateWorld
	handOver func() error
	// this device's own statement that it joins a repo's admins, nil where it files none
	administer func(ctx context.Context, repoId sidecar.Id) error
	// the hosted store into the one this device holds
	down bool
	// the repos the proposal names to the person
	proposed []*sidecar.SidecarMigrationRepo
	// every repo the source's log names as each list finds it, the last one again after
	listed     [][]*sidecar.SidecarMigrationRepo
	handed     int
	switched   int
	arrivals   int
	sourceOpen int
}

// The cut source's objects, as the held store's export snapshot gives them.
type wholeWorldSnapshot struct {
	world *wholeWorld
}

var _ sidecar.StorageExportSource = (*wholeWorldSnapshot)(nil)

func (self *wholeWorldSnapshot) NetworkId() sidecar.Id { return self.world.networkId }

func (self *wholeWorldSnapshot) GenesisSha256() []byte { return self.world.log.GenesisSha256() }

func (self *wholeWorldSnapshot) Tip() *bridge.AuthPin { return self.world.currentView().Pin() }

func (self *wholeWorldSnapshot) Time() time.Time { return self.world.clock.Now() }

// One page of the keys under keyPrefix, each hashed as a held store's list answers it.
func (self *wholeWorldSnapshot) List(ctx context.Context, keyPrefix string, after string, limit int) ([]*sidecar.StorageObject, string, bool, error) {
	infos, more, err := self.world.source.cluster.List(ctx, keyPrefix, after, limit)
	if err != nil {
		return nil, "", false, err
	}
	objects := []*sidecar.StorageObject{}
	for _, info := range infos {
		object, err := self.Stat(ctx, info.Key)
		if err != nil {
			return nil, "", false, err
		}
		objects = append(objects, object)
		after = info.Key
	}
	return objects, after, more, nil
}

func (self *wholeWorldSnapshot) Stat(ctx context.Context, key string) (*sidecar.StorageObject, error) {
	object, err := self.world.source.cluster.Get(ctx, key)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	body, err := readAllAndClose(object)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	return &sidecar.StorageObject{Key: key, ByteCount: int64(len(body)), Sha256: digest[:]}, nil
}

func (self *wholeWorldSnapshot) Open(ctx context.Context, object *sidecar.StorageObject) (io.ReadCloser, error) {
	held, err := self.world.source.cluster.Get(ctx, object.Key)
	if err != nil {
		return nil, err
	}
	body, err := readAllAndClose(held)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(body)), nil
}

func newWholeWorld(t *testing.T) *wholeWorld {
	t.Helper()
	world := &wholeWorld{migrateWorld: newMigrateWorld(t), handOver: func() error { return nil }}
	world.proposed = []*sidecar.SidecarMigrationRepo{{RepoId: world.repoId, Admin: true}}
	world.listed = [][]*sidecar.SidecarMigrationRepo{{{RepoId: world.repoId, Admin: true}}}
	return world
}

// The next list of the source's repos.
func (self *wholeWorld) list() []*sidecar.SidecarMigrationRepo {
	repos := self.listed[0]
	if 1 < len(self.listed) {
		self.listed = self.listed[1:]
	}
	return repos
}

// A mover's engine as a restarted device opens it, with fresh clients over the same records.
func (self *wholeWorld) wholeEngine(barrier func(sidecar.StorageMigrateBarrier, sidecar.Id) error) *sidecar.StorageMigrationEngine {
	self.t.Helper()
	if self.held == nil {
		self.held = self.sourceSegments()
	}
	source := self.migrateClient("w", self.source, NewFakeStore().Root())
	destination := self.migrateClient("w", self.destination, NewFakeStore().Root())
	engine, err := sidecar.NewStorageMigrationEngine(&sidecar.StorageMigrationEngineArgs{
		Store: self.records,
		Client: func(ctx context.Context, ref sidecar.StorageStoreRef) (*sidecar.EvsClient, error) {
			return nil, errors.New("a whole move opens its stores by its own access")
		},
		WholeAccess: func(ctx context.Context, from sidecar.StorageStoreRef, to sidecar.StorageStoreRef, sourceNeeded bool) (*sidecar.StorageMigrationWholeAccess, error) {
			access := &sidecar.StorageMigrationWholeAccess{Switch: func(ctx context.Context) error {
				self.switched += 1
				return nil
			}}
			if !self.down {
				// an island's move up, whose repos the hosted store announces
				access.GiveBack = func(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id) error {
					return destination.Repo(repoId).GiveBackWholeMigration(ctx, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
				}
			}
			if !sourceNeeded {
				return access, nil
			}
			self.sourceOpen += 1
			access.Source, access.Destination = source, destination
			access.Repos = func(ctx context.Context) ([]*sidecar.SidecarMigrationRepo, error) { return self.list(), nil }
			access.Administer = self.administer
			if !self.down {
				access.Reserve = func(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id) error {
					return destination.Repo(repoId).PlaceWholeMigration(ctx, migrationId)
				}
			}
			access.HandOver = func(ctx context.Context, migrationId sidecar.Id, check func([]*sidecar.SidecarMigrationRepo) error) error {
				if err := check(self.list()); err != nil {
					return err
				}
				if err := self.handOver(); err != nil {
					return err
				}
				self.handed += 1
				return nil
			}
			access.Arrive = func(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id) error {
				if state := self.repoState(self.source); state != protocol.EvsRepoState_EVS_REPO_MOVING {
					return fmt.Errorf("the arrival reads a source that is %s", state)
				}
				if self.handed == 0 {
					return errors.New("a repo arrived before the log was handed over")
				}
				self.arrivals += 1
				if err := destination.Repo(repoId).PlaceWholeMigration(ctx, migrationId); err != nil {
					return err
				}
				if err := destination.Repo(repoId).BindWholeMigrationSource(ctx, migrationId, &wholeWorldSnapshot{world: self}); err != nil {
					return err
				}
				return self.copyGroups(ctx, migrationId, from, to, repoId)
			}
			return access, nil
		},
		Barrier: func(at sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
			if err := self.fi33(at, repoId); err != nil {
				self.t.Error(err)
				return err
			}
			if barrier == nil {
				return nil
			}
			return barrier(at, repoId)
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return engine
}

func (self *wholeWorld) proposeWhole(engine *sidecar.StorageMigrationEngine) {
	self.t.Helper()
	holderId := self.holderId
	reason := sidecar.SidecarMigrationUpgrade
	source := sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, GenesisSha256: self.log.GenesisSha256()}
	destination := sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted, GenesisSha256: self.log.GenesisSha256()}
	if self.down {
		reason, source, destination = sidecar.SidecarMigrationLapse, destination, source
	}
	if _, err := engine.ProposeWhole(self.ctx, &sidecar.StorageMigrationProposal{
		MigrationId:  self.migrationId,
		Reason:       reason,
		Source:       source,
		Destinations: []sidecar.StorageStoreRef{destination},
		Repos:        self.proposed,
	}); err != nil {
		self.t.Fatal(err)
	}
}

// A move killed at each step goes on from its record to the same end: every byte at the destination, the source never
// short of a segment before its repo was verified, the log handed over before the first repo, the switch last.
func TestStorageWholeMoveGoesOnFromEveryKill(t *testing.T) {
	testWholeMoveGoesOnFromEveryKill(t, false)
}

// The same of a move down, the hosted store of an ended plan into the one this device holds.
func TestStorageWholeMoveDownGoesOnFromEveryKill(t *testing.T) {
	testWholeMoveGoesOnFromEveryKill(t, true)
}

func testWholeMoveGoesOnFromEveryKill(t *testing.T, down bool) {
	for _, kill := range []sidecar.StorageMigrateBarrier{
		"",
		sidecar.StorageMigrateBarrierInventory,
		sidecar.StorageMigrateBarrierHandedOver,
		sidecar.StorageMigrateBarrierDetect,
		sidecar.StorageMigrateBarrierFinal,
		sidecar.StorageMigrateBarrierVerify,
		sidecar.StorageMigrateBarrierActivate,
		sidecar.StorageMigrateBarrierFree,
		sidecar.StorageMigrateBarrierSwitch,
	} {
		func() {
			defer nameTestCase(t, "kill at "+string(kill))()
			world := newWholeWorld(t)
			world.down = down
			killed := false
			engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
				if at == sidecar.StorageMigrateBarrierSwitch && world.repoState(world.source) != protocol.EvsRepoState_EVS_REPO_MOVED {
					return errors.New("the clients switched before the last repo was freed")
				}
				if at == kill && !killed {
					killed = true
					return sidecar.StorageMigrateKill(at)
				}
				return nil
			})
			world.proposeWhole(engine)
			destinationId := sidecar.Id{}
			if down {
				destinationId = world.holderId
			}
			migration, err := engine.Start(world.ctx, world.migrationId, destinationId, sidecar.SidecarActConfirmed)
			if kill != "" {
				if err == nil || !killed {
					t.Fatalf("the run passed the kill at %s: %v", kill, err)
				}
				if world.switched != 0 {
					t.Fatal("a killed run switched the clients")
				}
				migration, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			}
			if err != nil {
				t.Fatal(err)
			}
			world.checkMoved(migration, migrateWorldPaths())
			if world.switched != 1 || !migration.LogHandedOver {
				t.Fatalf("the clients switched %d times, the log handed over %t", world.switched, migration.LogHandedOver)
			}
		}()
	}
}

// Has the source keep the import its repo came by: its object's key and the statement's bytes.
func (self *wholeWorld) keepImport() (string, []byte) {
	t := self.t
	t.Helper()
	refs := append(sidecar.NewId().Bytes(), binary.BigEndian.AppendUint64(nil, 2)...)
	imported, err := sidecar.SignEvsImported(self.signers["w"].Sign, self.repoId, self.currentView().Pin(), &sidecar.EvsImportedArgs{
		MigrationId: sidecar.NewId(), SourceGenesisSha256: bytes.Repeat([]byte{5}, sha256.Size),
		ExportTime: self.clock.Now().Add(-24 * time.Hour), Refs: append(refs, bytes.Repeat([]byte{6}, sha256.Size)...),
	})
	if err != nil {
		t.Fatal(err)
	}
	held, err := proto.MarshalOptions{Deterministic: true}.Marshal(imported)
	if err != nil {
		t.Fatal(err)
	}
	key := evsservice.ReseedImportKey(self.repoId)
	if _, err := self.source.cluster.PutIfNoneMatch(self.ctx, key, held, nil); err != nil {
		t.Fatal(err)
	}
	return key, held
}

// A repo that once came by an import goes on with that import's statement, byte for byte, also where the move is killed
// around the repo's activation: a device that read past the export and was away since needs it in the store the repo
// moved to as it did in the one it left (§11.13.1's older row).
func TestStorageWholeMoveCarriesTheImportItsRepoCameBy(t *testing.T) {
	for _, kill := range []sidecar.StorageMigrateBarrier{"", sidecar.StorageMigrateBarrierVerify, sidecar.StorageMigrateBarrierActivate, sidecar.StorageMigrateBarrierFree} {
		func() {
			defer nameTestCase(t, "kill at "+string(kill))()
			world := newWholeWorld(t)
			key, held := world.keepImport()
			killed := false
			engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
				if at == kill && !killed {
					killed = true
					return sidecar.StorageMigrateKill(at)
				}
				return nil
			})
			world.proposeWhole(engine)
			migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
			if kill != "" {
				if err == nil || !killed {
					t.Fatalf("the run passed the kill at %s: %v", kill, err)
				}
				migration, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			}
			if err != nil {
				t.Fatal(err)
			}
			world.checkMoved(migration, migrateWorldPaths())
			object, err := world.destination.cluster.Get(world.ctx, key)
			if err != nil {
				t.Fatalf("the import at the destination: %v", err)
			}
			if got, err := readAllAndClose(object); err != nil || !bytes.Equal(got, held) {
				t.Fatalf("the destination holds another import, of %d bytes: %v", len(got), err)
			}
		}()
	}
}

// Nobody files an import once its repo is active, so a move that cannot read the import stops before it activates the
// repo, and its next run carries it.
func TestStorageWholeMoveStopsWhereItsImportDoesNotGoAlong(t *testing.T) {
	world := newWholeWorld(t)
	key, held := world.keepImport()
	refused := 0
	engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
		if at == sidecar.StorageMigrateBarrierVerify {
			// the repo is verified, and what the run reads of its source from here on is the import alone
			world.source.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
				if !strings.HasSuffix(request.URL.Path, "/read") {
					return recorder.Result(), nil
				}
				refused++
				return storageMigrateRefusal(http.StatusForbidden, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE})
			}
		}
		return nil
	})
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err == nil || refused == 0 || migration.Repos[0].Step != sidecar.SidecarMigrationStepVerified {
		t.Fatalf("a move whose source refused the import %d times ended with %+v, %v", refused, migration, err)
	}
	world.source.reply = nil
	if migration, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
	object, err := world.destination.cluster.Get(world.ctx, key)
	if err != nil {
		t.Fatalf("the import at the destination: %v", err)
	}
	if got, err := readAllAndClose(object); err != nil || !bytes.Equal(got, held) {
		t.Fatalf("the destination holds another import, of %d bytes: %v", len(got), err)
	}
}

// An error no rule names ends the run as failed, and the person's next resume goes on from its record to the same end,
// wherever it came: a store whose log has left it never stays half moved.
func TestStorageWholeMoveGoesOnAfterAnError(t *testing.T) {
	for _, at := range []sidecar.StorageMigrateBarrier{
		sidecar.StorageMigrateBarrierInventory,
		sidecar.StorageMigrateBarrierHandedOver,
		sidecar.StorageMigrateBarrierFinal,
		sidecar.StorageMigrateBarrierVerify,
		sidecar.StorageMigrateBarrierActivate,
		sidecar.StorageMigrateBarrierFree,
		sidecar.StorageMigrateBarrierSwitch,
	} {
		func() {
			defer nameTestCase(t, "an error at "+string(at))()
			world := newWholeWorld(t)
			engine := world.wholeEngine(func(reached sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
				if reached == at {
					return errors.New("this device's disk takes no more")
				}
				return nil
			})
			world.proposeWhole(engine)
			migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
			if err == nil || migration.State != sidecar.SidecarMigrationFailed || !strings.Contains(migration.Error, "takes no more") || world.switched != 0 {
				t.Fatalf("the run an error stopped is %+v: %v", migration, err)
			}
			migration, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			if err != nil {
				t.Fatal(err)
			}
			world.checkMoved(migration, migrateWorldPaths())
			if world.switched != 1 || migration.Error != "" {
				t.Fatalf("the clients switched %d times, the error left is %q", world.switched, migration.Error)
			}
		}()
	}
}

// evs files a push's slots before the head they go with, so of two devices' pushes at once the one that loses leaves its
// slots behind for good. They are no part of the history that moves either, in a merge as in a whole move.
func TestStorageMovePassesOverASlotNoPushNames(t *testing.T) {
	for _, whole := range []bool{false, true} {
		world := newWholeWorld(t)
		left := false
		leave := func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
			if at != sidecar.StorageMigrateBarrierFinal || left {
				return nil
			}
			left = true
			_, err := world.source.cluster.PutIfNoneMatch(world.ctx, evsservice.SlotKey(repoId, sidecar.NewId()), []byte("a slot whose push lost its head"), nil)
			return err
		}
		var engine *sidecar.StorageMigrationEngine
		destinationId := sidecar.Id{}
		if whole {
			engine = world.wholeEngine(leave)
			world.proposeWhole(engine)
		} else {
			engine = world.engine(func(at sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
				return leave(at, repoId)
			})
			world.propose(engine)
			destinationId = world.holderId
		}
		migration, err := engine.Start(world.ctx, world.migrationId, destinationId, sidecar.SidecarActConfirmed)
		if err != nil || !left {
			t.Fatalf("whole %t: the move left a slot %t and ended %v", whole, left, err)
		}
		world.checkMoved(migration, migrateWorldPaths())
	}
}

// A device uploads a segment before the push that names it, so a move's source holds one whose push it refused as the repo
// went moving, until its collection takes it. It is no part of the history that moves: the move passes it over and asks
// the person nothing. One that a push names and the destination lacks still stops the repo by its name.
func TestStorageMovePassesOverASegmentNoPushNames(t *testing.T) {
	for _, test := range []struct{ whole, lost bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		func() {
			defer nameTestCase(t, fmt.Sprintf("%+v", test))()
			world := newWholeWorld(t)
			left, lost := false, ""
			leave := func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
				if at != sidecar.StorageMigrateBarrierFinal || left {
					return nil
				}
				left = true
				source, err := world.source.host.Blobs.SegmentCluster()
				if err != nil {
					return err
				}
				for i := range 8 {
					body := []byte(fmt.Sprintf("a segment whose push was refused, %d", i))
					if _, err := source.PutIfNoneMatch(world.ctx, fmt.Sprintf("seg/%s/%x", sidecar.EvsKeyId(repoId), sha256.Sum256(body)), body, nil); err != nil {
						return err
					}
				}
				if !test.lost {
					return nil
				}
				destination, err := world.destination.host.Blobs.SegmentCluster()
				if err != nil {
					return err
				}
				for key := range world.held {
					lost = key
					return destination.Delete(world.ctx, key)
				}
				return errors.New("the source held no segment as the move began")
			}
			var engine *sidecar.StorageMigrationEngine
			destinationId := sidecar.Id{}
			if test.whole {
				engine = world.wholeEngine(leave)
				world.proposeWhole(engine)
			} else {
				engine = world.engine(func(at sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
					return leave(at, repoId)
				})
				world.propose(engine)
				destinationId = world.holderId
			}
			migration, err := engine.Start(world.ctx, world.migrationId, destinationId, sidecar.SidecarActConfirmed)
			if err != nil || !left {
				t.Fatalf("the move left segments %t and ended %v", left, err)
			}
			if !test.lost {
				world.checkMoved(migration, migrateWorldPaths())
				return
			}
			if migration.State != sidecar.SidecarMigrationClashed || len(migration.Clashes) != 1 || migration.Clashes[0].Reason != sidecar.SidecarMigrationClashMismatch {
				t.Fatalf("a segment the destination lost left %s with clashes %v", migration.State, migration.Clashes)
			}
			if key := migration.Repos[0].MismatchKey; key != "seg/"+lost[strings.LastIndex(lost, "/")+1:] {
				t.Fatalf("the clash names %q, not the lost %s", key, lost)
			}
		}()
	}
}

// A whole move leaves the network's settings nowhere: where the store's log has gone and its settings find no room, the
// question on them offers a retry alone, a skip is refused with nothing changed, and the retry moves them.
func TestStorageWholeMoveNeverLeavesTheSettingsBehind(t *testing.T) {
	world := newWholeWorld(t)
	settings := &sidecar.SidecarMigrationRepo{RepoId: world.repoId, Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true}
	world.proposed, world.listed = []*sidecar.SidecarMigrationRepo{settings}, [][]*sidecar.SidecarMigrationRepo{{settings}}
	engine := world.wholeEngine(nil)
	world.destination.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/migrate") {
			return storageMigrateRefusal(http.StatusForbidden, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT})
		}
		return recorder.Result(), nil
	}
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil || migration.State != sidecar.SidecarMigrationClashed || !migration.LogHandedOver || len(migration.Clashes) != 1 ||
		migration.Clashes[0].Reason != sidecar.SidecarMigrationClashNoRoom {
		t.Fatalf("settings that find no room left the move %+v: %v", migration, err)
	}
	if answers := migration.Clashes[0].Answers(); !slices.Equal(answers, []sidecar.SidecarMigrationResolution{sidecar.SidecarMigrationRetry}) {
		t.Fatalf("the question on the settings offers %v", answers)
	}
	if _, err := engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationSkip, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageClashChoice) {
		t.Fatalf("leaving the settings behind: %v", err)
	}
	if held, err := engine.Get(world.migrationId); err != nil || held.State != sidecar.SidecarMigrationClashed || held.Repos[0].Finished() || world.switched != 0 {
		t.Fatalf("a refused answer left the move %+v: %v", held, err)
	}
	world.destination.reply = nil
	migration, err = engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationRetry, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
}

// repo/ of repoId at the move's destination, nil for none.
func (self *wholeWorld) placeOf(repoId sidecar.Id) *protocol.EvsRepoObject {
	self.t.Helper()
	repo, _, err := sidecar.ReadEvsRepoObject(self.ctx, self.destination.cluster, repoId)
	if errors.Is(err, sidecar.ErrEvsRepoNotFound) {
		return nil
	}
	if err != nil {
		self.t.Fatal(err)
	}
	return repo
}

// Once the log is handed over the destination says of each repo still to move that it is on its way, while the source still
// takes writes: a device that joins the network now knows of the repos from that log. Before it says nothing, and never of a
// repo that the source holds nothing of, whose own device creates it there. A run killed then goes on to the same end.
func TestStorageWholeMoveAnnouncesItsReposAsItsLogLeaves(t *testing.T) {
	world := newWholeWorld(t)
	neverId := sidecar.NewId()
	never := &sidecar.SidecarMigrationRepo{RepoId: neverId, Admin: true}
	world.proposed = append(world.proposed, never)
	world.listed = [][]*sidecar.SidecarMigrationRepo{{{RepoId: world.repoId, Admin: true}, never}}
	announced := false
	engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
		switch at {
		case sidecar.StorageMigrateBarrierInventory, sidecar.StorageMigrateBarrierHandedOver:
			if repo := world.placeOf(world.repoId); repo != nil {
				return fmt.Errorf("at %s the destination already keeps a place: %s", at, repo.GetState())
			}
		case sidecar.StorageMigrateBarrierDetect:
			announced = true
			return sidecar.StorageMigrateKill(at)
		}
		return nil
	})
	world.proposeWhole(engine)
	if _, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed); err == nil || !announced {
		t.Fatalf("the run passed the kill: %v", err)
	}
	if repo := world.placeOf(world.repoId); repo.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || world.arrivals != 0 {
		t.Fatalf("the repo still to move is %s at the destination after %d arrivals", repo.GetState(), world.arrivals)
	}
	if repo := world.placeOf(neverId); repo != nil {
		t.Fatalf("a repo the source holds nothing of is %s at the destination", repo.GetState())
	}
	joined := world.migrateClient("r", world.destination, NewFakeStore().Root())
	_, err := joined.Repo(world.repoId).ListRefs(world.ctx, &sidecar.EvsListRefsArgs{})
	if refusal, ok := sidecar.EvsErrorOf(err); !ok || refusal.Code != protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING || !refusal.Arriving {
		t.Fatalf("a device that joined meanwhile is told %v", err)
	}
	paths := migrateWorldPaths()
	paths["ledger/meanwhile"] = []byte("written while the repo waits for its turn")
	if _, err := world.writer.write("ledger/meanwhile", paths["ledger/meanwhile"]); err != nil {
		t.Fatalf("the source took no write of a repo that waits: %v", err)
	}
	migration, err := world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, paths)
	for _, repo := range migration.Repos {
		if repo.Reserved {
			t.Fatalf("a place is still kept after the move: %+v", repo)
		}
	}
}

// A repo that finds no room after the log left and is then left behind has its place given back before the clients switch,
// also where the destination does not answer at first: a device that asks for the repo is told where it stayed, and not for
// good that it comes.
func TestStorageWholeMoveGivesBackThePlaceOfARepoLeftBehind(t *testing.T) {
	world := newWholeWorld(t)
	engine := world.wholeEngine(nil)
	asked, silent := 0, true
	world.destination.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
		switch {
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/migrate"):
			return storageMigrateRefusal(http.StatusForbidden, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT})
		case strings.HasSuffix(request.URL.Path, "/move"):
			asked += 1
			if silent {
				return nil, io.ErrUnexpectedEOF
			}
		}
		return recorder.Result(), nil
	}
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil || migration.State != sidecar.SidecarMigrationClashed || len(migration.Clashes) != 1 || !migration.Repos[0].Reserved || asked != 0 {
		t.Fatalf("a repo that finds no room: %+v, %v, given back %d times", migration, err, asked)
	}
	migration, err = engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationSkip, sidecar.SidecarActConfirmed)
	if err == nil || migration.State != sidecar.SidecarMigrationPaused || !migration.Repos[0].Reserved || asked == 0 || world.switched != 0 {
		t.Fatalf("a give-back with no answer: %+v, %v, after %d tries and %d switches", migration, err, asked, world.switched)
	}
	silent = false
	migration, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil || migration.State != sidecar.SidecarMigrationDone || migration.Repos[0].Reserved || world.switched != 1 {
		t.Fatalf("the move without the repo: %+v, %v, after %d switches", migration, err, world.switched)
	}
	if repo := world.placeOf(world.repoId); repo.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED || repo.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_ISLAND {
		t.Fatalf("the repo left behind is %s to %s at the destination", repo.GetState(), repo.GetMovedTo())
	}
}

// A store that moved away comes back whole into the tombstone it left (§11.13.1's again row), once its frees are done:
// the history it left with and what the other store took since, at the one that held it first. Started before that, the
// move waits, says why, and goes on when it is started again.
func TestStorageWholeMoveComesBackIntoItsTombstone(t *testing.T) {
	world := newWholeWorld(t)
	engine := world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	paths := migrateWorldPaths()
	world.checkMoved(migration, paths)

	home, away := world.source, world.destination
	world.clock.Advance(time.Minute)
	world.useStore(away)
	writer := world.device("w", nil)
	for _, path := range []string{"ledger/c", "ledger/d"} {
		paths[path] = bytes.Repeat([]byte("written to the other store; "), 20000)
		if _, err := writer.write(path, paths[path]); err != nil {
			t.Fatal(err)
		}
	}
	left := world.migrationId
	world.source, world.destination, world.down = away, home, true
	world.migrationId, world.held, world.verified = sidecar.NewId(), nil, map[sidecar.Id]bool{}
	engine = world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err = engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	if err == nil || !strings.Contains(err.Error(), "still deletes the copy of this repo") || migration != nil && migration.State != sidecar.SidecarMigrationPaused {
		t.Fatalf("before the store freed its copy the move is %+v: %v", migration, err)
	}
	outcome, err := evsservice.RunShred(world.ctx, home.host.ServiceHost(), &evsservice.EvsShredDeps{
		// the world's one gkm keeps its groups on this cluster for both stores
		ShredGroup: func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
			return nil
		},
	}, evsservice.EvsShredArgs(world.repoId, left, false))
	if err != nil || outcome != evsservice.EvsShredFirstPassDone {
		t.Fatalf("the moved repo's frees: %v, %v", outcome, err)
	}
	migration, err = engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, paths)
	if world.switched != 2 {
		t.Fatalf("the clients switched %d times", world.switched)
	}
}

// A destination that refuses the log leaves the store as it was: nothing cut, nothing placed, the source taking writes
// and the migration pending again with its reason, from which a later start moves it.
func TestStorageWholeMoveRefusedByItsDestinationGoesBackWhole(t *testing.T) {
	world := newWholeWorld(t)
	world.handOver = func() error {
		return fmt.Errorf("%w: another log stands there", sidecar.ErrStorageMigrationHandoverRefused)
	}
	engine := world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageMigrationHandoverRefused) {
		t.Fatalf("a refused handover: %v", err)
	}
	if migration.State != sidecar.SidecarMigrationPending || migration.Destination != nil || !strings.Contains(migration.Error, "another log") {
		t.Fatalf("a refused handover left the migration %s toward %v: %q", migration.State, migration.Destination, migration.Error)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE || world.arrivals != 0 || world.switched != 0 {
		t.Fatalf("the source is %s, after %d arrivals and %d switches", state, world.arrivals, world.switched)
	}
	paths := migrateWorldPaths()
	later := []byte("written after the refusal")
	if _, err := world.writer.write("ledger/later", later); err != nil {
		t.Fatalf("the store took no write after a refused handover: %v", err)
	}
	paths["ledger/later"] = later
	world.handOver = func() error { return nil }
	migration, err = engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, paths)
}

// A repo this device does not administer stops the move before the log leaves, and one made while the log was stopping
// pauses it, so no repo is ever left in a store whose log is gone without the person's word.
func TestStorageWholeMoveListsItsReposBeforeItsLogLeaves(t *testing.T) {
	world := newWholeWorld(t)
	adminId, lateId := sidecar.NewId(), sidecar.NewId()
	mine := &sidecar.SidecarMigrationRepo{RepoId: world.repoId, Admin: true}
	late := &sidecar.SidecarMigrationRepo{RepoId: lateId, AdminDeviceId: &adminId}
	world.listed = [][]*sidecar.SidecarMigrationRepo{{mine}, {mine, late}}
	engine := world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err == nil || migration.State != sidecar.SidecarMigrationPaused || world.handed != 0 || world.arrivals != 0 {
		t.Fatalf("a repo made as the log stopped: %v, %+v after %d handovers", err, migration, world.handed)
	}
	migration, err = engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageClashOpen) || world.handed != 0 || world.arrivals != 0 {
		t.Fatalf("a repo of another device's: %v after %d handovers", err, world.handed)
	}
	if migration.State != sidecar.SidecarMigrationClashed || len(migration.Clashes) != 1 || migration.Clashes[0].RepoId != lateId ||
		migration.Clashes[0].Reason != sidecar.SidecarMigrationClashNoAdmin {
		t.Fatalf("the repo this device does not administer: %+v", migration)
	}
	migration, err = engine.Resolve(world.ctx, world.migrationId, lateId, sidecar.SidecarMigrationSkip, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
	if len(migration.Repos) != 2 || migration.Repos[1].Step != sidecar.SidecarMigrationStepSkipped {
		t.Fatalf("the repo left behind: %+v", migration.Repos)
	}
}

// A repo this device does not administer moves once the person answers that this device takes it: it joins the repo's
// admins before the log leaves, asked once however the answer to its statement is lost, and a log that refuses it leaves
// the clash open with its reason and nothing moved.
func TestStorageWholeMoveTakesARepoByThePersonsAnswer(t *testing.T) {
	world := newWholeWorld(t)
	world.administer = func(ctx context.Context, repoId sidecar.Id) error {
		t.Error("a statement nobody asked for")
		return nil
	}
	adminId := sidecar.NewId()
	others := &sidecar.SidecarMigrationRepo{RepoId: world.repoId, AdminDeviceId: &adminId, Name: "Photos", Joins: true}
	refused := *others
	refused.Joins = false
	world.listed = [][]*sidecar.SidecarMigrationRepo{{&refused}}
	take := func(engine *sidecar.StorageMigrationEngine) (*sidecar.SidecarMigration, error) {
		return engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationTake, sidecar.SidecarActConfirmed)
	}

	engine := world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageClashOpen) || len(migration.Clashes) != 1 || migration.Clashes[0].Name != "Photos" ||
		slices.Contains(migration.Clashes[0].Answers(), sidecar.SidecarMigrationTake) {
		t.Fatalf("a repo whose log takes no statement of this device's: %v, %+v", err, migration)
	}
	if _, err := take(engine); !errors.Is(err, sidecar.ErrStorageClashChoice) {
		t.Fatalf("an answer the clash did not offer: %v", err)
	}

	world.listed = [][]*sidecar.SidecarMigrationRepo{{others}}
	asked := 0
	world.administer = func(ctx context.Context, repoId sidecar.Id) error {
		asked += 1
		if repoId != world.repoId || world.handed != 0 {
			t.Errorf("asked for %s after %d handovers", repoId, world.handed)
		}
		return fmt.Errorf("%w: neither a repo admin nor a config writer", sidecar.ErrConfigAuthority)
	}
	engine = world.wholeEngine(nil)
	migration, err = engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationRetry, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageClashOpen) || asked != 0 || len(migration.Clashes) != 1 ||
		!slices.Contains(migration.Clashes[0].Answers(), sidecar.SidecarMigrationTake) {
		t.Fatalf("a retry nobody answered with take: %v, %+v, asked %d times", err, migration, asked)
	}
	migration, err = take(engine)
	if !errors.Is(err, sidecar.ErrStorageClashOpen) || asked != 1 || len(migration.Clashes) != 1 ||
		!strings.Contains(migration.Clashes[0].Error, "neither a repo admin nor a config writer") || migration.Repos[0].Take {
		t.Fatalf("a statement the log refused: %v, %+v, asked %d times", err, migration, asked)
	}
	if world.handed != 0 || world.arrivals != 0 {
		t.Fatalf("a refused answer moved something: %d handovers, %d arrivals", world.handed, world.arrivals)
	}

	// the statement lands and its answer is lost
	world.administer = func(ctx context.Context, repoId sidecar.Id) error {
		asked += 1
		world.listed = [][]*sidecar.SidecarMigrationRepo{{{RepoId: world.repoId, Admin: true}}}
		return sidecar.ErrSidecarActPending
	}
	migration, err = take(world.wholeEngine(nil))
	if err == nil || migration.State != sidecar.SidecarMigrationPaused || asked != 2 || world.handed != 0 {
		t.Fatalf("a statement whose answer was lost: %v, %+v, asked %d times", err, migration, asked)
	}
	migration, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
	if asked != 2 {
		t.Fatalf("the statement was filed %d times", asked-1)
	}
}

// A repo bound to this device's own member, as their vault another device of theirs made is, moves without a question
// where the move named it: the device joins its admins as the move the person confirmed starts, and no repo is left
// behind.
func TestStorageWholeMoveJoinsItsOwnMembersRepos(t *testing.T) {
	world := newWholeWorld(t)
	adminId := sidecar.NewId()
	own := &sidecar.SidecarMigrationRepo{RepoId: world.repoId, AdminDeviceId: &adminId, Joins: true, Own: true}
	world.proposed = []*sidecar.SidecarMigrationRepo{own}
	world.listed = [][]*sidecar.SidecarMigrationRepo{{own}}
	asked := 0
	world.administer = func(ctx context.Context, repoId sidecar.Id) error {
		asked += 1
		if repoId != world.repoId || world.handed != 0 {
			t.Errorf("asked for %s after %d handovers", repoId, world.handed)
		}
		world.listed = [][]*sidecar.SidecarMigrationRepo{{{RepoId: world.repoId, Admin: true}}}
		return nil
	}
	engine := world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil || asked != 1 {
		t.Fatalf("the vault another device made: %v, %+v, asked %d times", err, migration, asked)
	}
	world.checkMoved(migration, migrateWorldPaths())
}

// Where api takes no entry since the plan ended, the device cannot join the admins of the person's vault: the move asks
// and says why before the log leaves, instead of trying again for good, and goes on once the vault is left behind.
func TestStorageWholeMoveSaysALogThatTakesNoEntry(t *testing.T) {
	for _, listedClosed := range []bool{false, true} {
		world := newWholeWorld(t)
		adminId, vaultId := sidecar.NewId(), sidecar.NewId()
		vault := &sidecar.SidecarMigrationRepo{RepoId: vaultId, AdminDeviceId: &adminId, Joins: true, Own: true}
		if listedClosed {
			vault = &sidecar.SidecarMigrationRepo{RepoId: vaultId, AdminDeviceId: &adminId, Error: "the log takes no entry since its plan ended"}
		}
		world.proposed = []*sidecar.SidecarMigrationRepo{{RepoId: world.repoId, Admin: true}, vault}
		world.listed = [][]*sidecar.SidecarMigrationRepo{{{RepoId: world.repoId, Admin: true}, vault}}
		asked := 0
		world.administer = func(ctx context.Context, repoId sidecar.Id) error {
			asked += 1
			return fmt.Errorf("%w: %w", sidecar.ErrSidecarActPending, &sidecar.SidecarApiError{
				Route: "POST /network/config/delta", Status: http.StatusConflict, Code: "local_store",
			})
		}
		engine := world.wholeEngine(nil)
		world.proposeWhole(engine)
		if pending, err := engine.Get(world.migrationId); err != nil || slices.ContainsFunc(pending.Repos, func(repo *sidecar.SidecarMigrationRepo) bool { return repo.Error != "" }) {
			t.Fatalf("the move before its start: %+v, %v", pending, err)
		}
		migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
		if !errors.Is(err, sidecar.ErrStorageClashOpen) || migration.State != sidecar.SidecarMigrationClashed || len(migration.Clashes) != 1 ||
			migration.Clashes[0].RepoId != vaultId || !strings.Contains(migration.Clashes[0].Error, "takes no entry since its plan ended") {
			t.Fatalf("a vault whose admins this device cannot join: %v, %+v", err, migration)
		}
		if want := map[bool]int{false: 1}[listedClosed]; asked != want || world.handed != 0 || world.arrivals != 0 {
			t.Fatalf("asked %d times, with %d handovers and %d arrivals", asked, world.handed, world.arrivals)
		}
		migration, err = engine.Resolve(world.ctx, world.migrationId, vaultId, sidecar.SidecarMigrationSkip, sidecar.SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		world.checkMoved(migration, migrateWorldPaths())
	}
}

// The person's own repo that the move did not name before its start, one made since, is asked about like any other: no
// statement of this device's goes out for it, at the start or at a retry, until the person answers with take.
func TestStorageWholeMoveAsksOfAnOwnRepoItDidNotName(t *testing.T) {
	world := newWholeWorld(t)
	adminId, vaultId := sidecar.NewId(), sidecar.NewId()
	world.listed = [][]*sidecar.SidecarMigrationRepo{{
		{RepoId: world.repoId, Admin: true}, {RepoId: vaultId, AdminDeviceId: &adminId, Joins: true, Own: true},
	}}
	asked := []sidecar.Id{}
	world.administer = func(ctx context.Context, repoId sidecar.Id) error {
		asked = append(asked, repoId)
		return fmt.Errorf("%w: not today", sidecar.ErrConfigAuthority)
	}
	engine := world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	for _, when := range []string{"the start", "a retry"} {
		if !errors.Is(err, sidecar.ErrStorageClashOpen) || len(asked) != 0 || world.handed != 0 || len(migration.Clashes) != 1 ||
			migration.Clashes[0].RepoId != vaultId || !slices.Contains(migration.Clashes[0].Answers(), sidecar.SidecarMigrationTake) {
			t.Fatalf("%s with a vault made since: %v, %+v, asked for %v", when, err, migration, asked)
		}
		for _, repo := range migration.Repos {
			if repo.JoinsAdmins() || repo.Movable() != (repo.RepoId == world.repoId) {
				t.Fatalf("after %s the move shows %+v", when, repo)
			}
		}
		if when == "the start" {
			migration, err = engine.Resolve(world.ctx, world.migrationId, vaultId, sidecar.SidecarMigrationRetry, sidecar.SidecarActConfirmed)
		}
	}
	if _, err = engine.Resolve(world.ctx, world.migrationId, vaultId, sidecar.SidecarMigrationTake, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageClashOpen) ||
		!slices.Equal(asked, []sidecar.Id{vaultId}) {
		t.Fatalf("the answer take: %v, asked for %v", err, asked)
	}
}

// A move between two stores devices hold is refused with its reason before a destination or a state is recorded.
func TestStorageWholeMoveBetweenHeldStoresIsRefused(t *testing.T) {
	world := newWholeWorld(t)
	engine := world.wholeEngine(nil)
	holderId, otherId := world.holderId, sidecar.NewId()
	if _, err := engine.ProposeWhole(world.ctx, &sidecar.StorageMigrationProposal{
		MigrationId:  world.migrationId,
		Reason:       sidecar.SidecarMigrationDesignated,
		Source:       sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, GenesisSha256: world.log.GenesisSha256()},
		Destinations: []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeNetwork, HolderId: &otherId}},
		Repos:        []*sidecar.SidecarMigrationRepo{{RepoId: world.repoId, Admin: true}},
	}); err != nil {
		t.Fatal(err)
	}
	migration, err := engine.Start(world.ctx, world.migrationId, otherId, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) || migration.State != sidecar.SidecarMigrationPending || migration.Destination != nil {
		t.Fatalf("a whole move into a held store: %v, %+v", err, migration)
	}
	if world.sourceOpen != 0 {
		t.Fatal("a refused move opened its stores")
	}
}

// Names the table case a test failed in. Defer the returned func at the top of the case: it runs even when the case
// stops the test with t.Fatal, so a failure says which case it came from.
func nameTestCase(t *testing.T, name string) func() {
	failedBefore := t.Failed()
	return func() {
		if !failedBefore && t.Failed() {
			t.Logf("the failure above is in the case %q", name)
		}
	}
}
