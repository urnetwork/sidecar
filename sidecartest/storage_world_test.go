//go:build !ios_extension && !sidecar_http

// The migration engine end to end (storage-migrate-engine; §11.13.1's moves, copy, verify and resume rows; FS-132's
// M2 direction on T2): the epoch world's repo, on a source evs, moved by a repo admin's sidecar.StorageMigrationEngine
// to a second, empty evs (the destination store) through its place, /migrate, list and /move routes. The history
// arrives under its own chain and a fresh reader reads it from the destination; the source ends moved; a write the
// source took mid-run moves before the free; a kill at every barrier resumes from the record to the same end; a pause
// stops at the next barrier and Resume finishes; only a confirmed act runs it. FI-33's oracle is bound to every run
// here (migrateWorld.engine): at each barrier the source keeps every segment it held when the run began, byte for
// byte, and a repo reaches its free only once its verification has passed.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store of the migration world: its host, cluster and engine.
type migrateStore struct {
	host    *FakeHost
	cluster sidecar.BlobCluster
	engine  *evsservice.EvsEngine
	// the engine's own, which nothing but heldByADevice changes, before a move begins
	settings *evsservice.EvsSettings
	// The response presented to the mover, after the store completes its request.
	reply func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error)
	// Called with each of the mover's requests before the store takes it.
	before func(request *http.Request)
	// The authorization state a client of the store reads, nil for the world's newest.
	config func() sidecar.GkmAuthView
	// Files a client's own statements, nil for none.
	file func(label string) sidecar.EvsFileStatementFunction
}

// The world's current site as a store.
func (self *epochWorld) currentStore() *migrateStore {
	return &migrateStore{host: self.host, cluster: self.cluster, engine: self.engine, settings: self.settings}
}

// Makes the store that of one of the network's own devices, or the hosted one. The hosted store frees a repo that leaves it
// only once its mover has proven that it has all of it, which a whole move into a device's store alone does.
func (self *migrateStore) heldByADevice(held bool) {
	self.settings.LocalStoreRoutes = held
}

// Makes the world's evs the store's.
func (self *epochWorld) useStore(store *migrateStore) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.host, self.cluster, self.engine, self.settings = store.host, store.cluster, store.engine, store.settings
}

// A second, empty store beside the world's, its groups returned as §19.10's groups row leaves them; the world's evs
// stays the source's.
func (self *epochWorld) destinationStore() *migrateStore {
	source := self.currentStore()
	self.loseSiteUnplaced(&depositAuthState{networkId: self.networkId, kind: self.kind})
	destination := self.currentStore()
	self.useStore(source)
	return destination
}

// A transport to one store's engine, whatever the world's current one.
type migrateTransport struct {
	store *migrateStore
}

func (self *migrateTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if before := self.store.before; before != nil {
		before(request)
	}
	recorder := httptest.NewRecorder()
	self.store.engine.Handler().ServeHTTP(recorder, request)
	for {
		started, finished, changed := self.store.engine.StepEights()
		if started == finished {
			break
		}
		<-changed
	}
	if reply := self.store.reply; reply != nil {
		return reply(request, recorder)
	}
	return recorder.Result(), nil
}

// The mover's client of store: label's signer, its own sealed store.
func (self *epochWorld) migrateClient(label string, store *migrateStore, sealed sidecar.SidecarStore) *sidecar.EvsClient {
	t := self.t
	t.Helper()
	signer := self.signers[label]
	gkm := self.gkm.Client(signer.SidecarId, signer.Sign)
	gkm.AuthAdvanced(self.currentView())
	identity := &sidecar.SidecarIdentity{NetworkId: self.networkId, SidecarId: signer.SidecarId, ClientId: self.clientId, Generation: 1, IdentityPublicKey: signer.PublicKey()}
	config := store.config
	if config == nil {
		config = func() sidecar.GkmAuthView { return self.currentView() }
	}
	var file sidecar.EvsFileStatementFunction
	if store.file != nil {
		file = store.file(label)
	}
	client, err := sidecar.NewEvsClient(&sidecar.EvsClientArgs{
		NetworkId:     self.networkId,
		EvsUrl:        "https://evs.example",
		Transport:     &migrateTransport{store: store},
		FileStatement: file,
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			connectSidecarId := connect.Id(signer.SidecarId)
			return store.host.Authenticator.Issue(&sidecar.Principal{
				NetworkId: connect.Id(self.networkId), ClientId: connect.Id(self.clientId), SidecarId: &connectSidecarId,
				Audience: evsservice.EvsAudience, Scopes: scopes, IssuedAt: self.clock.Now(), ExpiresAt: self.clock.Now().Add(15 * time.Minute),
			}), nil
		},
		Sign:     sidecar.EvsSignFunction(signer.Sign),
		Identity: func() *sidecar.SidecarIdentity { return identity },
		Gkm:      gkm,
		Store:    sealed,
		Config:   config,
		Clock:    &epochDeviceClock{clock: self.clock},
		Log:      sidecar.NewNoopLogger(),
		Settings: sidecar.DefaultEvsSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	// as every client a move opens
	return client
}

// The migration world: the epoch world's record repo with a small and a large entry, its admin w, a destination.
type migrateWorld struct {
	*epochWorld
	writer      *epochDevice
	source      *migrateStore
	destination *migrateStore
	// the mover's records, which outlive an engine
	records     sidecar.SidecarStore
	migrationId sidecar.Id
	holderId    sidecar.Id
	// the device whose store the source is
	sourceHolderId sidecar.Id
	keys           *migrateWorldKeys
	// FI-33's oracle: the source's segments when the first engine was made, and the repos verified since
	held     map[string][sha256.Size]byte
	verified map[sidecar.Id]bool
	// a merge's entry doesn't stand yet
	notGiven bool
	// what a test sets on an engine's args, nil for nothing
	configure func(args *sidecar.StorageMigrationEngineArgs)
}

// The world's newest state as the destination's evs reads it: the mover's store is designated, and given over by the
// migration's own entry unless the world says that it isn't yet.
type migrateWorldView struct {
	*FakeGkmAuthView
	world *migrateWorld
}

// The same over a real log's state.
type migrateWorldConfigView struct {
	*sidecar.ConfigState
	world *migrateWorld
}

func (self *migrateWorldView) HostedStorageSources() []sidecar.ConfigIndexer {
	return self.world.storageSources()
}

func (self *migrateWorldConfigView) HostedStorageSources() []sidecar.ConfigIndexer {
	return self.world.storageSources()
}

func (self *migrateWorldView) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool) {
	return self.world.storeMergeOf(self.FakeGkmAuthView, sourceGenesisSha256)
}

func (self *migrateWorldConfigView) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool) {
	return self.world.storeMergeOf(self.ConfigState, sourceGenesisSha256)
}

func (self *migrateWorld) storageSources() []sidecar.ConfigIndexer {
	return []sidecar.ConfigIndexer{{SidecarId: self.signers["w"].SidecarId, At: 1}}
}

func (self *migrateWorld) storeMergeOf(view sidecar.GkmAuthView, sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool) {
	world := self
	if world.notGiven || world.keys == nil || world.keys.sourceGenesis != sourceGenesisSha256 {
		return sidecar.ConfigHostedMerge{}, false
	}
	return sidecar.ConfigHostedMerge{
		SourceGenesisSha256: sourceGenesisSha256, SidecarId: world.signers["w"].SidecarId, MigrationId: world.migrationId, At: 2,
		Repos: []sidecar.ConfigHostedMergeRepo{{RepoId: world.repoId, RefsSha256: world.filedRefs(view), GroupFormSha256: world.keys.groupFormDigest}},
	}, true
}

// The root that the boundaries on the destination prove themselves under, as the mover filed them.
func (self *migrateWorld) filedRefs(view sidecar.GkmAuthView) [sha256.Size]byte {
	world := self
	prefix := evsservice.ReseedKey(world.repoId, sidecar.Id{})
	prefix = prefix[:strings.LastIndexByte(prefix, '/')+1]
	infos, _, err := world.destination.cluster.List(world.ctx, prefix, "", 1000)
	if err != nil {
		return [sha256.Size]byte{}
	}
	for _, info := range infos {
		object, err := world.destination.cluster.Get(world.ctx, info.Key)
		if err != nil {
			continue
		}
		raw, err := readAllAndClose(object)
		if err != nil {
			continue
		}
		if boundary, err := sidecar.VerifyEvsMovedInRepo(view, raw, world.repoId); err == nil {
			if root, err := boundary.RefsRoot(); err == nil {
				return root
			}
		}
	}
	return sidecar.NewEvsMovedRefs(world.repoId).Digest()
}

// The merge world's authenticated GKM seam, with a destination holder waiting for its reader key.
type migrateWorldKeys struct {
	world           *migrateWorld
	holder          sidecar.GkmHolder
	sourceGenesis   [sha256.Size]byte
	groupFormDigest [sha256.Size]byte
	// the destination's newest group and the source's generation it was formed at, the zero id and 0 before the first form
	formedGroup      sidecar.Id
	formedGeneration uint64
	// a mover that carries nothing past its first form
	blind                     bool
	sourceUnavailable         bool
	wait                      bool
	forms, grants, deliveries int
	// files the repo's RepoCreate in the destination's log, nil for a destination whose log names it already
	createRepo func(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id) error
	// hears of each repo the destination serves, nil for a device with no clients there
	moved func(ctx context.Context, repoId sidecar.Id)
}

func (self *migrateWorldKeys) SourceHolders(ctx context.Context, repoId sidecar.Id) (sidecar.GkmHolders, error) {
	if self.sourceUnavailable {
		return nil, errors.New("the source store closed")
	}
	return sidecar.GkmHolders{self.holder}, nil
}

func (self *migrateWorldKeys) DestinationHolders(ctx context.Context, repoId sidecar.Id) (sidecar.GkmHolders, error) {
	return sidecar.GkmHolders{self.holder}, nil
}

func (self *migrateWorldKeys) Form(ctx context.Context, repoId sidecar.Id) error {
	self.forms++
	world := self.world
	sourceGroup, top, ok := world.gkm.Newest(repoId)
	if !ok {
		return errors.New("the fixture has no source group")
	}
	destinationGroup, previousGroup := sidecar.NewId(), sourceGroup
	if self.formedGroup != (sidecar.Id{}) {
		previousGroup = self.formedGroup
	}
	ladder := sidecar.NewGkmMovedLadderFold(repoId)
	for generation := uint64(1); generation <= top; generation++ {
		object, err := world.source.cluster.Get(ctx, sidecar.GkmGenerationPath(sourceGroup, generation))
		if err != nil {
			return err
		}
		raw, err := readAllAndClose(object)
		if err != nil {
			return err
		}
		if err := ladder.Add(raw); err != nil {
			return err
		}
		if _, err := world.destination.cluster.PutIfNoneMatch(ctx, sidecar.GkmGenerationPath(destinationGroup, generation), raw, nil); err != nil {
			return err
		}
	}
	move := &sidecar.GkmMovedLadder{
		MigrationId: world.migrationId, SourceGenesis: self.sourceGenesis, Digest: ladder.Digest(), Cause: sidecar.GkmCauseRequest,
	}
	pin := world.currentView().Pin()
	if config := world.destination.config; config != nil {
		pin = config().Pin()
	}
	body, err := proto.Marshal(&protocol.GroupForm{
		RepoId: repoId.Bytes(), GroupId: destinationGroup.Bytes(), PreviousGroupId: previousGroup.Bytes(),
		Generation: top, Auth: pin, Moved: move.Bytes(),
	})
	if err != nil {
		return err
	}
	signed, err := world.signers["w"].Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
	if err != nil {
		return err
	}
	raw, err := proto.Marshal(signed)
	if err != nil {
		return err
	}
	_, err = world.destination.cluster.PutIfNoneMatch(ctx, gkmservice.GkmFormKey(repoId, uint64(self.forms)), raw, nil)
	if err == nil {
		self.groupFormDigest = sha256.Sum256(raw)
		self.formedGroup, self.formedGeneration = destinationGroup, top
	}
	return err
}

// Forms again where the source turned the repo's key since the last form.
func (self *migrateWorldKeys) FollowMigrationSource(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id, cause sidecar.GkmCause) (bool, error) {
	if self.blind {
		return false, nil
	}
	if self.sourceUnavailable {
		return false, errors.New("the source store closed")
	}
	if _, top, ok := self.world.gkm.Newest(repoId); !ok || top <= self.formedGeneration {
		return false, nil
	}
	return true, self.Form(ctx, repoId)
}

// The destination form selected by the fixture's carry.
func (self *migrateWorldKeys) MigrationGroupFormDigest(migrationId sidecar.Id, repoId sidecar.Id) ([sha256.Size]byte, error) {
	if migrationId != self.world.migrationId || repoId != self.world.repoId || self.groupFormDigest == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, sidecar.ErrGkmKeyMissing
	}
	return self.groupFormDigest, nil
}

// Checks the signed group's identity and role in the fixture's frozen source copy.
func (self *migrateWorldKeys) CheckMigrationCutover(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id, cause sidecar.GkmCause) error {
	if self.sourceUnavailable || cause != sidecar.GkmCauseRequest || self.world.repoState(self.world.source) != protocol.EvsRepoState_EVS_REPO_MOVING {
		return sidecar.ErrGkmReformRefused
	}
	_, err := self.MigrationGroupFormDigest(migrationId, repoId)
	return err
}

func (self *migrateWorldKeys) Deliver(ctx context.Context, repoId sidecar.Id, holder sidecar.GkmHolder) error {
	if self.wait {
		return sidecar.ErrStorageMigrateKeysWaits
	}
	self.deliveries++
	return nil
}

func (self *migrateWorldKeys) RecoveryWrap(ctx context.Context, repoId sidecar.Id, memberId []byte) error {
	return errors.New("the test holder does not have a recovery binding")
}

func (self *migrateWorldKeys) MarkRotation(ctx context.Context, repoId sidecar.Id, cause sidecar.GkmCause) error {
	return nil
}

func newMigrateWorld(t *testing.T) *migrateWorld {
	t.Helper()
	world, writer, _ := newMirrorWorld(t)
	mirrorWorldAdmin(world, "w")
	return newMigrateWorldOf(t, world, writer)
}

// The migration world over what world's current store holds, written by writer, its admin.
func newMigrateWorldOf(t *testing.T, world *epochWorld, writer *epochDevice) *migrateWorld {
	t.Helper()
	migrate := &migrateWorld{
		epochWorld: world, writer: writer, source: world.currentStore(), destination: world.destinationStore(),
		records: NewFakeStore().Root(), migrationId: sidecar.NewId(), holderId: sidecar.NewId(), sourceHolderId: sidecar.NewId(),
		verified: map[sidecar.Id]bool{},
	}
	world.gate.stateLock.Lock()
	world.gate.with = func(view sidecar.GkmAuthView) sidecar.GkmAuthView {
		if state, real := view.(*sidecar.ConfigState); real {
			return &migrateWorldConfigView{ConfigState: state, world: migrate}
		}
		return &migrateWorldView{FakeGkmAuthView: view.(*FakeGkmAuthView), world: migrate}
	}
	world.gate.stateLock.Unlock()
	migrate.source.heldByADevice(true)
	migrate.formGroup()
	return migrate
}

// The groups step as gkm's migrate route leaves it: the source's gkm objects of the repo, its GroupForm and its group's,
// on the destination byte for byte, create-once.
func (self *migrateWorld) copyGroups(ctx context.Context, migrationId sidecar.Id, source sidecar.StorageStoreRef, destination sidecar.StorageStoreRef, repoId sidecar.Id) error {
	for startAfter := ""; ; {
		objects, more, err := self.source.cluster.List(ctx, "gkm/", startAfter, 1000)
		if err != nil {
			return err
		}
		for _, info := range objects {
			object, err := self.source.cluster.Get(ctx, info.Key)
			if err != nil {
				return err
			}
			body, err := readAllAndClose(object)
			if err != nil {
				return err
			}
			if _, err := self.destination.cluster.PutIfNoneMatch(ctx, info.Key, body, nil); err != nil && !errors.Is(err, sidecar.ErrBlobPrecondition) {
				return err
			}
			startAfter = info.Key
		}
		if !more {
			return nil
		}
	}
}

// The source's GroupForm of the repo, as a real gkm keeps it beside the group (the fake gkm keeps none).
func (self *migrateWorld) formGroup() {
	t := self.t
	groupId, generation, ok := self.gkm.Newest(self.repoId)
	if !ok {
		t.Fatal("the fake gkm holds no group of the repo")
	}
	formBody, err := proto.Marshal(&protocol.GroupForm{RepoId: self.repoId.Bytes(), GroupId: groupId.Bytes(), Generation: generation})
	if err != nil {
		t.Fatal(err)
	}
	form, err := self.signers["w"].Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, formBody, nil)
	if err != nil {
		t.Fatal(err)
	}
	formBytes, err := proto.Marshal(form)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := self.source.cluster.PutIfNoneMatch(self.ctx, gkmservice.GkmFormKey(self.repoId, 1), formBytes, nil); err != nil {
		t.Fatal(err)
	}
}

// The source's segments of the repo, by key, each with its bytes' SHA-256.
func (self *migrateWorld) sourceSegments() map[string][sha256.Size]byte {
	t := self.t
	t.Helper()
	cluster, err := self.source.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	segments := map[string][sha256.Size]byte{}
	prefix := "seg/" + sidecar.EvsKeyId(self.repoId) + "/"
	for startAfter := ""; ; {
		objects, more, err := cluster.List(self.ctx, prefix, startAfter, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, info := range objects {
			object, err := cluster.Get(self.ctx, info.Key)
			if err != nil {
				t.Fatal(err)
			}
			body, err := readAllAndClose(object)
			if err != nil {
				t.Fatal(err)
			}
			segments[info.Key] = sha256.Sum256(body)
			startAfter = info.Key
		}
		if !more {
			return segments
		}
	}
}

// FI-33's oracle at a barrier (§22's FI-33; D-TEST-19): the source keeps every segment it held when the run began,
// byte for byte, until its repo's free moves it, and the free's barrier comes only after the repo's verification.
func (self *migrateWorld) fi33(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
	if at == sidecar.StorageMigrateBarrierVerify {
		self.verified[repoId] = true
	}
	if at == sidecar.StorageMigrateBarrierFree && !self.verified[repoId] {
		return fmt.Errorf("FI-33: repo %s reached its free unverified", repoId)
	}
	if at == sidecar.StorageMigrateBarrierFree && self.repoState(self.source) == protocol.EvsRepoState_EVS_REPO_MOVED {
		return nil
	}
	switch at {
	case sidecar.StorageMigrateBarrierSourceReleased, sidecar.StorageMigrateBarrierFreed, sidecar.StorageMigrateBarrierKeysDeliver, sidecar.StorageMigrateBarrierKeysRecovery:
		return nil
	}
	segments := self.sourceSegments()
	for key, sum := range self.held {
		if got, ok := segments[key]; !ok || got != sum {
			return fmt.Errorf("FI-33: at %s the source no longer holds %s as it was", at, key)
		}
	}
	return nil
}

// A mover's engine over the world's records, as a restarted device's: fresh clients, the same records. Each barrier
// checks FI-33's oracle before barrier's own hook.
func (self *migrateWorld) engine(barrier func(sidecar.StorageMigrateBarrier, sidecar.Id, sidecar.Id) error) *sidecar.StorageMigrationEngine {
	self.t.Helper()
	if self.held == nil {
		self.held = self.sourceSegments()
		if len(self.held) == 0 {
			self.t.Fatal("FI-33's oracle: the source holds no segment of the repo to keep")
		}
	}
	checked := func(at sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if err := self.fi33(at, repoId); err != nil {
			self.t.Error(err)
			return err
		}
		if barrier == nil {
			return nil
		}
		return barrier(at, migrationId, repoId)
	}
	sourceClient := self.migrateClient("w", self.source, NewFakeStore().Root())
	destinationClient := self.migrateClient("w", self.destination, NewFakeStore().Root())
	args := &sidecar.StorageMigrationEngineArgs{
		Store: self.records,
		Client: func(ctx context.Context, ref sidecar.StorageStoreRef) (*sidecar.EvsClient, error) {
			if ref.HolderId != nil && *ref.HolderId == self.sourceHolderId {
				return sourceClient, nil
			}
			return destinationClient, nil
		},
		Room:   func(ctx context.Context, ref sidecar.StorageStoreRef) (int64, error) { return 1 << 40, nil },
		Groups: self.copyGroups,
		MergeAccess: func(ctx context.Context, source sidecar.StorageStoreRef, destination sidecar.StorageStoreRef, sourceNeeded bool) (*sidecar.StorageMigrationMergeAccess, error) {
			if self.keys == nil {
				return nil, sidecar.ErrStorageMigrationIncomplete
			}
			if self.keys.sourceUnavailable {
				if sourceNeeded {
					return nil, errors.New("the source store closed")
				}
				return &sidecar.StorageMigrationMergeAccess{Destination: destinationClient, Keys: self.keys}, nil
			}
			return &sidecar.StorageMigrationMergeAccess{
				Source: sourceClient, Destination: destinationClient, Keys: self.keys,
				Readmit: func(ctx context.Context) ([]*sidecar.StorageMigrateReadmit, error) {
					if self.keys.sourceUnavailable {
						return nil, errors.New("the source store closed")
					}
					return []*sidecar.StorageMigrateReadmit{{
						SidecarId: self.holderId, Kind: sidecar.StorageMigrateReadmitAgent, DelegationId: []byte{1},
					}}, nil
				},
				CreateRepo: self.keys.createRepo,
				Moved:      self.keys.moved,
				RefileGrants: func(ctx context.Context, migrationId sidecar.Id, repoId sidecar.Id) error {
					self.keys.grants++
					return nil
				},
			}, nil
		},
		Barrier: checked,
	}
	if self.configure != nil {
		self.configure(args)
	}
	engine, err := sidecar.NewStorageMigrationEngine(args)
	if err != nil {
		self.t.Fatal(err)
	}
	return engine
}

// Proposes a device's store's repo moved to the hosted store by itself. Into a device's store only a whole move goes, which
// proves each repo to its source, or a merge, which holds the source's cut.
func (self *migrateWorld) propose(engine *sidecar.StorageMigrationEngine) {
	self.t.Helper()
	sourceHolderId := self.sourceHolderId
	_, err := engine.Propose(self.ctx, &sidecar.StorageMigrationProposal{
		MigrationId:  self.migrationId,
		Reason:       sidecar.SidecarMigrationStoreMoved,
		Source:       sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork, HolderId: &sourceHolderId},
		Destinations: []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeHosted}},
		Repos:        []*sidecar.SidecarMigrationRepo{{RepoId: self.repoId, Admin: true}},
	})
	if err != nil {
		self.t.Fatal(err)
	}
}

// Proposes a repo into an independently authorized destination.
func (self *migrateWorld) proposeMerge(engine *sidecar.StorageMigrationEngine) {
	self.t.Helper()
	destinationGenesis := sha256.Sum256([]byte("destination Genesis"))
	_, err := engine.Propose(self.ctx, &sidecar.StorageMigrationProposal{
		MigrationId: self.migrationId, Reason: sidecar.SidecarMigrationUpgrade,
		Source: sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted, GenesisSha256: self.keys.sourceGenesis[:]},
		Destinations: []sidecar.StorageStoreRef{{
			Mode: sidecar.StorageModeIsland, HolderId: &self.holderId, GenesisSha256: destinationGenesis[:],
		}},
		Repos: []*sidecar.SidecarMigrationRepo{{RepoId: self.repoId, Admin: true}},
	})
	if err != nil {
		self.t.Fatal(err)
	}
}

// repo/ on store.
func (self *migrateWorld) repoState(store *migrateStore) protocol.EvsRepoState {
	self.t.Helper()
	object, err := store.cluster.Get(self.ctx, evsservice.RepoKey(self.repoId))
	if err != nil {
		self.t.Fatal(err)
	}
	stored, err := readAllAndClose(object)
	if err != nil {
		self.t.Fatal(err)
	}
	repo := &protocol.EvsRepoObject{}
	if err := proto.Unmarshal(stored, repo); err != nil {
		self.t.Fatal(err)
	}
	return repo.GetState()
}

// The end every run reaches: done, the destination active and read by a fresh reader, the source moved.
func (self *migrateWorld) checkMoved(migration *sidecar.SidecarMigration, paths map[string][]byte) {
	t := self.t
	t.Helper()
	if migration.State != sidecar.SidecarMigrationDone {
		t.Fatalf("the migration ended %s (%s)", migration.State, migration.Error)
	}
	if state := self.repoState(self.destination); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the destination's repo/ is %s", state)
	}
	if state := self.repoState(self.source); state != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the source's repo/ is %s", state)
	}
	self.useStore(self.destination)
	defer self.useStore(self.source)
	reader := self.device("r", nil)
	for path, want := range paths {
		got, _, err := reader.read(path)
		if err != nil {
			t.Fatalf("%s from the destination: %v", path, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s from the destination: %d bytes, wanted %d", path, len(got), len(want))
		}
	}
}

func migrateWorldPaths() map[string][]byte {
	return map[string][]byte{
		"ledger/a": bytes.Repeat([]byte("an entry of the ledger; "), 300),
		"ledger/b": bytes.Repeat([]byte("a larger entry; "), 20000),
	}
}

func TestStorageMigrateMovesADevicesRepoToTheHostedStore(t *testing.T) {
	world := newMigrateWorld(t)
	paths := migrateWorldPaths()
	engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierCopy {
			// a write the source takes mid-run, before the cut-over, moves in the final round
			mid := []byte("written while the copy ran")
			if _, err := world.writer.write("ledger/mid", mid); err != nil {
				return err
			}
			paths["ledger/mid"] = mid
		}
		return nil
	})
	world.propose(engine)
	if 1 != len(engine.Pending()) {
		t.Fatalf("the bar shows %d repos before the start", len(engine.Pending()))
	}
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, paths)
	if repo := migration.Repos[0]; repo.ObjectCount == 0 || repo.ByteCount < int64(len(paths["ledger/b"])/4) {
		t.Fatalf("the inventory counted %d objects, %d bytes", repo.ObjectCount, repo.ByteCount)
	}
	if pending := engine.Pending(); len(pending) != 0 {
		t.Fatalf("the bar shows %d repos once done", len(pending))
	}
	// after the cut-over, the source takes no push: 409 MOVED
	if _, err := world.writer.write("ledger/late", []byte("too late")); err == nil {
		t.Fatal("the moved source took a push")
	}
}

// The time left that a person reads is the record's: the set rate's from the inventory on, and once a repo's copy is
// whole the one that this copy measured, over the repo that is still to copy.
func TestStorageMigrateRecordTellsTheTimeLeftItsCopyMeasured(t *testing.T) {
	const mib = int64(1024 * 1024)
	world := newMigrateWorld(t)
	at := time.Unix(1_800_000_000, 0)
	world.configure = func(args *sidecar.StorageMigrationEngineArgs) {
		settings := *sidecar.DefaultSidecarStorageSettings().Migrate
		settings.EstimateByteRate, settings.EstimateSetTime = mib, 10*time.Second
		args.Settings, args.Clock = &settings, func() time.Time { return at }
	}
	var engine *sidecar.StorageMigrationEngine
	stop := sidecar.StorageMigrateBarrierInventory
	left := time.Duration(0)
	barrier := func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierCopy {
			at = at.Add(30 * time.Second)
		}
		if barrier != stop {
			return nil
		}
		migration, err := engine.Get(migrationId)
		if err != nil {
			return err
		}
		left = migration.Estimate
		return sidecar.StorageMigrateKill(barrier)
	}
	engine = world.engine(barrier)
	world.propose(engine)
	if _, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed); err == nil || !strings.Contains(err.Error(), string(stop)) {
		t.Fatalf("the kill after the inventory: %v", err)
	}
	// a few KiB at 1 MiB/s
	if left != time.Second {
		t.Errorf("%s left after the inventory", left)
	}

	// a second repo in the record, counted before and its copy yet to come
	migration, err := engine.Get(world.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	migration.Detected = true
	migration.Repos = append(migration.Repos, &sidecar.SidecarMigrationRepo{
		RepoId: sidecar.NewId(), Admin: true, Step: sidecar.SidecarMigrationStepPlaced, ByteCount: 40 * mib,
	})
	record, err := json.Marshal(migration)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := world.records.Create("migrate/" + world.migrationId.String() + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(record); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}

	stop, left = sidecar.StorageMigrateBarrierFinal, 0
	engine = world.engine(barrier)
	if _, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); err == nil || !strings.Contains(err.Error(), string(stop)) {
		t.Fatalf("the kill after the first repo's copy: %v", err)
	}
	// 40 MiB at a few KiB in 30 s with the set rate's 10 s beside them: a quarter of it
	if left < 150*time.Second || 161*time.Second < left {
		t.Errorf("%s left once a copy measured a quarter of the set rate", left)
	}
}

func TestStorageMigrateRefusesAnUnconfirmedAct(t *testing.T) {
	world := newMigrateWorld(t)
	engine := world.engine(nil)
	world.propose(engine)
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed} {
		if _, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, origin); !errors.Is(err, sidecar.ErrStorageRefused) {
			t.Fatalf("origin %d started: %v", origin, err)
		}
		if _, err := engine.Pause(world.migrationId, origin); !errors.Is(err, sidecar.ErrStorageRefused) {
			t.Fatalf("origin %d paused: %v", origin, err)
		}
		if _, err := engine.Resume(world.ctx, world.migrationId, origin); !errors.Is(err, sidecar.ErrStorageRefused) {
			t.Fatalf("origin %d resumed: %v", origin, err)
		}
		if _, err := engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationSkip, origin); !errors.Is(err, sidecar.ErrStorageRefused) {
			t.Fatalf("origin %d resolved: %v", origin, err)
		}
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("a refused act moved the source to %s", state)
	}
}

// Killed after the inventory, each copy, each verification, between the last verification and the free, and
// mid-free: a restarted engine resumes from the record to the same end.
func TestStorageMigrateResumesAfterAKillAtEveryBarrier(t *testing.T) {
	for _, at := range []sidecar.StorageMigrateBarrier{
		sidecar.StorageMigrateBarrierInventory, sidecar.StorageMigrateBarrierCopy, sidecar.StorageMigrateBarrierFinal,
		sidecar.StorageMigrateBarrierVerify, sidecar.StorageMigrateBarrierActivate, sidecar.StorageMigrateBarrierFree,
	} {
		func(t *testing.T) {
			world := newMigrateWorld(t)
			killed := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
				if barrier == at {
					return sidecar.StorageMigrateKill(barrier)
				}
				return nil
			})
			world.propose(killed)
			if _, err := killed.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed); err == nil || !strings.Contains(err.Error(), string(at)) {
				t.Fatalf("the kill at %s: %v", at, err)
			}
			restarted := world.engine(nil)
			held, err := restarted.Get(world.migrationId)
			if err != nil {
				t.Fatal(err)
			}
			if held.State != sidecar.SidecarMigrationRunning {
				t.Fatalf("the record after the kill reads %s", held.State)
			}
			if pending := restarted.Pending(); len(pending) != 1 {
				t.Fatalf("the bar shows %d repos after the kill", len(pending))
			}
			migration, err := restarted.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			if err != nil {
				t.Fatal(err)
			}
			world.checkMoved(migration, migrateWorldPaths())
		}(t)
	}
}

func TestStorageMigrateFilesMovedBeforeActivationAndResumes(t *testing.T) {
	world := newMigrateWorld(t)
	sourceGenesis := sha256.Sum256([]byte("source Genesis"))
	world.keys = &migrateWorldKeys{
		world: world, wait: true,
		sourceGenesis: sourceGenesis,
		holder:        sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
	}
	engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierActivate {
			return sidecar.StorageMigrateKill(barrier)
		}
		return nil
	})
	world.proposeMerge(engine)
	if _, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed); err == nil ||
		!strings.Contains(err.Error(), string(sidecar.StorageMigrateBarrierActivate)) {
		t.Fatalf("the cut-over did not reach the activation barrier: %v", err)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_MOVING {
		t.Fatalf("the source before the free is %s", state)
	}
	client := world.migrateClient("r", world.destination, NewFakeStore().Root())
	info, err := client.Repo(world.repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: "ledger/a"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if boundary := client.MovedBoundary(world.repoId, info.RefId); boundary == nil ||
		boundary.MigrationId != world.migrationId || !bytes.Equal(boundary.SourceGenesisSha256, sourceGenesis[:]) {
		t.Fatalf("the activated repo did not carry its moved boundary: %+v", boundary)
	}
	killedAfterFree := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierFreed {
			return sidecar.StorageMigrateKill(barrier)
		}
		return nil
	})
	if _, err := killedAfterFree.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); err == nil ||
		!strings.Contains(err.Error(), string(sidecar.StorageMigrateBarrierFreed)) {
		t.Fatalf("the migration did not reach the post-free barrier: %v", err)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the source after the free is %s", state)
	}
	if world.keys.forms != 1 || world.keys.grants != 1 || world.keys.deliveries != 0 {
		t.Fatal("the form and grants should already be durable, with key delivery still pending")
	}
	world.keys.sourceUnavailable = true
	waiting, err := world.engine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil || waiting.State != sidecar.SidecarMigrationPaused ||
		waiting.Repos[0].Step != sidecar.SidecarMigrationStepDelivering {
		t.Fatalf("waiting for the recipient's key: %+v %v", waiting, err)
	}
	world.keys.wait = false
	migration, err := world.engine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if world.keys.forms != 1 || world.keys.grants != 1 || world.keys.deliveries != 1 ||
		len(migration.Readmit) != 1 || migration.Readmit[0].SidecarId != world.holderId {
		t.Fatalf("pending keys and readmission did not survive the restart: %+v", migration.Readmit)
	}
	world.checkMoved(migration, migrateWorldPaths())
}

func TestStorageMigrateRetainsItsSourceWhenAnActiveDestinationWasReplaced(t *testing.T) {
	world := newMigrateWorld(t)
	world.keys = &migrateWorldKeys{
		world: world, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
	}
	engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierActivate {
			return sidecar.StorageMigrateKill(barrier)
		}
		return nil
	})
	world.proposeMerge(engine)
	if _, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed); err == nil ||
		!strings.Contains(err.Error(), string(sidecar.StorageMigrateBarrierActivate)) {
		t.Fatalf("pause after activation: %v", err)
	}
	cluster := world.destination.cluster
	key := evsservice.RepoKey(world.repoId)
	record, err := cluster.Get(world.ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	original, err := readAllAndClose(record)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := sidecar.ParseEvsRepoObject(world.repoId, original)
	if err != nil || replacement.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE ||
		len(replacement.GetMigrationActivationReceipt()) == 0 {
		t.Fatalf("the exact active destination was missing: %v, %v", replacement, err)
	}
	replacement.MigrationActivationReceipt = nil
	raw, err := sidecar.MarshalEvsRepoObject(replacement)
	if err != nil {
		t.Fatal(err)
	}
	etag, err := cluster.PutIfMatch(world.ctx, key, record.Etag, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	restarted := world.engine(nil)
	if _, err := restarted.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); !sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED) {
		t.Fatalf("an active incarnation with no matching publication receipt was accepted: %v", err)
	}
	if source := world.repoState(world.source); source != protocol.EvsRepoState_EVS_REPO_MOVING {
		t.Fatalf("the replacement changed the source to %s", source)
	}
	if _, err := cluster.PutIfMatch(world.ctx, key, etag, original, nil); err != nil {
		t.Fatal(err)
	}
	migration, err := restarted.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
}

// Before its entry stands a merge gets as far as the hidden copy: the destination doesn't open, the source isn't freed, and
// the same record goes on once it does.
func TestStorageMigrateMergeOpensOnlyUnderItsEntry(t *testing.T) {
	world := newMigrateWorld(t)
	world.keys = &migrateWorldKeys{
		world: world, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
	}
	world.notGiven = true
	engine := world.engine(nil)
	world.proposeMerge(engine)
	if _, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed); !sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) {
		t.Fatalf("opened before the store was given over: %v", err)
	}
	if saved, err := engine.Get(world.migrationId); err != nil || saved.State != sidecar.SidecarMigrationPaused {
		t.Fatalf("a move that waits for its entry is %+v, %v", saved, err)
	}
	if source, destination := world.repoState(world.source), world.repoState(world.destination); source != protocol.EvsRepoState_EVS_REPO_MOVING ||
		destination != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatalf("before the entry the source is %s and the destination %s", source, destination)
	}
	world.notGiven = false
	migration, err := world.engine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
}

func TestStorageMigrateRefusesToPublishFromAnObsoleteSourceCut(t *testing.T) {
	world := newMigrateWorld(t)
	world.keys = &migrateWorldKeys{
		world: world, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
	}
	engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierVerify {
			return sidecar.StorageMigrateKill(barrier)
		}
		return nil
	})
	world.proposeMerge(engine)
	if _, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed); err == nil ||
		!strings.Contains(err.Error(), string(sidecar.StorageMigrateBarrierVerify)) {
		t.Fatalf("stop before publication: %v", err)
	}
	cut, etag, err := sidecar.ReadEvsRepoObject(world.ctx, world.source.cluster, world.repoId)
	if err != nil || cut.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING {
		t.Fatalf("the initial source cut: %v %v", cut, err)
	}
	cut.MigrationSourceCut = sidecar.NewId().Bytes()
	raw, err := sidecar.MarshalEvsRepoObject(cut)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.source.cluster.PutIfMatch(world.ctx, evsservice.RepoKey(world.repoId), etag, raw, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := world.engine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); !sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED) {
		t.Fatalf("an obsolete cut was allowed to publish: %v", err)
	}
	if state := world.repoState(world.destination); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatalf("obsolete source cut changed the destination to %s", state)
	}
}

func TestStorageMigrateDeliversWhileTheSourceReleaseAcknowledgementIsPending(t *testing.T) {
	world := newMigrateWorld(t)
	world.keys = &migrateWorldKeys{
		world: world, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
	}
	killed := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierSourceReleased {
			return sidecar.StorageMigrateKill(barrier)
		}
		return nil
	})
	world.proposeMerge(killed)
	if _, err := killed.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed); err == nil ||
		!strings.Contains(err.Error(), string(sidecar.StorageMigrateBarrierSourceReleased)) {
		t.Fatalf("interruption after the source release: %v", err)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the source kept state %s after release", state)
	}
	saved, err := killed.Get(world.migrationId)
	if err != nil || saved.Repos[0].Step != sidecar.SidecarMigrationStepFreeing || saved.Repos[0].SourceCutId == nil {
		t.Fatalf("the checkpoint did not retain the exact pending source release: %+v %v", saved, err)
	}
	world.keys.sourceUnavailable = true
	restarted := world.engine(nil)
	pending, err := restarted.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err == nil || pending.State != sidecar.SidecarMigrationPaused ||
		pending.Repos[0].Step != sidecar.SidecarMigrationStepFreeing || world.keys.deliveries != 1 {
		t.Fatalf("pending acknowledgement after destination-only delivery: %+v %v, deliveries=%d", pending, err, world.keys.deliveries)
	}
	world.keys.sourceUnavailable = false
	completed, err := restarted.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil || world.keys.deliveries != 1 {
		t.Fatalf("settling the restored acknowledgement duplicated delivery: %v, deliveries=%d", err, world.keys.deliveries)
	}
	world.checkMoved(completed, migrateWorldPaths())
}

func TestStorageMigrateDeliversAfterLosingTheSourceReleaseResponse(t *testing.T) {
	for _, test := range []struct {
		name  string
		reply func(*httptest.ResponseRecorder) (*http.Response, error)
		lost  func(error) bool
	}{
		{
			name:  "connection-lost-before-headers",
			reply: func(*httptest.ResponseRecorder) (*http.Response, error) { return nil, io.ErrUnexpectedEOF },
			lost:  func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) },
		},
		{
			name: "connection-lost-after-headers",
			reply: func(original *httptest.ResponseRecorder) (*http.Response, error) {
				response := original.Result()
				response.Body = io.NopCloser(io.MultiReader(io.LimitReader(response.Body, 1), iotest.ErrReader(io.ErrUnexpectedEOF)))
				return response, nil
			},
			lost: func(err error) bool {
				return errors.Is(err, io.ErrUnexpectedEOF) && errors.Is(err, sidecar.ErrEvsReplyCut)
			},
		},
		{
			name: "service-unavailable-after-commit",
			reply: func(*httptest.ResponseRecorder) (*http.Response, error) {
				return storageMigrateRefusal(http.StatusServiceUnavailable, &protocol.EvsRefusalReply{
					Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, Outcome: protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN,
				})
			},
			lost: func(err error) bool {
				refused, ok := sidecar.EvsErrorOf(err)
				return ok && refused.Status == http.StatusServiceUnavailable && refused.OutcomeUnknown
			},
		},
	} {
		func(t *testing.T) {
			world, engine := storageMigrateWorldWithReleaseResponse(t, test.reply)
			pending, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
			if !test.lost(err) || pending == nil || pending.State != sidecar.SidecarMigrationPaused ||
				pending.Repos[0].Step != sidecar.SidecarMigrationStepFreeing || world.keys.deliveries != 1 ||
				world.repoState(world.source) != protocol.EvsRepoState_EVS_REPO_MOVED {
				t.Fatalf("delivery with unconfirmed source release: %+v %v, deliveries=%d", pending, err, world.keys.deliveries)
			}
			world.source.reply = nil
			completed, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			if err != nil || world.keys.deliveries != 1 {
				t.Fatalf("settling the response duplicated delivery: %v, deliveries=%d", err, world.keys.deliveries)
			}
			world.checkMoved(completed, migrateWorldPaths())
		}(t)
	}
}

func TestStorageMigrateRejectsAnInvalidSourceReleaseProof(t *testing.T) {
	world, engine := storageMigrateWorldWithReleaseResponse(t, func(original *httptest.ResponseRecorder) (*http.Response, error) {
		response := original.Result()
		response.Body = io.NopCloser(bytes.NewReader([]byte{0x0a}))
		response.ContentLength = 1
		return response, nil
	})
	failed, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrEvsReplyInvalid) || failed == nil || failed.State != sidecar.SidecarMigrationFailed ||
		failed.Repos[0].Step != sidecar.SidecarMigrationStepFreeing || world.keys.deliveries != 0 {
		t.Fatalf("invalid acknowledgement: %+v %v, deliveries=%d", failed, err, world.keys.deliveries)
	}
}

func TestStorageMigrateReportsTheDestinationDenialDuringSourceRelease(t *testing.T) {
	world, engine := storageMigrateWorldWithReleaseResponse(t, func(*httptest.ResponseRecorder) (*http.Response, error) {
		return nil, io.ErrUnexpectedEOF
	})
	world.destination.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
		if request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/activate/migration") &&
			world.repoState(world.source) == protocol.EvsRepoState_EVS_REPO_MOVED {
			return storageMigrateRefusal(http.StatusForbidden, &protocol.EvsRefusalReply{
				Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE,
			})
		}
		return recorder.Result(), nil
	}
	failed, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	if !sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) || failed == nil || failed.State != sidecar.SidecarMigrationFailed ||
		failed.Repos[0].Step != sidecar.SidecarMigrationStepFreeing || world.keys.deliveries != 0 {
		t.Fatalf("destination denial with unconfirmed source release: %+v %v, deliveries=%d", failed, err, world.keys.deliveries)
	}
}

// Runs the real source move and replaces its successful release response.
func storageMigrateWorldWithReleaseResponse(t *testing.T, reply func(*httptest.ResponseRecorder) (*http.Response, error)) (*migrateWorld, *sidecar.StorageMigrationEngine) {
	t.Helper()
	world := newMigrateWorld(t)
	world.keys = &migrateWorldKeys{
		world: world, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
	}
	world.source.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
		if !strings.HasSuffix(request.URL.Path, "/move/migration") || recorder.Code != http.StatusOK {
			return recorder.Result(), nil
		}
		ack := &protocol.EvsRepoObject{}
		if err := proto.Unmarshal(recorder.Body.Bytes(), ack); err != nil {
			return nil, err
		}
		if ack.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED {
			return reply(recorder)
		}
		return recorder.Result(), nil
	}
	engine := world.engine(nil)
	world.proposeMerge(engine)
	return world, engine
}

// A typed EVS refusal from the transport's modeled holder response.
func storageMigrateRefusal(status int, refusal *protocol.EvsRefusalReply) (*http.Response, error) {
	body, err := proto.Marshal(refusal)
	if err != nil {
		return nil, err
	}
	recorder := httptest.NewRecorder()
	recorder.Header().Set("Content-Type", "application/x-protobuf")
	recorder.WriteHeader(status)
	recorder.Write(body)
	return recorder.Result(), nil
}

func TestStorageMigrateDeliversWhileAnotherRepoStillNeedsTheSource(t *testing.T) {
	func(t *testing.T) { storageMigrateDeliveryWhileAnotherRepoWaits(t, false) }(t)
	func(t *testing.T) { storageMigrateDeliveryWhileAnotherRepoWaits(t, true) }(t)
}

// Restarts one published repo alongside an earlier repo that still needs source reads.
func storageMigrateDeliveryWhileAnotherRepoWaits(t *testing.T, failCopy bool) {
	t.Helper()
	world := newMigrateWorld(t)
	world.keys = &migrateWorldKeys{
		world: world, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
	}
	killed := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierSourceReleased {
			return sidecar.StorageMigrateKill(barrier)
		}
		return nil
	})
	world.proposeMerge(killed)
	if _, err := killed.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed); err == nil ||
		!strings.Contains(err.Error(), string(sidecar.StorageMigrateBarrierSourceReleased)) {
		t.Fatalf("interrupted after one repo's source release: %v", err)
	}
	checkpoint, err := killed.Get(world.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	// The record also contains a repo whose copy has yet to run. It is deliberately ordered first on resume.
	earlier := &sidecar.SidecarMigrationRepo{RepoId: sidecar.NewId(), Step: sidecar.SidecarMigrationStepNone, Admin: true}
	wantLater := sidecar.SidecarMigrationStepFreeing
	copyAsked := false
	if failCopy {
		earlier.Step = sidecar.SidecarMigrationStepPlaced
		wantLater = sidecar.SidecarMigrationStepFreed
		world.source.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
			if strings.HasSuffix(request.URL.Path, "/"+sidecar.EvsKeyId(earlier.RepoId)+"/refs") {
				copyAsked = true
				return nil, io.ErrUnexpectedEOF
			}
			return recorder.Result(), nil
		}
	} else {
		world.keys.sourceUnavailable = true
	}
	checkpoint.Repos = append([]*sidecar.SidecarMigrationRepo{earlier}, checkpoint.Repos...)
	writer, err := world.records.Create("migrate/" + world.migrationId.String() + ".json")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := json.NewEncoder(writer).Encode(checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	pending, err := world.engine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err == nil || pending == nil || pending.State != sidecar.SidecarMigrationPaused || copyAsked != failCopy ||
		pending.Repos[0].Step != earlier.Step || pending.Repos[1].Step != wantLater || world.keys.deliveries != 1 {
		t.Fatalf("the earlier repo blocked delivery: %+v %v, copy attempted=%t, deliveries=%d", pending, err, copyAsked, world.keys.deliveries)
	}
}

func TestStorageMigratePausesAtTheNextBarrierAndResumes(t *testing.T) {
	world := newMigrateWorld(t)
	var engine *sidecar.StorageMigrationEngine
	engine = world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier == sidecar.StorageMigrateBarrierCopy {
			if _, err := engine.Pause(migrationId, sidecar.SidecarActConfirmed); err != nil {
				return err
			}
		}
		return nil
	})
	world.propose(engine)
	paused, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if paused.State != sidecar.SidecarMigrationPaused || paused.Repos[0].Step != sidecar.SidecarMigrationStepCopied {
		t.Fatalf("paused at %s, step %s", paused.State, paused.Repos[0].Step)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the paused source is %s", state)
	}
	if pending := engine.Pending(); len(pending) != 1 || pending[0].State != sidecar.SidecarMigrationPaused {
		t.Fatalf("the bar shows %v while paused", pending)
	}
	migration, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
}

// A destination object that differs stops the repo naming it, the source back to active and untouched, nothing freed;
// the person's retry moves it once the destination's copy is mended.
func TestStorageMigrateMismatchStopsTheRepoAndLeavesTheSource(t *testing.T) {
	world := newMigrateWorld(t)
	corrupted := ""
	engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier != sidecar.StorageMigrateBarrierFinal || corrupted != "" {
			return nil
		}
		// a slot of the destination's copy turned to other bytes
		objects, _, err := world.destination.cluster.List(world.ctx, "slot/", "", 1)
		if err != nil || len(objects) != 1 {
			return errors.New("no destination slot to corrupt")
		}
		corrupted = objects[0].Key
		if err := world.destination.cluster.Delete(world.ctx, corrupted); err != nil {
			return err
		}
		_, err = world.destination.cluster.PutIfNoneMatch(world.ctx, corrupted, []byte("other bytes"), nil)
		return err
	})
	world.propose(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if migration.State != sidecar.SidecarMigrationClashed || len(migration.Clashes) != 1 || migration.Clashes[0].Reason != sidecar.SidecarMigrationClashMismatch {
		t.Fatalf("the mismatch left %s with clashes %v", migration.State, migration.Clashes)
	}
	if !strings.HasPrefix(migration.Repos[0].MismatchKey, "slot/") {
		t.Fatalf("the clash names %q", migration.Repos[0].MismatchKey)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the source after the mismatch is %s", state)
	}
	if state := world.repoState(world.destination); state != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Fatalf("the destination after the mismatch is %s", state)
	}
	if _, err := world.writer.write("ledger/after", []byte("the source takes writes again")); err != nil {
		t.Fatalf("the source after the mismatch: %v", err)
	}
	if _, err := engine.Resolve(world.ctx, world.migrationId, world.repoId, sidecar.SidecarMigrationSkip, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	skipped, err := engine.Get(world.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	if skipped.State != sidecar.SidecarMigrationDone || skipped.Repos[0].Step != sidecar.SidecarMigrationStepSkipped {
		t.Fatalf("the skip left %s, step %s", skipped.State, skipped.Repos[0].Step)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the skipped repo's source is %s", state)
	}
}

// FS-132's 20 MiB file: its segments stream through the mirror's bounded reads and arrive whole.
func TestStorageMigrateMovesATwentyMiBFile(t *testing.T) {
	world := newMigrateWorld(t)
	paths := migrateWorldPaths()
	large := make([]byte, 20*1024*1024)
	for i := range large {
		large[i] = byte(i*7 + i/4096)
	}
	if _, err := world.writer.write("ledger/large", large); err != nil {
		t.Fatal(err)
	}
	paths["ledger/large"] = large
	engine := world.engine(nil)
	world.propose(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, paths)
	if migration.Repos[0].ByteCount < int64(len(large)) {
		t.Fatalf("the inventory counted %d bytes", migration.Repos[0].ByteCount)
	}
}
