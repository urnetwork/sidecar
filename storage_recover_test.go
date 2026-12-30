//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A lost holder's recovery (storage_recover.go; D-EVS-81, FS-138's lost-holder twin): the newest export restored whole
// into a new holder's empty store, resumed after a kill at every step, the log held to the export's tip until the
// devices' retained runs carry it on, the reseed gate on until the person finishes, and a device's part in §19.10's
// order. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A lost holder: its store, exported, then its log carried one entry past the export, which its owner's device keeps.
type storageRecoverTestLoss struct {
	store *storageExportTestStore
	offer *sidecar.StorageImportOffer
	// what the store held at its export
	exported map[string]string
	// the owner device's retained run, past the export's tip
	upload *sidecar.ConfigReseedUpload
	tip    *bridge.AuthPin
}

func newStorageRecoverTestLoss(t *testing.T) *storageRecoverTestLoss {
	t.Helper()
	ctx := context.Background()
	store := newStorageExportTestStore(t)
	root := t.TempDir()
	if _, err := store.export(t, root, 0); err != nil {
		t.Fatal(err)
	}
	exported := storageExportTestLive(t, store.backend)
	// the holder's log moves on after its export, and the owner's device keeps what it moved on to
	cluster, err := store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := store.world
	world.SetTip(store.tip)
	source := sidecartest.ConfigSequencerAdmission{Core: sidecar.NewConfigSequencer(cluster, &sidecar.ConfigSequencerSettings{Clock: world.Clock()}, nil)}
	tip, err := world.PostMemberAdmit(source)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := source.ReadConfigProjection(ctx, store.networkId, 0)
	if err != nil || !proto.Equal(projection.Tip, tip) {
		t.Fatalf("the lost holder's log reads at %v: %v", projection, err)
	}
	offer, err := storageImportTestCheck(t, root, &sidecar.StorageExportCheck{NetworkId: store.networkId})
	if err != nil {
		t.Fatal(err)
	}
	return &storageRecoverTestLoss{
		store: store, offer: offer, exported: exported, tip: tip,
		upload: &sidecar.ConfigReseedUpload{
			SignedGenesis: projection.SignedGenesis, Entries: projection.Entries, Rows: projection.Rows,
			ConfigPushes: world.ConfigPushes(0, 1),
		},
	}
}

// The new holder's store as its service holds it: the backend, its log core with its control files, and its gates.
type storageRecoverTestHost struct {
	backend   *sidecar.StorageBackend
	sequencer *sidecar.ConfigSequencer
	gates     *sidecar.StorageGates
}

func newStorageRecoverTestHost(loss *storageRecoverTestLoss, backend *sidecar.StorageBackend) (*storageRecoverTestHost, error) {
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	return &storageRecoverTestHost{
		backend:   backend,
		sequencer: sidecar.NewConfigSequencer(cluster, &sidecar.ConfigSequencerSettings{Clock: loss.store.world.Clock(), Control: backend}, nil),
		gates:     sidecar.NewStorageGates(loss.store.networkId, nil),
	}, nil
}

func (self *storageRecoverTestHost) Backend() *sidecar.StorageBackend {
	return self.backend
}

func (self *storageRecoverTestHost) ConfigSequencer() *sidecar.ConfigSequencer {
	return self.sequencer
}

func (self *storageRecoverTestHost) BeginInbound(migrationId sidecar.Id) func() {
	return self.gates.BeginInbound(migrationId)
}

// The owner device's log client: it posts its retained run as ConfigClient.UploadReseed would.
type storageRecoverTestUploader struct {
	upload *sidecar.ConfigReseedUpload
	err    error
	calls  int
}

func (self *storageRecoverTestUploader) UploadReseed(ctx context.Context, poster sidecar.ConfigReseedPoster, sidecarId sidecar.Id, configPushes [][]byte) (*sidecar.ConfigReseedAnswer, error) {
	self.calls += 1
	if self.err != nil {
		return nil, self.err
	}
	return poster.PostConfigReseed(ctx, self.upload)
}

// A device's repos: each step it was asked, in order, and the repos whose place or walk refuses.
type storageRecoverTestRepos struct {
	steps         []string
	args          []*sidecar.EvsReseedArgs
	refusePlace   map[sidecar.Id]bool
	refuseReseed  map[sidecar.Id]bool
	stoppedReseed map[sidecar.Id]bool
}

func (self *storageRecoverTestRepos) Place(ctx context.Context, repoId sidecar.Id) (*sidecar.EvsReseedPlaced, error) {
	self.steps = append(self.steps, "place "+repoId.String())
	if self.refusePlace[repoId] {
		return nil, errors.New("the place was refused")
	}
	return &sidecar.EvsReseedPlaced{PlacedByAnother: true}, nil
}

func (self *storageRecoverTestRepos) Reseed(ctx context.Context, repoId sidecar.Id, args *sidecar.EvsReseedArgs) (*sidecar.EvsReseedResult, error) {
	self.steps = append(self.steps, "reseed "+repoId.String())
	self.args = append(self.args, args)
	if self.refuseReseed[repoId] {
		return nil, errors.New("the walk was refused")
	}
	result := &sidecar.EvsReseedResult{Refs: []*sidecar.EvsReseedRef{{RefId: sidecar.NewId(), MirrorVersion: 2, Version: 2}}}
	if self.stoppedReseed[repoId] {
		result.Refs[0].Version, result.Refs[0].Stopped = 1, errors.New("the mirror lacks version 2")
	}
	return result, nil
}

func TestStorageRecoverRestoresTheExportWhole(t *testing.T) {
	ctx := context.Background()
	loss := newStorageRecoverTestLoss(t)
	destination := newStorageExportTestBackend(t, loss.store.clock, nil)
	recoveryId := sidecar.NewId()
	args := &sidecar.StorageRecoverRestoreArgs{Backend: destination, Offer: loss.offer, RecoveryId: recoveryId, Origin: sidecar.SidecarActUnconfirmed}
	if _, err := sidecar.RestoreStorageRecovery(ctx, args); !errors.Is(err, sidecar.ErrStorageRefused) {
		t.Fatalf("an unconfirmed restore: %v", err)
	}
	if got := storageExportTestLive(t, destination); len(got) != 0 {
		t.Fatalf("the refused restore wrote %d objects", len(got))
	}
	args.Origin = sidecar.SidecarActConfirmed
	record, err := sidecar.RestoreStorageRecovery(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	exportTip := loss.offer.Reader.Manifest().GetTip()
	if record.Phase != sidecar.StorageRecoveryRestored || record.RecoveryId != recoveryId || record.WrittenCount != int64(len(loss.exported)) ||
		!proto.Equal(record.Floor(), exportTip) {
		t.Fatalf("the record reads %+v", record)
	}
	if got := storageExportTestLive(t, destination); !mapsEqual(got, loss.exported) {
		t.Fatal("the new holder's store is not the export's")
	}
	// a repeat answers the record and writes nothing
	again, err := sidecar.RestoreStorageRecovery(ctx, args)
	if err != nil || again.WrittenCount != record.WrittenCount || again.Phase != sidecar.StorageRecoveryRestored {
		t.Fatalf("the repeat: %+v %v", again, err)
	}
	// a store takes one recovery at a time
	other := *args
	other.RecoveryId = sidecar.NewId()
	if _, err := sidecar.RestoreStorageRecovery(ctx, &other); !errors.Is(err, sidecar.ErrStorageRecoveryOther) {
		t.Fatalf("a second recovery into the store: %v", err)
	}
	// a store with content of its own takes a merge, refused before any write, and leaves no record behind it
	own := newStorageExportTestBackend(t, loss.store.clock, nil)
	storageExportTestPut(t, own, "seg/own/1", []byte("its own"))
	ownArgs := *args
	ownArgs.Backend = own
	if _, err := sidecar.RestoreStorageRecovery(ctx, &ownArgs); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) {
		t.Fatalf("a restore into a store with content of its own: %v", err)
	}
	host, err := newStorageRecoverTestHost(loss, own)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.ResumeStorageRecovery(ctx, host, loss.store.networkId, nil); !errors.Is(err, sidecar.ErrStorageRecoveryUnfinished) {
		t.Fatalf("the refused restore's store opened: %v", err)
	}
	if host.gates.Reseed() {
		t.Fatal("the refused restore's store turned its reseed gate on")
	}
}

func TestStorageRecoverResumesAKillAtEveryStep(t *testing.T) {
	ctx := context.Background()
	loss := newStorageRecoverTestLoss(t)
	for _, kill := range []sidecar.StorageRecoverBarrier{sidecar.StorageRecoverBarrierRecord, sidecar.StorageRecoverBarrierRestore} {
		destination := newStorageExportTestBackend(t, loss.store.clock, nil)
		recoveryId := sidecar.NewId()
		args := &sidecar.StorageRecoverRestoreArgs{
			Backend: destination, Offer: loss.offer, RecoveryId: recoveryId, Origin: sidecar.SidecarActConfirmed,
			Barrier: func(at sidecar.StorageRecoverBarrier, id sidecar.Id) error {
				if at == kill {
					return errors.New("killed")
				}
				return nil
			},
		}
		if _, err := sidecar.RestoreStorageRecovery(ctx, args); err == nil {
			t.Fatalf("%s: the kill did not stop the restore", kill)
		}
		if kill == sidecar.StorageRecoverBarrierRecord {
			// a kill part way through the objects: one stands
			for key, body := range loss.exported {
				storageExportTestPut(t, destination, key, []byte(body))
				break
			}
		}
		// a store whose restore did not finish serves nothing
		host, err := newStorageRecoverTestHost(loss, destination)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sidecar.ResumeStorageRecovery(ctx, host, loss.store.networkId, nil); !errors.Is(err, sidecar.ErrStorageRecoveryUnfinished) {
			t.Fatalf("%s: the unfinished store resumed: %v", kill, err)
		}
		args.Barrier = nil
		record, err := sidecar.RestoreStorageRecovery(ctx, args)
		if err != nil || record.Phase != sidecar.StorageRecoveryRestored {
			t.Fatalf("%s: the rerun: %+v %v", kill, record, err)
		}
		if got := storageExportTestLive(t, destination); !mapsEqual(got, loss.exported) {
			t.Fatalf("%s: the rerun's store is not the export's", kill)
		}
		recovery, err := sidecar.ResumeStorageRecovery(ctx, host, loss.store.networkId, nil)
		if err != nil {
			t.Fatalf("%s: the restored store did not resume: %v", kill, err)
		}
		recovery.Close()
	}
	// a kill after the floor is set and before the gate goes on resumes at the next open, floor and gate both
	destination := newStorageExportTestBackend(t, loss.store.clock, nil)
	recoveryId := sidecar.NewId()
	if _, err := sidecar.RestoreStorageRecovery(ctx, &sidecar.StorageRecoverRestoreArgs{
		Backend: destination, Offer: loss.offer, RecoveryId: recoveryId, Origin: sidecar.SidecarActConfirmed,
	}); err != nil {
		t.Fatal(err)
	}
	host, err := newStorageRecoverTestHost(loss, destination)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sidecar.ResumeStorageRecovery(ctx, host, loss.store.networkId, func(at sidecar.StorageRecoverBarrier, id sidecar.Id) error {
		if at == sidecar.StorageRecoverBarrierResume {
			return errors.New("killed")
		}
		return nil
	})
	if err == nil || host.gates.Reseed() {
		t.Fatalf("the kill at resume: %v, gate %t", err, host.gates.Reseed())
	}
	reopened, err := newStorageRecoverTestHost(loss, destination)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := sidecar.ResumeStorageRecovery(ctx, reopened, loss.store.networkId, nil)
	if err != nil || !reopened.gates.Reseed() || !slices.Contains(reopened.gates.InboundMigrations(), recoveryId) {
		t.Fatalf("the reopened store: %v, gate %t", err, reopened.gates.Reseed())
	}
	recovery.Close()
	if reopened.gates.Reseed() {
		t.Fatal("the closed recovery left the gate on")
	}
}

func TestStorageRecoverHoldsTheLogUntilTheDevicesCarryIt(t *testing.T) {
	ctx := context.Background()
	loss := newStorageRecoverTestLoss(t)
	destination := newStorageExportTestBackend(t, loss.store.clock, nil)
	recoveryId := sidecar.NewId()
	if _, err := sidecar.RestoreStorageRecovery(ctx, &sidecar.StorageRecoverRestoreArgs{
		Backend: destination, Offer: loss.offer, RecoveryId: recoveryId, Origin: sidecar.SidecarActConfirmed,
	}); err != nil {
		t.Fatal(err)
	}
	host, err := newStorageRecoverTestHost(loss, destination)
	if err != nil {
		t.Fatal(err)
	}
	networkId := loss.store.networkId
	recovery, err := sidecar.ResumeStorageRecovery(ctx, host, networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !host.gates.Reseed() || !slices.Contains(host.gates.InboundMigrations(), recoveryId) {
		t.Fatal("the recovered store's reseed gate is off")
	}
	world := loss.store.world
	owner := sidecar.NewConfigSequencerClient(sidecar.NewConfigLogRoutes(host.sequencer, networkId, configLogTestHolder(world.OwnerSidecarId())),
		sidecar.ConfigLogCaller{SidecarId: world.OwnerSidecarId()})
	// reads pass at the export's tip, appends wait for the devices
	if tip, err := host.sequencer.Tip(ctx, networkId); err != nil || !proto.Equal(tip, recovery.Record().Floor()) {
		t.Fatalf("the recovered log reads at %v: %v", tip, err)
	}
	if _, err := owner.PostConfigDelta(ctx, world.MemberAdmit()); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
		t.Fatalf("the recovered store took an append before its restore: %v", err)
	}
	if err := recovery.Finish(ctx, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoveryLogPending) {
		t.Fatalf("a finish before the log's restore: %v", err)
	}
	// the owner's device: its retained run, then its repos, the config repo first
	configRepoId, repoId := sidecar.NewId(), loss.store.repoId
	repos := &storageRecoverTestRepos{}
	uploader := &storageRecoverTestUploader{upload: loss.upload}
	result, err := sidecar.RecoverStorageDevice(ctx, &sidecar.StorageRecoverDeviceArgs{
		RecoveryId: recoveryId, SidecarId: world.OwnerSidecarId(), Origin: sidecar.SidecarActConfirmed,
		Log: uploader, Holder: owner, Repos: repos, RepoIds: []sidecar.Id{repoId, configRepoId}, ConfigRepoId: &configRepoId,
	})
	if err != nil || result.LogWaiting || result.Log == nil || !result.Log.Written || !proto.Equal(result.Log.Tip, loss.tip) || !result.Whole() {
		t.Fatalf("the device's part: %+v %v", result, err)
	}
	wantSteps := []string{"place " + configRepoId.String(), "reseed " + configRepoId.String(), "place " + repoId.String(), "reseed " + repoId.String()}
	if !slices.Equal(repos.steps, wantSteps) {
		t.Fatalf("the device's steps: %v", repos.steps)
	}
	for _, args := range repos.args {
		if !slices.Equal(args.IncidentId, recoveryId.Bytes()) || args.SignReseed || args.MigrationId != (sidecar.Id{}) {
			t.Fatalf("a walk was asked %+v", args)
		}
	}
	if restored, err := recovery.LogRestored(ctx); err != nil || !restored {
		t.Fatalf("the log after the device's run: %t %v", restored, err)
	}
	if err := recovery.Finish(ctx, sidecar.SidecarActUnconfirmed); !errors.Is(err, sidecar.ErrStorageRefused) {
		t.Fatalf("an unconfirmed finish: %v", err)
	}
	if err := recovery.Finish(ctx, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if host.gates.Reseed() {
		t.Fatal("the finished recovery left the gate on")
	}
	if err := recovery.Finish(ctx, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoveryClosed) {
		t.Fatalf("a second finish: %v", err)
	}
	// the next open has no recovery, and the holder continues the log
	reopened, err := newStorageRecoverTestHost(loss, destination)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.ResumeStorageRecovery(ctx, reopened, networkId, nil); !errors.Is(err, sidecar.ErrStorageRecoveryAbsent) {
		t.Fatalf("the finished store resumed a recovery: %v", err)
	}
	continued := sidecar.NewConfigSequencerClient(sidecar.NewConfigLogRoutes(reopened.sequencer, networkId, nil), sidecar.ConfigLogCaller{SidecarId: world.OwnerSidecarId()})
	pin, err := continued.PostConfigDelta(ctx, world.MemberAdmit())
	if err != nil || pin.GetVersion() != loss.tip.GetVersion()+1 {
		t.Fatalf("the recovered holder did not continue the log: %v %v", pin, err)
	}
}

// A person whose 12 words go to the store has no device left to send a retained run: the export's own log ends the wait,
// unless a device showed the store a later position since.
func TestStorageRecoverFinishesAloneAtTheExportsTip(t *testing.T) {
	ctx := context.Background()
	for name, raised := range map[string]bool{"no other device": false, "a later position shown": true} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			loss := newStorageRecoverTestLoss(t)
			destination := newStorageExportTestBackend(t, loss.store.clock, nil)
			recoveryId := sidecar.NewId()
			if _, err := sidecar.RestoreStorageRecovery(ctx, &sidecar.StorageRecoverRestoreArgs{
				Backend: destination, Offer: loss.offer, RecoveryId: recoveryId, Origin: sidecar.SidecarActConfirmed,
			}); err != nil {
				t.Fatal(err)
			}
			host, err := newStorageRecoverTestHost(loss, destination)
			if err != nil {
				t.Fatal(err)
			}
			networkId := loss.store.networkId
			recovery, err := sidecar.ResumeStorageRecovery(ctx, host, networkId, nil)
			if err != nil {
				t.Fatal(err)
			}
			// whether no night judges what a device sends
			going := func() bool {
				t.Helper()
				until, err := destination.RawUntil(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return until.UnixMilli() == math.MaxInt64
			}
			if !going() {
				t.Fatal("the store isn't raw while its gate is on")
			}
			if raised {
				later := &bridge.AuthPin{Version: loss.tip.GetVersion() + 1, Chain: bytes.Repeat([]byte{7}, len(loss.tip.GetChain()))}
				if err := host.sequencer.RequireRestore(ctx, networkId, later); err != nil {
					t.Fatal(err)
				}
			}
			if err := recovery.FinishAlone(ctx, sidecar.SidecarActUnconfirmed); !errors.Is(err, sidecar.ErrStorageRefused) {
				t.Fatalf("an unconfirmed finish: %v", err)
			}
			err = recovery.FinishAlone(ctx, sidecar.SidecarActConfirmed)
			world := loss.store.world
			owner := sidecar.NewConfigSequencerClient(sidecar.NewConfigLogRoutes(host.sequencer, networkId, nil), sidecar.ConfigLogCaller{SidecarId: world.OwnerSidecarId()})
			if raised {
				if !errors.Is(err, sidecar.ErrStorageRecoveryLogPending) || !host.gates.Reseed() || !going() {
					t.Fatalf("a finish below a position a device holds: %v", err)
				}
				if _, err := owner.PostConfigDelta(ctx, world.MemberAdmit()); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
					t.Fatalf("the store took an append below that position: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(host.gates.InboundMigrations(), recoveryId) || going() {
				t.Fatal("the finished recovery left the gate on, or the store raw")
			}
			// the device that types the words knows the log only to the export's tip
			world.SetTip(loss.store.tip)
			pin, err := owner.PostConfigDelta(ctx, world.MemberAdmit())
			if err != nil || pin.GetVersion() != loss.store.tip.GetVersion()+1 {
				t.Fatalf("the store did not continue the export's log: %v %v", pin, err)
			}
		}()
	}
}

func TestStorageRecoverDeviceWaitsForTheLogAndGoesOnPastAStop(t *testing.T) {
	ctx := context.Background()
	recoveryId, sidecarId := sidecar.NewId(), sidecar.NewId()
	a, b, c := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	holder := &storageRecoverTestPoster{answer: &sidecar.ConfigReseedAnswer{}}
	args := &sidecar.StorageRecoverDeviceArgs{
		RecoveryId: recoveryId, SidecarId: sidecarId, Origin: sidecar.SidecarActHook,
		Log: &storageRecoverTestUploader{upload: &sidecar.ConfigReseedUpload{}}, Holder: holder,
		Repos: &storageRecoverTestRepos{}, RepoIds: []sidecar.Id{a, b, c}, SignReseed: true,
	}
	if _, err := sidecar.RecoverStorageDevice(ctx, args); !errors.Is(err, sidecar.ErrStorageRefused) {
		t.Fatalf("a hook's recovery: %v", err)
	}
	args.Origin = sidecar.SidecarActConfirmed
	// another member's witness is still due: nothing is re-seeded
	repos := &storageRecoverTestRepos{}
	args.Repos = repos
	result, err := sidecar.RecoverStorageDevice(ctx, args)
	if err != nil || !result.LogWaiting || result.Whole() || len(repos.steps) != 0 {
		t.Fatalf("the device's part before the log's restore: %+v %v, steps %v", result, err, repos.steps)
	}
	// a device that uploads no log sends nothing
	args.Log = &storageRecoverTestUploader{err: sidecar.ErrConfigReseedNotUploader}
	result, err = sidecar.RecoverStorageDevice(ctx, args)
	if err != nil || !result.NotUploader || !result.LogWaiting || len(repos.steps) != 0 {
		t.Fatalf("a device that uploads nothing: %+v %v", result, err)
	}
	// a failed upload is the call's error, with nothing sent
	args.Log = &storageRecoverTestUploader{err: errors.New("the holder is away")}
	if _, err := sidecar.RecoverStorageDevice(ctx, args); err == nil || len(repos.steps) != 0 {
		t.Fatalf("a failed upload: %v, steps %v", err, repos.steps)
	}
	// the log restored: one repo's refused place and another's stop never stop the third
	holder.answer = &sidecar.ConfigReseedAnswer{Written: true}
	args.Log = &storageRecoverTestUploader{upload: &sidecar.ConfigReseedUpload{}}
	repos.refusePlace = map[sidecar.Id]bool{a: true}
	repos.stoppedReseed = map[sidecar.Id]bool{b: true}
	result, err = sidecar.RecoverStorageDevice(ctx, args)
	if err != nil || result.LogWaiting || result.Whole() || len(result.Repos) != 3 {
		t.Fatalf("the device's part: %+v %v", result, err)
	}
	if result.Repos[0].Err == nil || result.Repos[1].Whole() || !result.Repos[2].Whole() {
		t.Fatalf("the repos: %v %v %v", result.Repos[0].Err, result.Repos[1].Whole(), result.Repos[2].Whole())
	}
	wantSteps := []string{"place " + a.String(), "place " + b.String(), "reseed " + b.String(), "place " + c.String(), "reseed " + c.String()}
	if !slices.Equal(repos.steps, wantSteps) {
		t.Fatalf("the steps: %v", repos.steps)
	}
	for _, asked := range repos.args {
		if !asked.SignReseed || !slices.Equal(asked.IncidentId, recoveryId.Bytes()) {
			t.Fatalf("a walk was asked %+v", asked)
		}
	}
}

// A holder's log routes that answer each upload as told.
type storageRecoverTestPoster struct {
	answer *sidecar.ConfigReseedAnswer
}

func (self *storageRecoverTestPoster) PostConfigReseed(ctx context.Context, upload *sidecar.ConfigReseedUpload) (*sidecar.ConfigReseedAnswer, error) {
	copied := *self.answer
	return &copied, nil
}
