//go:build !js

package storageengines

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device on Community, alone in its network: the engines over a folder of its own, and none of the hosted ones there.
type testIsland struct {
	t         *testing.T
	ctx       context.Context
	net       *sidecartest.Net
	networkId sidecar.Id
	// its state's, which its storage is in too where the host names no other disk
	directory string
	instance  *sidecartest.TestInstance
	running   *sidecar.Sidecar
	replica   *sidecar.MemberReplica
	// what the engines of its open store were given
	host atomic.Pointer[sidecar.ServiceHost]
	// what the last look of a wait answered
	lastErr error
}

func newTestIsland(t *testing.T, ctx context.Context, net *sidecartest.Net, networkId sidecar.Id, name string) *testIsland {
	t.Helper()
	disk, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return newTestIslandOn(t, ctx, net, networkId, name, disk)
}

// The same with its storage on disk, or where that is nil beside its state, as a phone's is, and with a phone's settings
// for its files.
func newTestIslandOn(t *testing.T, ctx context.Context, net *sidecartest.Net, networkId sidecar.Id, name string, disk sidecar.StorageFs) *testIsland {
	t.Helper()
	island := &testIsland{t: t, ctx: ctx, net: net, networkId: networkId, directory: t.TempDir()}
	// a device that starts a network keeps its state on a disk
	state, err := sidecar.NewSidecarOsBackend(island.directory)
	if err != nil {
		t.Fatal(err)
	}
	island.instance, err = net.StartInstance(name, &sidecartest.TestInstanceArgs{
		Backend: state,
		Settings: func() *sidecar.SidecarSettings {
			settings := sidecar.DefaultSidecarSettings()
			sidecar.ApplyAppHostStorageSettings(settings.Storage)
			if disk == nil {
				sidecar.ApplyMobileEvsSettings(settings.Evs)
			}
			settings.Connect.StorageFs = disk
			engines := New(settings.Storage)
			settings.Connect.StorageEngines = func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
				island.host.Store(host)
				return engines(host)
			}
			return settings
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// a held store that closes deletes first what falls due within 70 s of its clock (DESIGN.md 11.13, the purge's row), and
	// the test's own time has stopped by then
	t.Cleanup(func() {
		defer passTestTimeAt(context.Background(), net, restoreTestSecond)()
		island.instance.Close()
	})
	if _, err := island.instance.AddSidecarIn(networkId, nil); err != nil {
		t.Fatalf("%s signs in: %v", name, err)
	}
	island.open()
	return island
}

// The clients of ur.io's page on the device, after its sign-in and after each start.
func (self *testIsland) open() {
	self.t.Helper()
	self.running = self.instance.Sidecar(self.networkId)
	// its store opens a moment after the sign-in or the start, and the page asks again until then
	self.until("the store is open", func() bool {
		replica, err := self.running.OpenFullPageMemberReplica(self.ctx)
		if err != nil && !errors.Is(err, sidecar.ErrStorageStoreUnreachable) {
			self.t.Fatal(err)
		}
		self.replica = replica
		return err == nil
	})
}

// The page's file client, which it has once this device is let in.
func (self *testIsland) evs() *sidecar.EvsClient {
	self.t.Helper()
	var evs *sidecar.EvsClient
	self.until("the page has its file client", func() bool {
		evs = self.replica.Evs()
		return evs != nil
	})
	return evs
}

func (self *testIsland) until(what string, is func() bool) {
	self.t.Helper()
	said := ""
	for !is() {
		// a wait can be minutes long, and a run that is cut in it should have said why it waits
		if self.lastErr != nil && self.lastErr.Error() != said {
			said = self.lastErr.Error()
			self.t.Logf("waits until %s: %s", what, said)
		}
		select {
		case <-self.ctx.Done():
			config := any("reads no log")
			if follower := self.running.ConfigFollower(); follower != nil {
				config = follower.Status()
			}
			self.t.Fatalf("waited until %s (%v): %+v, %+v", what, self.lastErr, self.running.StorageStatus(), config)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Closed once this device heard a storage event at which the restore reads as over, as the app's host reads it.
func (self *testIsland) restoreOver() <-chan struct{} {
	over := make(chan struct{})
	events := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(self.ctx)
	self.t.Cleanup(cancel)
	context.AfterFunc(ctx, self.running.AddEventCallback(func(event sidecar.SidecarEvent) {
		if event.Kind != sidecar.SidecarEventStorage {
			return
		}
		select {
		case events <- struct{}{}:
		default:
		}
	}))
	running := self.running
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-events:
			}
			if phase, _, err := running.StorageRestoreAloneStatus(ctx); err == nil && phase == sidecar.StorageRestoreAloneNone {
				close(over)
				return
			}
		}
	}()
	return over
}

func (self *testIsland) untilPhase(phase sidecar.StorageRestoreAlonePhase) *sidecar.StorageAloneStatus {
	self.t.Helper()
	var status *sidecar.StorageAloneStatus
	self.until("the restore is "+string(phase), func() bool {
		held, now, err := self.running.StorageRestoreAloneStatus(self.ctx)
		status = now
		return err == nil && held == phase
	})
	return status
}

// Lets a second pass every few milliseconds, for the waits between a component's tries, until the test ends.
func passTestTime(ctx context.Context, net *sidecartest.Net) (stop func()) {
	return passTestTimeAt(ctx, net, 20*time.Millisecond)
}

// How long a second takes while a storage is restored. A store's requests to its disk and its jobs have their limits by
// the same clock, 10 seconds and two minutes, so a second must leave a disk time for a tenth of what it does on a device.
const restoreTestSecond = 100 * time.Millisecond

// Lets a second pass every each until stop, or until the test ends. Nothing else moves the clock meanwhile: a move over
// days goes through them in seconds, and a job that starts on the way is out of time at once.
func passTestTimeAt(ctx context.Context, net *sidecartest.Net, each time.Duration) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			net.Clock().Advance(time.Second)
			select {
			case <-ctx.Done():
			case <-time.After(each):
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// A person whose only device held the network's storage lost it, and has an export and the 12 words. A new device takes
// the export, refuses another person's words before it writes anything, waits Recovery's 72 hours locked down, over a
// restart too, and reads what the old one wrote once the words are entered again.
func TestAPersonWithAnExportAndTheWordsAloneGetsBackIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()

	lost := newTestIsland(t, ctx, net, networkId, "lost")
	lost.until("nobody started the network", func() bool {
		_, open := lost.running.NetworkStartStore()
		return open && lost.running.NetworkStart() == sidecar.SidecarNetworkStartAbsent
	})
	noClient := func(context.Context) (*sidecar.SidecarAuthClientResult, error) {
		return nil, errors.New("a store's holder starts the network on the client it has")
	}
	startAsked := net.Clock().Now().Truncate(time.Millisecond)
	if err := lost.running.StartNetwork(ctx, sidecar.SidecarActConfirmed, noClient); err != nil {
		t.Fatalf("the network's start: %v", err)
	}
	if _, err := lost.running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatalf("the network's start: %v (%+v)", err, lost.running.ConfigFollower().Status())
	}
	newWords := func() string {
		t.Helper()
		code, err := sidecar.NewRecoveryCode(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		defer code.Erase()
		words, err := code.Words()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(words, " ")
	}
	enter := func(words string) *sidecar.RecoveryCode {
		t.Helper()
		code, err := sidecar.ParseRecoveryCode(words)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	words := newWords()
	if _, err := lost.running.BindRecoveryCode(ctx, enter(words), false, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatalf("the words' binding: %v", err)
	}
	created, err := lost.evs().CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("written on the device that is lost")
	if _, err := lost.evs().Repo(created.RepoId()).Write(ctx, &sidecar.EvsWriteArgs{Path: "note.txt", Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	folder, err := sidecar.NewStorageDirFolder(filepath.Join(t.TempDir(), "export"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.StorageExport(ctx, folder, nil); err != nil {
		t.Fatalf("the export: %v", err)
	}
	lostId := lost.running.Identity().SidecarId
	_, lostStorage := lost.running.StorageStoreRefs()
	lost.instance.Close()

	alone := newTestIsland(t, ctx, net, networkId, "alone")
	alone.untilPhase(sidecar.StorageRestoreAloneReady)
	offer, err := alone.running.StorageImport(ctx, folder, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatalf("the export's check: %v", err)
	}
	if summary := offer.AloneSummary(); summary.MemberCount != 1 || !summary.HasCode || len(summary.Devices) != 1 || summary.Devices[0].SidecarId != lostId {
		t.Fatalf("what the person is shown: %+v", summary)
	} else if admitted := summary.Devices[0].AdmittedTime; admitted.Before(startAsked) || summary.Time.Before(admitted) {
		t.Fatalf("the first device was let in at %s, the network started at %s and the export made at %s", admitted, startAsked, summary.Time)
	}
	if _, err := alone.running.StorageRestoreAlone(ctx, offer, enter(newWords()), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoverCodeUnknown) {
		t.Fatalf("another person's words: %v", err)
	}
	alone.untilPhase(sidecar.StorageRestoreAloneReady)
	asked := net.Clock().Now()
	recovery, err := alone.running.StorageRestoreAlone(ctx, offer, enter(words), sidecar.SidecarActConfirmed)
	if err != nil || recovery.Phase != sidecar.SidecarRecoveryPending {
		t.Fatalf("the restore: %+v %v", recovery, err)
	}
	if waits := recovery.ActivatesAfter.Sub(asked); waits < 72*time.Hour || 73*time.Hour < waits {
		t.Fatalf("the restore waits %s", waits)
	}

	// a set-up pressed after the restore begins nothing
	if err := alone.running.StartNetwork(ctx, sidecar.SidecarActConfirmed, noClient); !errors.Is(err, sidecar.ErrSidecarNetworkStartStore) || alone.running.NetworkStart() == sidecar.SidecarNetworkStartAsked {
		t.Fatalf("a set-up beside the restore: %v, %q", err, alone.running.NetworkStart())
	}

	// the export came into the storage that this device has in use, so that is the lost device's from now on. Until the 72
	// hours are over it is locked, and this device reads and writes nothing of it (owner decision 1162)
	locked := func(when string) {
		t.Helper()
		if status := alone.untilPhase(sidecar.StorageRestoreAloneLocked); status.Admitted || status.AdmitsAt == nil || status.LapsesAt == nil || alone.running.Admitted() {
			t.Fatalf("%s the restored store is not locked: %+v, the device let in: %t", when, status, alone.running.Admitted())
		}
		if _, inUse := alone.running.StorageStoreRefs(); inUse.Mode != sidecar.StorageModeIsland || len(inUse.GenesisSha256) == 0 || !bytes.Equal(inUse.GenesisSha256, lostStorage.GenesisSha256) {
			t.Fatalf("%s the device uses %+v, and the lost one had %+v", when, inUse, lostStorage)
		}
		asking, asked := context.WithTimeout(ctx, 10*time.Second)
		defer asked()
		// the client that an app has all the time, not the one the page gets once it is let in
		files := alone.replica.ComponentEvs().Repo(created.RepoId())
		var early bytes.Buffer
		if _, err := files.ReadHead(asking, &sidecar.EvsReadArgs{Path: "note.txt", NoWait: true}, &early); err == nil || early.Len() != 0 {
			t.Fatalf("%s the device reads %q (%v)", when, early.Bytes(), err)
		}
		if written, err := files.Write(asking, &sidecar.EvsWriteArgs{Path: "early.txt", Content: strings.NewReader("early"), Size: int64(len("early"))}); err == nil {
			t.Fatalf("%s the device writes: %+v", when, written)
		}
	}
	locked("inside the window")
	if err := alone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	alone.open()
	locked("after a restart")
	if early, err := alone.running.StorageRestoreAloneGoOn(ctx, enter(words), sidecar.SidecarActConfirmed, nil); err != nil || early.Phase != sidecar.SidecarRecoveryPending {
		t.Fatalf("the words before the 72 hours are over: %+v %v", early, err)
	}
	stopTime()
	net.Clock().AdvanceTo(recovery.ActivatesAfter)
	stopTime = passTestTimeAt(ctx, net, restoreTestSecond)
	alone.until("the device is let in", func() bool {
		_, status, err := alone.running.StorageRestoreAloneStatus(ctx)
		return err == nil && status != nil && status.Admitted
	})
	over := alone.restoreOver()
	done, err := alone.running.StorageRestoreAloneGoOn(ctx, enter(words), sidecar.SidecarActConfirmed, nil)
	if err != nil || done.Phase != sidecar.SidecarRecoveryAnchored {
		t.Fatalf("the words after the wait: %+v %v", done, err)
	}
	alone.untilPhase(sidecar.StorageRestoreAloneNone)
	select {
	case <-over:
	case <-ctx.Done():
		t.Fatal("no event says that the restore is over, so the app goes on showing its wait")
	}
	client, err := alone.running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatalf("the restored network: %v (%+v)", err, alone.running.ConfigFollower().Status())
	}
	alone.until("the lost device is removed", func() bool {
		admission := client.Authority().Admission(lostId)
		return admission != nil && admission.Row.GetRevokedAt() != 0
	})
	var held bytes.Buffer
	if _, err := alone.evs().Repo(created.RepoId()).ReadHead(ctx, &sidecar.EvsReadArgs{Path: "note.txt", Fresh: true}, &held); err != nil {
		t.Fatalf("the note on the new device: %v", err)
	}
	if !bytes.Equal(held.Bytes(), content) {
		t.Fatalf("the note reads %q", held.Bytes())
	}
	// what a person does next: they go on writing, and may want new words for the ones that were lying about
	later := []byte("written on the new device")
	alone.until("the new device writes", func() bool {
		writing, written := context.WithTimeout(ctx, time.Minute)
		defer written()
		_, alone.lastErr = alone.evs().Repo(created.RepoId()).Write(writing, &sidecar.EvsWriteArgs{Path: "later.txt", Content: bytes.NewReader(later), Size: int64(len(later))})
		return alone.lastErr == nil
	})
	alone.until("the new device makes a new code", func() bool {
		_, alone.lastErr = alone.running.BindRecoveryCode(ctx, enter(newWords()), false, sidecar.SidecarActConfirmed, nil)
		if alone.lastErr != nil && !errors.Is(alone.lastErr, sidecar.ErrRecoveryBindingNotReady) {
			t.Fatalf("a new code on the new device: %v", alone.lastErr)
		}
		return alone.lastErr == nil
	})

	// a restore pressed after a set-up writes nothing
	started := newTestIsland(t, ctx, net, networkId, "started")
	started.untilPhase(sidecar.StorageRestoreAloneReady)
	if err := started.running.StartNetwork(ctx, sidecar.SidecarActConfirmed, noClient); err != nil {
		t.Fatalf("the set-up of an empty store: %v", err)
	}
	if _, err := started.running.StorageRestoreAlone(ctx, offer, enter(words), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoverInUse) {
		t.Fatalf("a restore beside the set-up: %v", err)
	}
	if _, err := started.running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatalf("the set-up after the refused restore: %v", err)
	}
}
