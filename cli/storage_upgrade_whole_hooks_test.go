//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The whole move of a phone's storage to the hosted store (§7.9's upgrade row), by the app's own start, between the
// store in its folder and the evs and gkm of the hosted service, each a real engine judging by the network's log. The
// app is killed at every barrier of every repo once, and goes on from its record at the next start. At each of them the
// phone reads its file, wherever the repo is just then. Synthetic values only.

package cli

import (
	"bytes"
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

func TestAPhonesStorageMovesWholeWithAKillAtEveryBarrier(t *testing.T) {
	starting := true
	phone := newTestPhoneIsland(t, func(running *sidecar.Sidecar) error {
		running.SetMetered(false)
		if starting {
			startUrConfigFollower(running, sidecar.NewNoopLogger())
		}
		return nil
	})
	networkId := phone.networkId
	settings := enginenet.DefaultEnginesSettings()
	settings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, phone.net, settings)
	engines.OpenNetwork(networkId)
	limits := func(tier string, hosted bool) {
		phone.net.Fakes().Quota.SetLimits(connect.Id(networkId), &sidecar.QuotaLimits{Tier: tier, Limits: map[string]int64{}, StorageHosted: &hosted, StorageMoveOpen: tier != "free"})
	}
	limits("free", false)
	// the api takes no log of a network whose storage is on its own devices (409 local_store). Without its refusal a phone
	// that has yet to hear of its plan begins the log there, and then once more in its own store
	phone.api.SetLocalStore(networkId, true)

	// the network begins on the phone alone
	running, err := phone.instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := phone.passTime()
	_, err = running.ConfigFollower().WaitStanding(phone.ctx)
	stop()
	if err != nil {
		t.Fatalf("the first setup: %v (%+v, %+v)", err, running.ConfigFollower().Status(), running.StorageStatus())
	}
	starting = false
	if err := phone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	open := func() (*sidecar.Sidecar, *sidecar.EvsClient) {
		t.Helper()
		running, evs := phone.open()
		running.SetForeground(true)
		return running, evs
	}
	running, evs := open()
	created, err := evs.CreateRepo(phone.ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatalf("a repo of the phone's: %v", err)
	}
	repoId := created.RepoId()
	write := func(evs *sidecar.EvsClient, path string) {
		t.Helper()
		content := []byte("the text of " + path)
		if _, err := evs.Repo(repoId).Write(phone.ctx, &sidecar.EvsWriteArgs{Path: path, Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
			t.Fatalf("the write of %s: %v", path, err)
		}
	}
	read := func(evs *sidecar.EvsClient, path string, when string) {
		t.Helper()
		var held bytes.Buffer
		if _, err := evs.Repo(repoId).ReadHead(phone.ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, &held); err != nil {
			t.Fatalf("%s: the read of %s: %v", when, path, err)
		}
		if held.String() != "the text of "+path {
			t.Fatalf("%s: read back %q", when, held.String())
		}
	}
	// every version of the repo's refs that the hosted store committed
	hostedVersions := func() uint64 {
		t.Helper()
		heads, err := engines.RefHeads(phone.ctx, repoId)
		if err != nil {
			t.Fatal(err)
		}
		versions := uint64(0)
		for _, head := range heads {
			versions += head.GetVersion()
		}
		return versions
	}
	write(evs, "before.txt")
	if versions := hostedVersions(); versions != 0 {
		t.Fatalf("the hosted store has %d versions of the phone's repo before the move", versions)
	}

	// the person pays for a plan that keeps its files with our servers, whose word on that follows the log's arrival
	phone.api.SetStorageMoves(networkId, &sidecar.StorageServedMoves{Log: sidecar.StorageServedLogDevices, Files: sidecar.StorageServedFilesGo})
	limits("pro", false)
	adopted := func() bool {
		_, state, _ := phone.api.LogMove(networkId)
		return state == "adopted"
	}
	phone.api.SetLogMoveGate(func(step string, after bool) bool {
		if after && step == "adopt" && adopted() {
			limits("pro", true)
			phone.api.SetStorageMoves(networkId, &sidecar.StorageServedMoves{Log: sidecar.StorageServedLogHosted, Files: sidecar.StorageServedFilesGo})
		}
		return true
	})
	t.Cleanup(func() { phone.api.SetLogMoveGate(nil) })

	// each barrier of each repo holds the run once, until the test has read at it and killed the app
	type stopAt struct {
		key  string
		goOn chan struct{}
	}
	hold, end := context.WithCancel(phone.ctx)
	t.Cleanup(end)
	stops := make(chan *stopAt)
	seen := map[string]bool{}
	// what the phone's folder still has of the repo. Files go while it looks
	left := func() (paths []string) {
		_ = filepath.WalkDir(phone.directory, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() && strings.Contains(path, sidecar.EvsKeyId(repoId)) {
				paths = append(paths, path)
			}
			return nil
		})
		return paths
	}
	// a repo counts as moved in the phone's store only after its last barrier here. From then on the emptied store waits 20
	// seconds, and then 10 minutes for requests that are still on their way (§11.12)
	const emptiedWait = 20*time.Second + 10*time.Minute
	var emptiedAt time.Time
	waited := 0
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name != "storage_upgrade.barrier" {
			return
		}
		at := &stopAt{key: key, goOn: make(chan struct{})}
		select {
		case stops <- at:
		case <-hold.Done():
			return
		}
		select {
		case <-at.goOn:
		case <-hold.Done():
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })

	stop = phone.passTime()
	defer func() { stop() }()
	pause := func(when string) {
		t.Helper()
		select {
		case <-phone.ctx.Done():
			t.Fatalf("%s: %v (%+v)", when, phone.ctx.Err(), running.StorageStatus())
		case <-time.After(20 * time.Millisecond):
		}
	}
	var look *sidecar.StorageTeamLook
	for {
		look, err = running.StorageMoves().Look(phone.ctx)
		if err == nil && look != nil && look.Blocked == "" {
			break
		}
		pause("the look at what would move")
	}
	started, err := running.StorageMoves().Start(phone.ctx, look.MigrationId, sidecar.SidecarActConfirmed, nil)
	if err != nil {
		t.Fatalf("the yes to the move: %v", err)
	}

	offeredNothing := 0
	for done := false; !done; {
		select {
		case at := <-stops:
			if seen[at.key] {
				close(at.goOn)
				continue
			}
			seen[at.key] = true
			if strings.HasPrefix(at.key, string(sidecar.StorageMigrateBarrierFree)+" ") {
				emptiedAt = phone.net.Clock().Now()
			}
			read(evs, "before.txt", at.key)
			running.Close()
			close(at.goOn)
			// open passes the time itself
			stop()
			if err := phone.instance.Restart(); err != nil {
				t.Fatalf("%s: %v", at.key, err)
			}
			running, evs = open()
			stop = phone.passTime()
			continue
		default:
		}
		if adopted() {
			// the hosted service hears of the log's new entries
			if err := engines.Sync(phone.ctx, networkId); err != nil {
				t.Fatal(err)
			}
		}
		cleaned := false
		if engine := running.StorageMigrations(); engine != nil {
			migration, err := engine.Get(started.MigrationId)
			cleaned = err == nil && migration.Stage == sidecar.StorageMoveStageCleaning
		}
		// the page is open, and asks again
		if look, err := running.StorageMoves().Look(phone.ctx); cleaned && err == nil {
			if look != nil {
				t.Fatalf("a storage that has moved, and is only cleaned up here, is offered to move: %+v", look)
			}
			offeredNothing += 1
		}
		if engine := running.StorageMigrations(); engine != nil {
			migration, err := engine.Get(started.MigrationId)
			switch {
			case err != nil:
				t.Fatalf("the move's record: %v", err)
			case migration.State == sidecar.SidecarMigrationFailed:
				t.Fatalf("the move ended at %s: %s", migration.Stage, migration.Error)
			}
			done = migration.State == sidecar.SidecarMigrationDone
			if migration.Stage == sidecar.StorageMoveStageCleaning {
				gone := done || len(left()) == 0
				// read after the look, so that an early end can't pass for a late one
				if wait := phone.net.Clock().Now().Sub(emptiedAt); wait < emptiedWait {
					if gone {
						t.Fatalf("the emptied store was gone %s after its last repo moved, before the %s", wait, emptiedWait)
					}
					waited += 1
				}
				// every file is with the hosted store by now, and only the wait is left. Not faster: see passTime
				phone.net.Clock().Advance(300 * time.Millisecond)
			}
		}
		pause("the move")
	}
	for _, barrier := range []sidecar.StorageMigrateBarrier{
		sidecar.StorageMigrateBarrierCopy, sidecar.StorageMigrateBarrierFinal, sidecar.StorageMigrateBarrierVerify,
		sidecar.StorageMigrateBarrierActivate, sidecar.StorageMigrateBarrierFree,
	} {
		if !seen[string(barrier)+" "+repoId.String()] {
			t.Errorf("the move of the phone's repo did not pass %s (%v)", barrier, seen)
		}
	}

	if waited == 0 {
		t.Error("the emptied store was never seen in its wait")
	}
	if offeredNothing == 0 {
		t.Error("nobody looked at the storage while it was cleaned up")
	}

	// everything is with the hosted store now, and nothing in the phone's folder
	for running.StorageStatus().Mode != string(sidecar.StorageModeHosted) {
		pause("the change to the hosted store")
	}
	moved := hostedVersions()
	if moved == 0 {
		t.Fatal("the hosted store has nothing of the repo")
	}
	write(evs, "after.txt")
	if versions := hostedVersions(); versions <= moved {
		t.Fatalf("a write after the move left the hosted store at %d versions", versions)
	}
	for _, path := range left() {
		t.Errorf("the phone's folder still holds %s", path)
	}
	stop()
	if err := phone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	_, evs = open()
	read(evs, "before.txt", "after the move")
	read(evs, "after.txt", "after the move")
	if moves := phone.api.StorageMoves(networkId); len(moves.Moves) != 1 || moves.Moves[0].State != string(sidecar.SidecarMigrationDone) {
		t.Fatalf("our servers heard %+v at the end", moves.Moves)
	}
}
