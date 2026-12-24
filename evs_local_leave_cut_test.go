//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A branch whose import a full disk or an ended git command cuts off is no branch the island refuses: its push stays on
// the way, the pack git left half written takes no room, and the next pass brings it. What git itself refuses stays.
func TestEvsQueueOfALeftDeviceBringsABranchAnImportWasCutOffOf(t *testing.T) {
	for _, c := range []struct {
		name  string
		fails string
		comes bool
		// what the status says of the repo meanwhile
		why string
	}{
		{name: "a full disk", fails: "echo 'fatal: write error: No space left on device' >&2; exit 128", comes: true, why: StorageMovingDiskFull},
		{name: "an ended git command", fails: "kill -9 $$", comes: true, why: StorageMovingAgain},
		{name: "git's own refusal", fails: "echo 'fatal: bad object' >&2; exit 128"},
	} {
		func() {
			ctx := t.Context()
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
				holderId: evsTestId("left holder"), genesis: [32]byte{1},
			}}
			writer.hold(t)
			writer.holder.goAway()
			dir := receiver.clone()
			tip := receiver.commit(dir, map[string]string{"edit.txt": "waiting"})
			if output, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
				t.Fatal(output)
			}

			own, _ := newEvsTestImporter(t)
			own.writer.server.know("edit.txt")
			island := own.mount.repo
			partial := filepath.Join(island.BareDir, "objects", "pack", "tmp_pack_cut")
			island.git = evsTestGitFailingOnce(t, "fetch", "echo part > '"+partial+"'; "+c.fails)
			client := writer.test.client
			func() {
				client.stateLock.Lock()
				defer client.stateLock.Unlock()
				client.localTier = &evsTestIslandMounts{EvsMounts: receiver.mounts, to: own.writer.repo}
			}()
			queue := client.writeQueue()
			if err := queue.noteLeft(writer.holder.genesis, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
				t.Fatal(err)
			}
			take := func() (bool, error) {
				return queue.takeLeft(ctx, [32]byte{3}, evsQueueTestNoneGone, func(context.Context, *evsQueueLeftRepo) error { return nil })
			}

			says := func(repo string, why string) {
				state := &SidecarStorageState{Mode: string(StorageModeIsland)}
				if client.fillQueueStatus(state); state.MovingRepo != repo || state.MovingWait != why {
					t.Errorf("%s: the status says %q of %q, want %q of %q", c.name, state.MovingWait, state.MovingRepo, why, repo)
				}
			}
			taken, err := take()
			if _, statErr := os.Stat(partial); !os.IsNotExist(statErr) {
				t.Errorf("%s: the pack left half written: %v", c.name, statErr)
			}
			if !c.comes {
				if records, _, leftErr := queue.leftBehind([32]byte{3}); err != nil || !taken || leftErr != nil || len(records) != 1 {
					t.Errorf("%s: taken %t, %v, and %d pushes stay, %v", c.name, taken, err, len(records), leftErr)
				}
				says("", "")
				return
			}
			if err == nil || taken {
				t.Errorf("%s: the queue is taken %t, %v", c.name, taken, err)
			}
			says("notes", c.why)
			if records, _, err := queue.leftBehind([32]byte{3}); err != nil || len(records) != 0 {
				t.Errorf("%s: %d pushes stay for good, %v", c.name, len(records), err)
			}
			if taken, err := take(); err != nil || !taken {
				t.Fatalf("%s: the next pass has the queue taken %t, %v", c.name, taken, err)
			}
			says("", "")
			if _, exported := own.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != tip {
				t.Errorf("%s: main stands on the island at %+v, want %v", c.name, exported.Refs, tip)
			}
		}()
	}
}

// A mount its record names holds its commits though this start has not opened it, so its pushes wait for it. Without a
// record nothing holds them.
func TestEvsQueueOfALeftDeviceWaitsForAMountNotOpened(t *testing.T) {
	receiver := newEvsTestReceiver(t, newEvsTestPublisher(t))
	unopened, err := NewEvsMounts(receiver.publisher.writer.test.client, t.TempDir(), receiver.mount.git)
	if err != nil {
		t.Fatal(err)
	}
	for repoId, want := range map[Id]error{receiver.mount.RepoId: errEvsQueuePending, evsTestId("a repo never mounted"): errEvsQueueGitStays} {
		if err := unopened.carryGit(t.Context(), evsTestId("the island's repo"), []*evsQueueRecord{{RepoId: repoId}}); !errors.Is(err, want) {
			t.Errorf("the pushes of %s: %v, want %v", repoId, err, want)
		}
	}
}

// The system git, whose first command subcommand runs script in its place.
func evsTestGitFailingOnce(t *testing.T, subcommand string, script string) *EvsGitRunner {
	t.Helper()
	system := evsTestGitRunner(t)
	dir := t.TempDir()
	wrapper := filepath.Join(dir, "git")
	failed := filepath.Join(dir, "failed")
	text := "#!/bin/sh\nfor arg in \"$@\"; do\n\tif [ \"$arg\" = " + subcommand + " ] && [ ! -e '" + failed + "' ]; then\n\t\t: > '" + failed + "'\n\t\t" +
		script + "\n\tfi\ndone\nexec '" + system.Path() + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	runner, err := NewEvsGitRunner(t.Context(), wrapper, t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}
