//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// The branches a device whose store left brings onto its island where the import is cut: by a full disk, a stop, a
// power failure, a missing git-lfs object or a file the person wrote there. A push stays on the way, or is left over,
// and never counts as come when it did not.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device whose store left while a push of main waits, on its way onto the island of another test world.
type evsTestLeftPush struct {
	receiver *evsTestReceiver
	writer   *evsQueueTestWriter
	queue    *evsQueue
	tip      EvsGitOid
}

// That push, queued before the store left, its tip in the clone.
func newEvsTestLeftPush(t *testing.T, files map[string]string, own *evsTestPublisher) *evsTestLeftPush {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
		holderId: evsTestId("left holder"), genesis: [32]byte{1},
	}}
	writer.hold(t)
	writer.holder.goAway()
	dir := receiver.clone()
	tip := receiver.commit(dir, files)
	if output, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(output)
	}
	for path := range files {
		own.writer.server.know(path)
	}
	client := writer.test.client
	func() {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.localTier = &evsTestIslandMounts{EvsMounts: receiver.mounts, to: own.writer.repo}
	}()
	return &evsTestLeftPush{receiver: receiver, writer: writer, queue: client.writeQueue(), tip: tip}
}

// Notes what goes along, once it is all queued.
func (self *evsTestLeftPush) leave(t *testing.T) {
	t.Helper()
	if err := self.queue.noteLeft(self.writer.holder.genesis, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
}

// One pass, and how many pushes stay for good after it.
func (self *evsTestLeftPush) take(t *testing.T) (taken bool, stays int, err error) {
	t.Helper()
	taken, err = self.queue.takeLeft(t.Context(), [32]byte{3}, evsQueueTestNoneGone, func(context.Context, *evsQueueLeftRepo) error { return nil })
	records, _, leftErr := self.queue.leftBehind([32]byte{3}, true)
	if leftErr != nil {
		t.Fatal(leftErr)
	}
	return taken, len(records), err
}

// The repo the status names as one that waits, and why; "" for none.
func (self *evsTestLeftPush) says(t *testing.T, name string, repo string, why string) {
	t.Helper()
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	if self.writer.test.client.fillQueueStatus(state); state.MovingRepo != repo || state.MovingWait != why {
		t.Errorf("%s: the status says %q of %q, want %q of %q", name, state.MovingWait, state.MovingRepo, why, repo)
	}
}

// A branch whose import a full disk, an ended git command or a failure of git's own work cuts off is no branch the
// island refuses: its push stays on the way, the pack git left half written takes no room, and the next pass brings it.
// One whose history this device no longer holds whole stays, and no pass tries it again.
func TestEvsQueueOfALeftDeviceBringsABranchAnImportWasCutOffOf(t *testing.T) {
	for _, c := range []struct {
		name  string
		fails string
		// what the status says of the repo meanwhile
		why string
		// an object of the branch is gone from the mount
		damaged bool
	}{
		{name: "a full disk", fails: "echo 'fatal: write error: No space left on device' >&2; exit 128", why: StorageMovingDiskFull},
		{name: "an ended git command", fails: "kill -9 $$", why: StorageMovingAgain},
		{name: "an ended index-pack below git fetch", fails: "echo 'fatal: fetch-pack: invalid index-pack output' >&2; exit 128", why: StorageMovingAgain},
		{name: "a history with an object gone", damaged: true},
	} {
		func() {
			own, _ := newEvsTestImporter(t)
			island := own.mount.repo
			partial := filepath.Join(island.BareDir, "objects", "pack", "tmp_pack_cut")
			if c.fails != "" {
				island.git = evsTestGitFailingOnce(t, "fetch", "echo part > '"+partial+"'; "+c.fails)
			}
			left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
			left.leave(t)
			if c.damaged {
				bareDir := left.receiver.mount.BareDir
				blob := strings.TrimSpace(evsTestGit(t, bareDir, "rev-parse", "refs/heads/main:edit.txt"))
				if err := os.Remove(filepath.Join(bareDir, "objects", blob[:2], blob[2:])); err != nil {
					t.Fatal(err)
				}
				if taken, stays, err := left.take(t); err != nil || !taken || stays != 1 {
					t.Errorf("%s: taken %t, %v, and %d pushes stay", c.name, taken, err, stays)
				}
				left.says(t, c.name, "", "")
				return
			}

			if taken, stays, err := left.take(t); err == nil || taken || stays != 0 {
				t.Errorf("%s: the queue is taken %t, %v, and %d pushes stay for good", c.name, taken, err, stays)
			}
			left.says(t, c.name, "notes", c.why)
			if _, err := os.Stat(partial); !os.IsNotExist(err) {
				t.Errorf("%s: the pack left half written: %v", c.name, err)
			}
			if taken, _, err := left.take(t); err != nil || !taken {
				t.Fatalf("%s: the next pass has the queue taken %t, %v", c.name, taken, err)
			}
			left.says(t, c.name, "", "")
			if _, exported := own.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != left.tip {
				t.Errorf("%s: main stands on the island at %+v, want %v", c.name, exported.Refs, left.tip)
			}
		}()
	}
}

// A branch that takes longer to fetch than a pass waits comes beside the passes: each ends without an error, so the store
// join and the other repos go on, the status says that it moves, and the pass after its end has it on the island.
func TestEvsQueueOfALeftDeviceGoesOnWhileABranchComes(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	island := own.mount.repo
	gate := filepath.Join(t.TempDir(), "gate")
	if err := syscall.Mkfifo(gate, 0o600); err != nil {
		t.Fatal(err)
	}
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	island.git = evsTestGitOnClock(t, clock, "[ ! -e '"+gate+"' ] || { echo moved >&2; read line < '"+gate+"'; }")
	came := make(chan struct{})
	wake := sync.OnceFunc(func() { close(came) })
	own.writer.test.client.writeQueue().leftWake.Store(&wake)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.leave(t)
	wait := DefaultEvsSettings().GitLeftPassTimeout
	own.writer.test.client.settings.GitLeftPassTimeout = wait
	var fetch *evsLeftFetch
	for range 2 {
		waits, _ := clock.waitCount.Get()
		go func() {
			clock.awaitWaitDue(waits, clock.Now().Add(wait))
			clock.Advance(wait)
		}()
		if taken, stays, err := left.take(t); err != nil || taken || stays != 0 {
			t.Fatalf("with the branch coming the queue is taken %t, %v, and %d pushes stay for good", taken, err, stays)
		}
		left.says(t, "a branch that comes", "notes", StorageMovingNow)
		if island.left == nil || fetch != nil && island.left != fetch {
			t.Fatal("the next pass did not wait for the same fetch")
		}
		fetch = island.left
	}
	file, err := os.OpenFile(gate, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(gate); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	<-came
	if taken, _, err := left.take(t); err != nil || !taken {
		t.Fatalf("once the branch came the queue is taken %t, %v", taken, err)
	}
	left.says(t, "a branch that came", "", "")
	if _, exported := own.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != left.tip {
		t.Errorf("main stands on the island at %+v, want %v", exported.Refs, left.tip)
	}
	if refs, err := island.Git(t.Context(), "for-each-ref", evsLocalLeftRefPrefix); err != nil || len(refs) != 0 || island.left != nil {
		t.Errorf("the fetch left %q behind, %v", refs, err)
	}
}

// A branch whose files need a git-lfs object that neither this device nor the island holds stays, as no later pass
// would find it, and holds up nothing.
func TestEvsQueueOfALeftDeviceKeepsABranchWhoseLfsObjectIsNowhere(t *testing.T) {
	importing := newEvsTestLfsImport(t, 0)
	pointer, _ := evsTestLfsPointerOf(importing.content)
	left := newEvsTestLeftPush(t, map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer}, importing.publisher)
	left.leave(t)
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 1 {
		t.Errorf("taken %t, %v, and %d pushes stay", taken, err, stays)
	}
}

// The git-lfs objects that the checkout a mount names holds go over with its branch, since this device holds them. A
// broken copy is none, and one past the store's bound is never taken, so the branch stays.
func TestEvsQueueOfALeftDeviceBringsTheLfsObjectsOfItsCheckout(t *testing.T) {
	ofWorktree := func(checkout string) string {
		repository := filepath.Join(t.TempDir(), "repository")
		evsTestGit(t, filepath.Dir(repository), "init", "-q", repository)
		evsTestGit(t, repository, "-c", "user.name=a", "-c", "user.email=a@a.example", "commit", "-q", "--allow-empty", "-m", "first")
		evsTestGit(t, repository, "worktree", "add", "-q", "--detach", checkout)
		return filepath.Join(repository, ".git", "lfs")
	}
	byStorage := func(checkout string) string {
		evsTestGit(t, checkout, "init", "-q")
		storage := filepath.Join(t.TempDir(), "large files")
		evsTestGit(t, checkout, "config", "lfs.storage", storage)
		return storage
	}
	for _, c := range []struct {
		name     string
		content  string
		maxBytes int64
		stays    int
		// where git-lfs keeps the checkout's objects, its own folder where nil
		lfs func(checkout string) string
		// a word of the git command that the system ends throughout the first pass, "" for none
		ended string
	}{
		{name: "held", content: "a large object"},
		{name: "held by the repository the checkout is a worktree of", content: "a large object", lfs: ofWorktree},
		{name: "held by that repository, which git was cut off from naming", content: "a large object", lfs: ofWorktree, ended: "--git-common-dir"},
		{name: "held by that repository, with an empty lfs.storage", content: "a large object", lfs: func(checkout string) string {
			lfs := ofWorktree(checkout)
			evsTestGit(t, filepath.Dir(lfs), "config", "lfs.storage", "")
			return lfs
		}},
		{name: "held where lfs.storage says", content: "a large object", lfs: byStorage},
		{name: "held where lfs.storage says, which git was cut off from", content: "a large object", lfs: byStorage, ended: "lfs.storage"},
		{name: "held where an lfs.storage with a ~ says, which git-lfs takes for a name", content: "a large object", lfs: func(checkout string) string {
			evsTestGit(t, checkout, "init", "-q")
			evsTestGit(t, checkout, "config", "lfs.storage", "~/large files")
			return filepath.Join(checkout, ".git", "~", "large files")
		}},
		{name: "held where the person's own configuration says", content: "a large object", lfs: func(checkout string) string {
			evsTestGit(t, checkout, "init", "-q")
			home, storage := t.TempDir(), filepath.Join(t.TempDir(), "large files")
			evsTestGit(t, checkout, "config", "--file", filepath.Join(home, ".gitconfig"), "lfs.storage", storage)
			t.Setenv("HOME", home)
			return storage
		}},
		{name: "held where lfs.storage says, with a configuration of the person's that git does not read", content: "a large object", lfs: func(checkout string) string {
			storage, home := byStorage(checkout), t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[lfs\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", home)
			return storage
		}},
		{name: "a broken copy", content: "a large abject", stays: 1},
		{name: "past the store's bound", content: "a large object", maxBytes: 1, stays: 1},
	} {
		// no configuration of whoever runs the test
		t.Setenv("HOME", t.TempDir())
		importing := newEvsTestLfsImport(t, 0)
		pointer, oid := evsTestLfsPointerOf(importing.content)
		left := newEvsTestLeftPush(t, map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer}, importing.publisher)
		left.leave(t)
		if c.maxBytes != 0 {
			importing.publisher.writer.test.client.settings.LfsObjectMaxByteCount = c.maxBytes
		}
		checkout := t.TempDir()
		lfs := filepath.Join(checkout, ".git", "lfs")
		if c.lfs != nil {
			lfs = c.lfs(checkout)
		}
		folder := filepath.Join(lfs, "objects", oid.String()[0:2], oid.String()[2:4])
		if err := errors.Join(os.MkdirAll(folder, 0o700), os.WriteFile(filepath.Join(folder, oid.String()), []byte(c.content), 0o600)); err != nil {
			t.Fatal(err)
		}
		left.receiver.mount.Dir = checkout
		if c.ended != "" {
			// each time in the pass: it asks for what the import leaves in the folder too, and goes on where that is not told
			whole := importing.publisher.mount.repo.git
			importing.publisher.mount.repo.git = evsTestGitFailingOnce(t, c.ended, "rm \"${0%/*}/failed\"; kill -9 $$")
			if taken, stays, err := left.take(t); err == nil || taken || stays != 0 {
				t.Errorf("%s: the cut off pass has the queue taken %t, %v, and %d pushes stay for good", c.name, taken, err, stays)
			}
			importing.publisher.mount.repo.git = whole
		}
		if taken, stays, err := left.take(t); err != nil || !taken || stays != c.stays {
			t.Errorf("%s: taken %t, %v, and %d pushes stay", c.name, taken, err, stays)
		}
		newest, err := NewEvsLfsStore(importing.publisher.writer.repo).Newest(t.Context(), []EvsLfsOid{oid}, true)
		if err != nil || newest[0].Present() != (c.stays == 0) {
			t.Errorf("%s: the island's object is %+v, %v", c.name, newest, err)
		}
	}
}

// The mounts of a left device whose git cannot bring any branch over yet.
type evsTestWaitingMounts struct {
	*EvsMounts
}

// Every branch waits.
func (self *evsTestWaitingMounts) carryGit(ctx context.Context, islandRepoId Id, records []*evsQueueRecord) error {
	return errEvsQueuePending
}

// A repo whose branch cannot come over yet keeps its own files waiting with it, and no other repo's.
func TestEvsQueueOfALeftDeviceBringsOtherReposPastAWaitingBranch(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	change := writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	client, genesis := writer.test.client, writer.holder.genesis
	queue := client.writeQueue()
	mounts, err := NewEvsMounts(client, t.TempDir(), evsTestGitRunner(t))
	if err != nil {
		t.Fatal(err)
	}
	func() {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.localTier = &evsTestWaitingMounts{EvsMounts: mounts}
	}()
	if err := queue.noteLeft(genesis, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	// another repo's push, made before the change
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil || len(left.Repos) != 1 {
		t.Fatalf("the note is %+v, %v", left, err)
	}
	waitingId := evsTestId("a repo whose branch waits")
	left.Repos = slices.Insert(left.Repos, 0, &evsQueueLeftRepo{RepoId: waitingId, IslandRepoId: NewEvsRepoId()})
	if err := evsCacheWriteJson(store, evsQueueLeftName, left); err != nil {
		t.Fatal(err)
	}
	if err := queue.keep(&evsQueueRecord{
		Version: evsQueueRecordVersion, QueueId: NewId(), Seq: 1 << 20, Kind: EvsQueueKindGit, RepoId: waitingId,
		RefName: EvsMainRefName, Git: &evsQueueGit{}, Source: &evsCacheStoreRef{GenesisSha256: genesis}, State: EvsQueueWaiting,
	}); err != nil {
		t.Fatal(err)
	}
	own := StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: writer.server}, PeerAuthenticated: true}
	if err := client.SetStoreEndpoint(own); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		taken, err := queue.takeLeft(t.Context(), [32]byte{3}, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			if repo.RepoId != waitingId {
				// the world's one repo stands in for the island's
				repo.IslandRepoId = writer.world.repoId
			}
			return nil
		})
		if taken || !errors.Is(err, errEvsQueuePending) {
			t.Fatalf("with a branch waiting the queue is taken %t, %v", taken, err)
		}
		if entry := writer.entry(t, change); entry.State != EvsQueueCommitted {
			t.Fatalf("the other repo's change is %+v", entry)
		}
		state := &SidecarStorageState{Mode: string(StorageModeIsland)}
		if client.fillQueueStatus(state); state.MovingRepo != left.Repos[0].islandName() || state.MovingWait != StorageMovingAgain {
			t.Fatalf("the status says %q of %q, with the repo %s waiting", state.MovingWait, state.MovingRepo, waitingId)
		}
	}
	if left, err = evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName); err != nil || len(left.Repos) != 1 || left.Repos[0].RepoId != waitingId || left.Repos[0].GitDone {
		t.Errorf("the note keeps %+v, %v", left, err)
	}
}

// A device that the store took back and left again goes to another island, so no repo made on the one before counts as
// made there.
func TestEvsQueueOfADeviceLeftAgainMakesItsReposAnew(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	queue := writer.test.client.writeQueue()
	note := func() *evsQueueLeft {
		t.Helper()
		if err := queue.noteLeft(writer.holder.genesis, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
			t.Fatal(err)
		}
		store, err := queue.store()
		if err != nil {
			t.Fatal(err)
		}
		left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
		if err != nil || left == nil || len(left.Repos) != 1 {
			t.Fatalf("the note is %+v, %v", left, err)
		}
		return left
	}
	first := note()
	if again := note(); again.Repos[0].IslandRepoId != first.Repos[0].IslandRepoId {
		t.Error("a stop before the island stood has its repo take another id")
	}
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	first.Repos[0].Made, first.Repos[0].GitDone = true, true
	if err := evsCacheWriteJson(store, evsQueueLeftName, first); err != nil {
		t.Fatal(err)
	}
	second := note().Repos[0]
	if second.Made || second.GitDone || second.IslandRepoId == first.Repos[0].IslandRepoId {
		t.Errorf("the second island's repo is noted as %+v", second)
	}
	// a stop cuts its making off, once the island may hold it
	cut := errors.New("cut off")
	if taken, err := queue.takeLeft(t.Context(), [32]byte{3}, evsQueueTestNoneGone, func(context.Context, *evsQueueLeftRepo) error { return cut }); taken || !errors.Is(err, cut) {
		t.Fatalf("the queue is taken %t, %v", taken, err)
	}
	if third := note().Repos[0]; third.Begun || third.IslandRepoId == second.IslandRepoId {
		t.Errorf("the third island's repo is noted as %+v, the second's was %+v", third, second)
	}
}

// A branch renamed below its old name, as work to work/a, leaves a deletion of the old one that waits too. The branch that
// git answers for the old name is the new one's, so the old one has nothing to bring.
func TestEvsQueueOfALeftDeviceBringsABranchRenamedBelowItsOldName(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	dir := left.receiver.clone()
	tip := left.receiver.commit(dir, map[string]string{"edit.txt": "on work"})
	for _, name := range []string{"work", "work/a"} {
		left.writer.world.otherRef([]byte(name))
	}
	for _, refspec := range []string{"HEAD:refs/heads/work", ":refs/heads/work", "HEAD:refs/heads/work/a"} {
		if output, ok := left.receiver.push(dir, "origin", refspec); !ok {
			t.Fatal(output)
		}
	}
	left.leave(t)
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 0 {
		t.Errorf("taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	if _, exported := own.export("work/a"); len(exported.Refs) != 1 || exported.Refs[0].Tip != tip {
		t.Errorf("work/a stands on the island at %+v, want %v", exported.Refs, tip)
	}
}

// A power failure takes back what git wrote of a ref and nothing of the queue's record. The branch goes by its last push
// then, gone or behind as it may be, and no push counts as come that did not.
func TestEvsQueueOfALeftDeviceBringsAPushWhoseRefAPowerFailureTookBack(t *testing.T) {
	for name, takeBack := range map[string]func(bareDir string, first EvsGitOid) error{
		"an emptied ref": func(bareDir string, _ EvsGitOid) error {
			return os.WriteFile(filepath.Join(bareDir, "refs", "heads", "main"), nil, 0o600)
		},
		"a ref as it stood before": func(bareDir string, first EvsGitOid) error {
			return os.WriteFile(filepath.Join(bareDir, "refs", "heads", "main"), []byte(first.String()+"\n"), 0o600)
		},
	} {
		own, _ := newEvsTestImporter(t)
		left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
		dir := left.receiver.clone()
		tip := left.receiver.commit(dir, map[string]string{"edit.txt": "a second push"})
		if output, ok := left.receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(output)
		}
		left.leave(t)
		if err := takeBack(left.receiver.mount.BareDir, left.tip); err != nil {
			t.Fatal(err)
		}
		if taken, stays, err := left.take(t); err != nil || !taken || stays != 0 {
			t.Errorf("%s: taken %t, %v, and %d pushes stay", name, taken, err, stays)
		}
		if _, exported := own.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != tip {
			t.Errorf("%s: main stands on the island at %+v, want %v", name, exported.Refs, tip)
		}
	}
}

// The same where the last push amended the branch, took a commit off it or deleted it: the ref a power failure took back is
// what that push found, and neither work of the branch's own nor a branch to bring.
func TestEvsQueueOfALeftDeviceBringsABranchAsItsLastPushLeftIt(t *testing.T) {
	for name, last := range map[string]func(left *evsTestLeftPush, dir string) (refspec string, tip *EvsGitOid){
		"a commit amended": func(left *evsTestLeftPush, dir string) (string, *EvsGitOid) {
			evsTestGit(t, dir, "reset", "-q", "--soft", "HEAD~1")
			tip := left.receiver.commit(dir, map[string]string{"edit.txt": "amended"})
			return "+HEAD:refs/heads/topic", &tip
		},
		"a commit taken off": func(left *evsTestLeftPush, _ string) (string, *EvsGitOid) {
			return "+HEAD~1:refs/heads/topic", &left.tip
		},
		"the branch deleted": func(*evsTestLeftPush, string) (string, *EvsGitOid) { return ":refs/heads/topic", nil },
	} {
		own, _ := newEvsTestImporter(t)
		left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
		left.writer.world.otherRef([]byte("topic"))
		dir := left.receiver.clone()
		before := left.receiver.commit(dir, map[string]string{"edit.txt": "on topic"})
		if output, ok := left.receiver.push(dir, "origin", "HEAD:refs/heads/topic"); !ok {
			t.Fatal(output)
		}
		refspec, tip := last(left, dir)
		if output, ok := left.receiver.push(dir, "origin", refspec); !ok {
			t.Fatalf("%s: %s", name, output)
		}
		left.leave(t)
		if err := os.WriteFile(filepath.Join(left.receiver.mount.BareDir, "refs", "heads", "topic"), []byte(before.String()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if taken, stays, err := left.take(t); err != nil || !taken || stays != 0 {
			t.Errorf("%s: taken %t, %v, and %d pushes stay", name, taken, err, stays)
		}
		_, exported := own.export("topic")
		stands := (*EvsGitOid)(nil)
		if 0 < len(exported.Refs) {
			stands = &exported.Refs[0].Tip
		}
		if !evsOidEqual(stands, tip) {
			t.Errorf("%s: topic stands on the island at %q, want %q", name, evsOidText(stands), evsOidText(tip))
		}
	}
}

// An import that a stop cut off goes on after a power failure took the branch's ref back, and once the ref stands again: the
// commit is the same, whatever it is fetched by.
func TestEvsQueueOfALeftDeviceGoesOnWithAnImportByAnotherNameOfItsCommit(t *testing.T) {
	for _, taken := range []string{"while the import is cut off", "before the import begins"} {
		own, _ := newEvsTestImporter(t)
		// a push for each commit
		own.writer.test.client.settings.ImportCommitEstimate = int64(DefaultEvsFormatSettings().PartMaxByteCount)
		left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
		dir := left.receiver.clone()
		tip := left.receiver.commit(dir, map[string]string{"edit.txt": "a second push"})
		if output, ok := left.receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(output)
		}
		left.leave(t)
		refFile := filepath.Join(left.receiver.mount.BareDir, "refs", "heads", "main")
		contents := [][]byte{[]byte(tip.String() + "\n"), nil}
		if taken == "before the import begins" {
			slices.Reverse(contents)
		}
		if err := os.WriteFile(refFile, contents[0], 0o600); err != nil {
			t.Fatal(err)
		}
		resume := evsTestStopImportAfter(t, 1)
		if done, stays, err := left.take(t); err == nil || done || stays != 0 {
			t.Fatalf("%s: the cut off pass has the queue taken %t, %v, and %d pushes stay", taken, done, err, stays)
		}
		resume()
		if err := os.WriteFile(refFile, contents[1], 0o600); err != nil {
			t.Fatal(err)
		}
		if done, stays, err := left.take(t); err != nil || !done || stays != 0 {
			t.Errorf("%s: taken %t, %v, and %d pushes stay", taken, done, err, stays)
		}
		if _, exported := own.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != tip {
			t.Errorf("%s: main stands on the island at %+v, want %v", taken, exported.Refs, tip)
		}
		status, err := own.writer.test.client.localTier.(*EvsMounts).ImportStatus(t.Context(), own.writer.world.repoId)
		if err != nil || len(status.Unfinished) != 0 {
			t.Errorf("%s: the island's imports are %+v, %v", taken, status, err)
		}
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

// A replay whose pack git could not finish leaves nothing of it, so a full disk is not filled again at every try. The
// mount's folder has a name that a file pattern would read as its own.
func TestEvsReplayLeavesNoHalfWrittenPack(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	mount := publisher.mount.repo
	bareDir := filepath.Join(t.TempDir(), "work [old]", "repo.git")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o700); err != nil {
		t.Fatal(err)
	}
	evsTestGit(t, filepath.Dir(bareDir), "init", "-q", "--bare", bareDir)
	mount.BareDir = bareDir
	store, err := newEvsLocalReplayStore(t.Context(), mount, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// a pack of one object that ends before it
	if err := store.indexPack(t.Context(), bytes.NewReader([]byte("PACK\x00\x00\x00\x02\x00\x00\x00\x01"))); !errors.Is(err, ErrEvsGitFailed) {
		t.Fatalf("a pack cut short: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(bareDir, "objects", "pack"))
	if err != nil || len(entries) != 0 {
		t.Errorf("git's pack folder holds %v, %v", entries, err)
	}
}

// A person who writes a file into the island's repo while its branch waits makes main keep files, which no push of a
// branch follows: the branch stays, and holds up nothing.
func TestEvsQueueOfALeftDeviceKeepsABranchWhoseRefKeepsFiles(t *testing.T) {
	own, sync := newEvsTestImporter(t)
	own.mainKeepsFiles(sync)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.leave(t)
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 1 {
		t.Errorf("taken %t, %v, and %d pushes stay", taken, err, stays)
	}
}

// Somebody wrote a file into the empty main, as sync replayed it.
func (self *evsTestPublisher) mainKeepsFiles(sync *evsTestSync) {
	refId := self.ref("main").refId
	files := evsGitRefStateOf(&EvsGitRef{Mode: protocol.EvsRefMode_EVS_REF_FILE, Chain: EvsChainStart(self.writer.world.repoId, refId)})
	sync.stateLock.Lock()
	defer sync.stateLock.Unlock()
	sync.refStates[refId] = files
}

// The same where the import had begun, and a stop came before its first push.
func TestEvsQueueOfALeftDeviceKeepsABranchWhoseRefCameToKeepFiles(t *testing.T) {
	own, sync := newEvsTestImporter(t)
	// the listing of the first push's commits: the one of the source's trees runs before the import begins
	own.mount.repo.git = evsTestGitFailingOnce(t, "--first-parent", "kill -9 $$")
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.leave(t)
	if taken, stays, err := left.take(t); err == nil || taken || stays != 0 {
		t.Fatalf("the cut off pass has the queue taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	status, err := own.writer.test.client.localTier.(*EvsMounts).ImportStatus(t.Context(), own.writer.world.repoId)
	if err != nil || len(status.Unfinished) != 1 || status.Unfinished[0].Reached != nil {
		t.Fatalf("the island's imports are %+v, %v", status, err)
	}
	own.mainKeepsFiles(sync)
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 1 {
		t.Errorf("taken %t, %v, and %d pushes stay", taken, err, stays)
	}
}

// What a failed command left of a pack while another wrote one goes once that one ends, however it ends: the fetch of a
// store left may write for days, and each try beside it takes room on a full disk.
func TestEvsHalfWrittenPackGoesAfterTheWriterBesideIt(t *testing.T) {
	mount := newEvsTestReceiver(t, newEvsTestPublisher(t)).mount
	partial := filepath.Join(mount.BareDir, "objects", "pack", "tmp_pack_cut")
	if err := mount.writePack(func() error {
		if err := mount.writePack(func() error {
			return errors.Join(os.WriteFile(partial, []byte("part"), 0o600), ErrEvsGitFailed)
		}); !errors.Is(err, ErrEvsGitFailed) {
			t.Fatalf("the command that failed: %v", err)
		}
		_, err := os.Stat(partial)
		return err
	}); err != nil {
		t.Fatalf("the pack went while another was being written: %v", err)
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Errorf("the pack left half written: %v", err)
	}
}

// What git had written of a pack as a stop cut it off goes at the mount's next start, and no whole pack does.
func TestEvsMountStartRemovesHalfWrittenPacks(t *testing.T) {
	mount := newEvsTestReceiver(t, newEvsTestPublisher(t)).mount
	folder := filepath.Join(mount.BareDir, "objects", "pack")
	whole := []string{"pack-12.idx", "pack-12.keep", "pack-12.pack"}
	for _, name := range slices.Concat(whole, []string{"tmp_pack_cut", "tmp_idx_cut", ".tmp-7-pack-34.pack"}) {
		if err := os.WriteFile(filepath.Join(folder, name), []byte("part"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := mount.sync.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, whole) {
		t.Errorf("the pack folder holds %v", names)
	}
}

// What git writes into a mount is on the disk once it answers, its objects and its refs, in a mount that an older build made
// too: what the queue says of a push waiting for the holder holds after a power failure. A git before 2.36 leaves that to
// the system (DESIGN 11.11).
func TestEvsMountHasGitSyncWhatItWrites(t *testing.T) {
	mount := newEvsTestReceiver(t, newEvsTestPublisher(t)).mount
	if version := mount.git.Version(); slices.Compare(version[:], []int{2, 36}) < 0 {
		t.Skipf("git %v has no core.fsync", version)
	}
	flushes := func(input string, args ...string) (string, int) {
		trace := filepath.Join(t.TempDir(), "trace.json")
		out, err := mount.git.RunWith(t.Context(), &EvsGitRunArgs{Dir: mount.BareDir, Input: strings.NewReader(input), Env: []string{"GIT_TRACE2_EVENT=" + trace}, Args: args})
		if err != nil {
			t.Fatal(err)
		}
		lines, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out)), strings.Count(string(lines), `"category":"fsync","name":"hardware-flush"`)
	}
	for _, build := range []string{"this", "an older"} {
		if build == "an older" {
			for _, key := range []string{"core.fsync", "core.fsyncMethod"} {
				evsTestGit(t, mount.BareDir, "config", "--unset", key)
			}
			if err := mount.sync.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		oid, objects := flushes("written by a mount of "+build+" build", "hash-object", "-w", "--stdin")
		_, refs := flushes("", "update-ref", evsLocalDaemonRefPrefix+"/synced", oid)
		if objects == 0 || refs == 0 {
			t.Errorf("in a mount of %s build git synced %d objects and %d refs", build, objects, refs)
		}
	}
}

// A git that a stop cut off as it wrote a mount's settings leaves its lock of them behind. The next start still writes
// them, and so does the next Add of a repo whose first one never came to its mount.
func TestEvsMountSettingsOutliveACutOffGit(t *testing.T) {
	receiver := newEvsTestReceiver(t, newEvsTestPublisher(t))
	cut := func(bareDir string) {
		for _, name := range []string{"config.lock", "HEAD.lock"} {
			if err := os.WriteFile(filepath.Join(bareDir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	synced := func(name string, bareDir string) {
		if got := strings.TrimSpace(evsTestGit(t, bareDir, "config", "--get", "core.fsync")); got != "objects,reference" {
			t.Errorf("%s: git syncs %q", name, got)
		}
	}
	mount := receiver.mount
	evsTestGit(t, mount.BareDir, "config", "--unset", "core.fsync")
	cut(mount.BareDir)
	if err := mount.sync.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	synced("a start", mount.BareDir)

	for _, at := range []string{"git init", "git config"} {
		repoId := evsTestId("a repo whose first mount was cut off at " + at)
		unmounted, err := receiver.mounts.localRepo(repoId, &evsMountRecord{})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(unmounted.BareDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if at == "git config" {
			evsTestGit(t, unmounted.BareDir, "init", "-q", "--bare")
		}
		cut(unmounted.BareDir)
		added, err := receiver.mounts.Add(t.Context(), repoId, &EvsMountArgs{})
		if err != nil {
			t.Errorf("after a stop at %s the mount is not added: %v", at, err)
			continue
		}
		synced("an Add after a stop at "+at, added.BareDir)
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

// A git push stays, for the island's branch of its name went another way. A second store takes the device and leaves it too,
// with nothing made for it: the island the device goes to now holds no such branch, so the push goes onto it whole. It was
// asked for nowhere again, and the branch stayed in the list of what is left over.
func TestEvsQueueOfALeftDeviceBringsAPushThatStayedOntoTheNextIsland(t *testing.T) {
	first, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, first)
	client := left.writer.test.client
	// what the device's git mounts carry the branches to
	goesTo := func(own *evsTestPublisher) *evsTestIslandMounts {
		island := &evsTestIslandMounts{EvsMounts: left.receiver.mounts}
		if own != nil {
			island.to = own.writer.repo
		}
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.localTier = island
		return island
	}
	refuses := goesTo(nil)
	left.leave(t)
	for range 2 {
		if taken, stays, err := left.take(t); err != nil || !taken || stays != 1 {
			t.Fatalf("taken %t, %v, and %d pushes stay", taken, err, stays)
		}
	}
	if refuses.asked != 1 {
		t.Errorf("the island was asked for the branch %d times", refuses.asked)
	}

	next, _ := newEvsTestImporter(t)
	next.writer.server.know("edit.txt")
	takes := goesTo(next)
	for range 2 {
		// again after a stop
		if err := left.queue.noteLeft([32]byte{5}, func(Id) (string, evsQueueLeftFate) { return "", evsQueueLeftStays }); err != nil {
			t.Fatal(err)
		}
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	if client.fillQueueStatus(state); state.Queued != 1 || state.Left != 0 {
		t.Errorf("once the second store left %d pushes are on their way and %d stay", state.Queued, state.Left)
	}
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 0 || takes.asked != 1 {
		t.Fatalf("on the next island, asked %d times: taken %t, %v, and %d pushes stay", takes.asked, taken, err, stays)
	}
	if _, exported := next.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != left.tip {
		t.Errorf("the branch stands on the next island at %+v, want %v", exported.Refs, left.tip)
	}
}
