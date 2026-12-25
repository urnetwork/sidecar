//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A mount's bare repository deleted while the daemon runs, and `ur git` making one with no hooks in its place: the next
// replay, push or git session makes it again and fills it, no signer is alarmed for what it lacked, a pushed commit
// that was only in it ends as lost, and nothing is deleted on evs that nobody deleted.

package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The two ways the bare repository goes while the daemon runs.
var evsTestStoreLosses = []string{"deleted", "made again by git"}

// Deletes the mount's bare repository as how says.
func evsTestLoseStore(t *testing.T, mount *EvsLocalRepo, how string) {
	t.Helper()
	if err := os.RemoveAll(mount.BareDir); err != nil {
		t.Fatal(err)
	}
	if how == "made again by git" {
		evsTestGit(t, filepath.Dir(mount.BareDir), "init", "--quiet", "--bare", mount.BareDir)
	}
}

// Fails unless the mount's bare repository stands with its hooks and is whole.
func evsTestStoreStands(t *testing.T, mount *EvsLocalRepo) {
	t.Helper()
	if stands, err := mount.holdsMount(); err != nil || !stands || !mount.holdsHooks() {
		t.Fatalf("the bare repository stands %t, %v", stands, err)
	}
	// one whose main nobody has pushed is whole, and git says beside it that HEAD names no commit yet
	fsck := slices.DeleteFunc(evsTestFsck(t, mount.BareDir), func(line string) bool { return line == "notice: HEAD points to an unborn branch (main)" })
	if strings.Join(fsck, "") != "" {
		t.Fatalf("git fsck %v", fsck)
	}
}

// Another device's next version, whose parent only the lost repository held: replayed from the first version, with no
// alarm and no stop.
func TestEvsStoreLostWhileTheDaemonRunsBlamesNoSigner(t *testing.T) {
	for _, how := range evsTestStoreLosses {
		publisher := newEvsTestPublisher(t)
		c1 := publisher.commit(map[string]string{"a.txt": "one\n"})
		if _, err := publisher.publish("main", &c1); err != nil {
			t.Fatal(err)
		}
		device := newEvsTestDevice(t, publisher, "device b")
		device.replay("main")
		evsTestLoseStore(t, device.mount, how)
		c2 := publisher.commit(map[string]string{"a.txt": "two\n"}, c1)
		if _, err := publisher.publish("main", &c2); err != nil {
			t.Fatal(err)
		}
		device.replay("main")
		if ref := device.ref("main"); ref.Version != 2 || ref.StuckAt != 0 || !evsOidEqual(ref.Tip, &c2) {
			t.Fatalf("%s: the record %+v", how, ref)
		}
		if local := device.local("refs/heads/main"); !evsOidEqual(local, &c2) {
			t.Fatalf("%s: main is %v", how, local)
		}
		if alarms := device.alarms(); len(alarms) != 0 {
			t.Fatalf("%s: alarms %v", how, alarms)
		}
		evsTestStoreStands(t, device.mount)
	}
}

// The same with the repository going between the replay's look and its first check: the replay fails, the signer is not
// refused, and the next replay is whole.
func TestEvsStoreLostUnderAReplayBlamesNoSigner(t *testing.T) {
	for _, how := range evsTestStoreLosses {
		publisher := newEvsTestPublisher(t)
		c1 := publisher.commit(map[string]string{"a.txt": "one\n"})
		if _, err := publisher.publish("main", &c1); err != nil {
			t.Fatal(err)
		}
		hold := &evsTestHold{handler: publisher.writer.world}
		device := newEvsTestDeviceThrough(t, publisher, "device b", hold)
		device.replay("main")
		c2 := publisher.commit(map[string]string{"a.txt": "two\n"}, c1)
		if _, err := publisher.publish("main", &c2); err != nil {
			t.Fatal(err)
		}
		held := hold.arm(evsTestIsLog, false)
		t.Cleanup(held.let)
		mainId := publisher.ref("main").refId
		replays := make(chan error, 1)
		go func() { replays <- device.engine.Replay(context.Background(), mainId) }()
		<-held.held
		evsTestLoseStore(t, device.mount, how)
		held.let()
		if err := <-replays; err == nil {
			t.Fatalf("%s: a replay into a lost repository succeeded", how)
		}
		if alarms := device.alarms(); len(alarms) != 0 {
			t.Fatalf("%s: alarms %v", how, alarms)
		}
		device.replay("main")
		if ref := device.ref("main"); ref.Version != 2 || ref.StuckAt != 0 || !evsOidEqual(ref.Tip, &c2) {
			t.Fatalf("%s: the record %+v", how, ref)
		}
		evsTestStoreStands(t, device.mount)
	}
}

// Hooks deleted beside a repository that stands are written again, and what was applied stays.
func TestEvsHooksLostAloneAreWrittenAgain(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	if err := os.RemoveAll(device.mount.HooksDir); err != nil {
		t.Fatal(err)
	}
	if err := device.engine.stand(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !device.mount.holdsHooks() || device.ref("main").Version != 1 {
		t.Fatalf("hooks %t, main at %d", device.mount.holdsHooks(), device.ref("main").Version)
	}
}

// Over the http front a clone's fetch finds the history back, and its push goes through the hooks to evs: never an ok
// for a commit nobody published.
func TestEvsStoreLostBeforeAnHttpPush(t *testing.T) {
	for _, how := range evsTestStoreLosses {
		publisher := newEvsTestPublisher(t)
		receiver := newEvsTestReceiver(t, publisher)
		listener, err := DaemonLocalListen(&DaemonLocalListenArgs{Service: DaemonLocalGitHttp, Listen: []string{"127.0.0.1"}})
		if err != nil {
			t.Fatal(err)
		}
		evsTestHttpFront(t, receiver, listener)
		url := "http://127.0.0.1:" + strconv.Itoa(listener.Port()) + "/" + evsUrlId(receiver.mount.RepoId) + ".git"
		dir := filepath.Join(t.TempDir(), "clone")
		if out, ok := evsTestGitWith(t, nil, "-c", evsTestBasicHeader(receiver), "clone", "-q", url, dir); !ok {
			t.Fatalf("the clone: %s", out)
		}
		for _, setting := range [][]string{{"user.name", "agent one"}, {"user.email", publisher.email}, {"http.extraHeader", strings.TrimPrefix(evsTestBasicHeader(receiver), "http.extraHeader=")}} {
			evsTestGit(t, dir, "config", setting[0], setting[1])
		}
		c1 := receiver.commit(dir, map[string]string{"a.txt": "one\n"})
		if out, ok := evsTestGitWith(t, nil, "-C", dir, "push", "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the first push: %s", out)
		}
		evsTestLoseStore(t, receiver.mount, how)
		if out, ok := evsTestGitWith(t, nil, "-C", dir, "fetch", "--prune", "origin"); !ok {
			t.Fatalf("%s: the fetch: %s", how, out)
		}
		if tracked := strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "refs/remotes/origin/main")); tracked != c1.String() {
			t.Fatalf("%s: the fetch left origin/main at %s", how, tracked)
		}
		evsTestLoseStore(t, receiver.mount, how)
		c2 := receiver.commit(dir, map[string]string{"a.txt": "two\n"})
		if out, ok := evsTestGitWith(t, nil, "-C", dir, "push", "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("%s: the push: %s", how, out)
		}
		if version := receiver.headVersion("main"); version != 2 {
			t.Fatalf("%s: a push answered ok left evs's head at %d", how, version)
		}
		if local := receiver.local("refs/heads/main"); !evsOidEqual(local, &c2) {
			t.Fatalf("%s: main is %v", how, local)
		}
		evsTestStoreStands(t, receiver.mount)
	}
}

// An owned branch whose first version evs holds, and a clone with a commit on top of it.
func newEvsTestOwnedBranch(t *testing.T) (receiver *evsTestReceiver, owned string, dir string, first EvsGitOid) {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	receiver = newEvsTestReceiver(t, publisher)
	owned = string(EvsOwnedRefName(publisher.writer.test.client.args.Identity().SidecarId, "work"))
	dir = receiver.clone()
	first = receiver.commit(dir, map[string]string{"a.txt": "one\n"})
	if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+owned); !ok {
		t.Fatalf("the first push: %s", out)
	}
	receiver.publishQueued(owned)
	if version := receiver.headVersion(owned); version != 1 {
		t.Fatalf("the branch's first version is %d", version)
	}
	return receiver, owned, dir, first
}

// One round of the queue for the ref of name.
func (self *evsTestReceiver) publishQueued(name string) {
	self.t.Helper()
	if err := self.mount.receiver.publishQueued(context.Background(), self.publisher.ref(name).refId); err != nil {
		self.t.Fatal(err)
	}
}

// With the storage on evs itself, a push that waited on an own branch went with the repository: the branch is not
// deleted, `ur status` says what happened, nothing is tried for ever, and the same push again lands. The branch's
// history comes back in more than one batch.
func TestEvsStoreLostWithAWaitingPushToAnOwnBranch(t *testing.T) {
	for _, how := range evsTestStoreLosses {
		receiver, owned, dir, _ := newEvsTestOwnedBranch(t)
		receiver.mounts.client.settings.ReplayBatchVersionCount = 2
		var published EvsGitOid
		for i := range 4 {
			published = receiver.commit(dir, map[string]string{"a.txt": "more " + strconv.Itoa(i) + "\n"})
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+owned); !ok {
				t.Fatalf("push %d: %s", i, out)
			}
			receiver.publishQueued(owned)
		}
		waiting := receiver.commit(dir, map[string]string{"a.txt": "waiting\n"})
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+owned); !ok {
			t.Fatalf("the waiting push: %s", out)
		}
		posted := receiver.publisher.posted()
		evsTestLoseStore(t, receiver.mount, how)
		for range 3 {
			receiver.publishQueued(owned)
		}
		if version := receiver.headVersion(owned); version != 5 || receiver.publisher.posted() != posted {
			t.Fatalf("%s: evs's head is at %d, %d statements after", how, version, receiver.publisher.posted()-posted)
		}
		if local := receiver.local("refs/heads/" + owned); !evsOidEqual(local, &published) {
			t.Fatalf("%s: the branch is %v", how, local)
		}
		statuses, err := receiver.mount.receiver.JournalStatus()
		if err != nil || len(statuses) != 1 || statuses[0].HoldCode != evsLocalLostHoldCode || statuses[0].Queued != 0 {
			t.Fatalf("%s: the journal %+v, %v", how, statuses, err)
		}
		evsTestStoreStands(t, receiver.mount)
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+owned); !ok {
			t.Fatalf("%s: the push again: %s", how, out)
		}
		receiver.publishQueued(owned)
		record, err := receiver.mount.sync.GitRef(t.Context(), receiver.publisher.ref(owned).refId)
		if err != nil || record.Version != 6 || !evsOidEqual(record.Tip, &waiting) {
			t.Fatalf("%s: after the push again %+v, %v", how, record, err)
		}
		if statuses, _ := receiver.mount.receiver.JournalStatus(); len(statuses) != 0 {
			t.Fatalf("%s: the journal %+v", how, statuses)
		}
	}
}

// `ur evs retry` takes the word of a lost push away.
func TestEvsStoreLostPushIsAcknowledged(t *testing.T) {
	receiver, owned, dir, first := newEvsTestOwnedBranch(t)
	receiver.commit(dir, map[string]string{"a.txt": "waiting\n"})
	if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+owned); !ok {
		t.Fatalf("the waiting push: %s", out)
	}
	evsTestLoseStore(t, receiver.mount, "deleted")
	receiver.publishQueued(owned)
	if released, err := receiver.mount.receiver.Retry(t.Context(), []byte(owned)); err != nil || len(released) != 1 {
		t.Fatalf("released %q, %v", released, err)
	}
	receiver.publishQueued(owned)
	if statuses, _ := receiver.mount.receiver.JournalStatus(); len(statuses) != 0 {
		t.Fatalf("the journal %+v", statuses)
	}
	if local := receiver.local("refs/heads/" + owned); receiver.headVersion(owned) != 1 || !evsOidEqual(local, &first) {
		t.Fatalf("evs's head %d, the branch %v", receiver.headVersion(owned), local)
	}
}

// What needs no lost commit still goes: a deletion somebody asked for, and a branch at a commit another ref brings back.
func TestEvsStoreLostKeepsWhatNeedsNoLostCommit(t *testing.T) {
	receiver, owned, dir, first := newEvsTestOwnedBranch(t)
	if out, ok := receiver.push(dir, "origin", first.String()+":refs/heads/main"); !ok {
		t.Fatalf("main: %s", out)
	}
	if out, ok := receiver.push(dir, "origin", ":refs/heads/"+owned); !ok {
		t.Fatalf("the deletion: %s", out)
	}
	other := string(EvsOwnedRefName(receiver.mounts.client.args.Identity().SidecarId, "other"))
	receiver.publisher.ref(other)
	if out, ok := receiver.push(dir, "origin", first.String()+":refs/heads/"+other); !ok {
		t.Fatalf("the branch at a published commit: %s", out)
	}
	evsTestLoseStore(t, receiver.mount, "deleted")
	receiver.publishQueued(other)
	receiver.publishQueued(owned)
	for name, want := range map[string]*EvsGitOid{owned: nil, other: &first} {
		record, err := receiver.mount.sync.GitRef(t.Context(), receiver.publisher.ref(name).refId)
		if err != nil || record.Version == 0 || !evsOidEqual(record.Tip, want) || record.Deleted != (want == nil) {
			t.Fatalf("%s on evs %+v, %v", name, record, err)
		}
		if local := receiver.local("refs/heads/" + name); !evsOidEqual(local, want) {
			t.Fatalf("%s is %v", name, local)
		}
	}
	if statuses, _ := receiver.mount.receiver.JournalStatus(); len(statuses) != 0 {
		t.Fatalf("the journal %+v", statuses)
	}
}

// A local ref that is only missing asks for no deletion.
func TestEvsMissingLocalRefDeletesNothing(t *testing.T) {
	receiver, owned, _, _ := newEvsTestOwnedBranch(t)
	evsTestGit(t, receiver.mount.BareDir, "update-ref", "-d", "refs/heads/"+owned)
	posted := receiver.publisher.posted()
	receiver.publishQueued(owned)
	if receiver.headVersion(owned) != 1 || receiver.publisher.posted() != posted {
		t.Fatalf("evs's head %d after a missing local ref", receiver.headVersion(owned))
	}
}

// Where another device holds the storage, the waiting push ends refused for its content, at the daemon's next round or
// after a restart, the file behind it goes on, and the same push again lands.
func TestEvsStoreLostPushDoesNotBlockTheHoldersQueue(t *testing.T) {
	for _, how := range append([]string{"deleted, then a restart"}, evsTestStoreLosses...) {
		publisher := newEvsTestPublisher(t)
		receiver := newEvsTestReceiver(t, publisher)
		writer := evsGitQueueWriter(t, publisher)
		dir := receiver.clone()
		base := receiver.commit(dir, map[string]string{"edit.txt": "base"})
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(out)
		}
		writer.holder.goAway()
		waiting := receiver.commit(dir, map[string]string{"edit.txt": "waiting"})
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(out)
		}
		file, err := evsGitQueueFile(t, writer)
		if err != nil || file.Queued == nil {
			t.Fatalf("FILE: %+v, %v", file, err)
		}
		changes, err := writer.test.client.QueueWaiting(false)
		if err != nil || len(changes) != 2 {
			t.Fatalf("waiting: %+v, %v", changes, err)
		}
		evsTestLoseStore(t, receiver.mount, how)
		if how == "deleted, then a restart" {
			receiver.mount = evsRestartGitQueue(t, writer, receiver)
		}
		// with the holder away nothing is judged: its history could still bring the commit back
		if err := writer.test.client.DeliverQueue(t.Context()); err == nil || writer.test.client.QueueCount() != 2 {
			t.Fatalf("%s: with the holder away %d wait, %v", how, writer.test.client.QueueCount(), err)
		}
		writer.holder.comeBack()
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		if entry := writer.entry(t, changes[0].QueueId); entry.State != EvsQueueRefused || entry.Code != EvsQueueCodeContent {
			t.Fatalf("%s: the lost push %+v", how, entry)
		}
		writer.requireCommitted(t, file.Queued.QueueId)
		if writer.test.client.QueueCount() != 0 || receiver.headVersion("main") != 1 {
			t.Fatalf("%s: %d wait, main at %d", how, writer.test.client.QueueCount(), receiver.headVersion("main"))
		}
		if local := receiver.local("refs/heads/main"); !evsOidEqual(local, &base) {
			t.Fatalf("%s: main is %v", how, local)
		}
		evsTestStoreStands(t, receiver.mount)
		if how == "deleted, then a restart" {
			continue
		}
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("%s: the push again: %s", how, out)
		}
		if local := receiver.local("refs/heads/main"); receiver.headVersion("main") != 2 || !evsOidEqual(local, &waiting) {
			t.Fatalf("%s: main at %d is %v", how, receiver.headVersion("main"), local)
		}
	}
}

// A force push back to a published commit, waiting behind a push whose commit went with the store: its base is gone, so it
// moves nothing and ends as a push that the tip refused, and what waits behind it goes on. Pushed again it stands.
func TestEvsStoreLostUnderAWaitingForcePushDoesNotBlockTheHoldersQueue(t *testing.T) {
	for _, how := range evsTestStoreLosses {
		publisher := newEvsTestPublisher(t)
		receiver := newEvsTestReceiver(t, publisher)
		writer := evsGitQueueWriter(t, publisher)
		dir := receiver.clone()
		published := []EvsGitOid{}
		for _, text := range []string{"first", "second"} {
			published = append(published, receiver.commit(dir, map[string]string{"edit.txt": text}))
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
				t.Fatal(out)
			}
		}
		writer.holder.goAway()
		receiver.commit(dir, map[string]string{"edit.txt": "waiting"})
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(out)
		}
		back := published[0].String() + ":refs/heads/main"
		if out, ok := receiver.push(dir, "--force", "origin", back); !ok {
			t.Fatal(out)
		}
		file, err := evsGitQueueFile(t, writer)
		if err != nil || file.Queued == nil {
			t.Fatalf("FILE: %+v, %v", file, err)
		}
		changes, err := writer.test.client.QueueWaiting(false)
		if err != nil || len(changes) != 3 {
			t.Fatalf("waiting: %+v, %v", changes, err)
		}
		evsTestLoseStore(t, receiver.mount, how)
		writer.holder.comeBack()
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		if entry := writer.entry(t, changes[0].QueueId); entry.State != EvsQueueRefused || entry.Code != EvsQueueCodeContent {
			t.Fatalf("%s: the lost push %+v", how, entry)
		}
		if entry := writer.entry(t, changes[1].QueueId); entry.State != EvsQueueConflict || entry.Code != "TIP" {
			t.Fatalf("%s: the force push %+v", how, entry)
		}
		writer.requireCommitted(t, file.Queued.QueueId)
		if writer.test.client.QueueCount() != 0 || receiver.headVersion("main") != 2 {
			t.Fatalf("%s: %d wait, main at %d", how, writer.test.client.QueueCount(), receiver.headVersion("main"))
		}
		evsTestStoreStands(t, receiver.mount)
		if out, ok := receiver.push(dir, "--force", "origin", back); !ok {
			t.Fatalf("%s: the force push again: %s", how, out)
		}
		if local := receiver.local("refs/heads/main"); receiver.headVersion("main") != 3 || !evsOidEqual(local, &published[0]) {
			t.Fatalf("%s: main at %d is %v", how, receiver.headVersion("main"), local)
		}
	}
}
