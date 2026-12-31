//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-16's Drop and Restore of work an enclave holds (DESIGN-COMPUTE §36.13): the person's device previews, archives
// and closes it, and the enclave removes and puts back exactly the archived work in its agents' container.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The vault as an enclave's daemon opens it.
type testThreadEnclaveStore struct {
	*ThreadStore
	device Id
	// the one device of the person's that takes their approvals
	asker Id
}

// The person's threads, open.
func (self *testThreadEnclaveStore) opened() (*ThreadStore, error) { return self.ThreadStore, nil }

// The enclave's own device.
func (self *testThreadEnclaveStore) threadDevice() Id { return self.device }

// The person's device alone may ask.
func (self *testThreadEnclaveStore) threadContainerAsker(device Id) bool { return device == self.asker }

// The person's device "sam-laptop", and their enclave "build1" whose agents left work in /workspace.
type testThreadEnclave struct {
	device    *Harness
	daemon    *Harness
	store     *ThreadStore
	log       *threadTestLog
	archive   *threadTestArchive
	container *testThreadContainer
	work      string
	laptop    Id
	enclave   Id
	// the enclave does not answer, or stopped for good
	away, gone bool
	// the enclave does this work and its answer is lost
	lost string
	// stands in for the enclave's answer
	forge func(answer []byte) []byte
	// runs when the enclave hears a request, before it does anything
	hears func(op string)
	asked []string
}

// That enclave, its branch fixed and committed in the workspace.
func newTestThreadEnclave(t *testing.T) *testThreadEnclave {
	t.Helper()
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace")
	threadTestGit(t, work, "checkout", "-q", "-b", "fix-cache")
	threadTestWrite(t, work, "cache.txt", "fixed\n")
	threadTestGit(t, work, "add", "cache.txt")
	threadTestGit(t, work, "commit", "-q", "-m", "fix the cache")
	threadTestGit(t, work, "checkout", "-q", "main")
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	device, store, archive := threadDropFixture(t, root)
	world := &testThreadEnclave{device: device, store: store, log: store.log.(*threadTestLog), archive: archive, container: container, work: work,
		laptop: archive.place.Holder, enclave: NewId()}
	daemonStore := &testThreadEnclaveStore{ThreadStore: store, device: world.enclave, asker: world.laptop}
	world.daemon = &Harness{clock: device.clock, container: container}
	world.daemon.threads = &harnessThreads{harness: world.daemon, store: daemonStore}
	host := &device.threads.work
	host.container = world.files
	host.drops.container = world.files
	host.branch = func(files *threadContainerFiles) ThreadFinishRunner {
		return newThreadContainerFinish(files, store.Settings(), func(context.Context, Id, string) (*GitEvsArgs, Id, error) {
			return nil, Id{}, ErrSidecarApprovalAuthority
		})
	}
	host.drops.name = func(id Id) string { return map[Id]string{world.laptop: "sam-laptop"}[id] }
	host.drops.asker = func(id Id) bool { return id == world.laptop }
	host.drops.waiting = host.carryDrops
	host.drops.wake = make(chan struct{}, 1)
	return world
}

// The enclave's files, for the enclave alone.
func (self *testThreadEnclave) files(ctx context.Context, holder Id) *threadContainerFiles {
	if holder != self.enclave {
		return nil
	}
	return &threadContainerFiles{settings: self.store.Settings(), name: "build1", gone: self.gone, ask: self.ask}
}

// Answers as the enclave's daemon does, unless it is away.
func (self *testThreadEnclave) ask(ctx context.Context, request []byte, limit int64) ([]byte, error) {
	if self.away {
		return nil, ErrRemoteHarnessUnavailable
	}
	work := &threadContainerWork{}
	if err := json.Unmarshal(request, work); err != nil {
		return nil, err
	}
	self.asked = append(self.asked, work.Op)
	if self.hears != nil {
		self.hears(work.Op)
	}
	self.log.writer = self.enclave
	answer, err := self.daemon.answerThreadContainerWork(ctx, request)
	self.log.writer = self.laptop
	if err != nil {
		return nil, err
	}
	if self.lost == work.Op {
		self.away = true
		return nil, ErrHarnessRpcClosed
	}
	if self.forge != nil {
		answer = self.forge(answer)
	}
	return answer, nil
}

// One more commit on fix-cache by an agent, whose id it returns.
func (self *testThreadEnclave) more(t *testing.T) string {
	t.Helper()
	threadTestGit(t, self.work, "checkout", "-q", "fix-cache")
	threadTestGit(t, self.work, "commit", "-q", "--allow-empty", "-m", "one more")
	threadTestGit(t, self.work, "checkout", "-q", "main")
	return threadTestGit(t, self.work, "rev-parse", "fix-cache")
}

// Files what the container's scan finds as key, as the enclave's end check does.
func (self *testThreadEnclave) file(t *testing.T, key string) *ThreadVersion {
	t.Helper()
	scan := self.container.scans(t, "/workspace", self.store.Settings())[0]
	finding := threadTestFindings(scan)[key]
	if finding == nil {
		t.Fatalf("the scan found %+v", scan.Findings)
	}
	run, agent := NewId(), NewId()
	finding.Source = ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent, SidecarId: &self.enclave}
	self.log.writer = self.enclave
	defer func() { self.log.writer = self.laptop }()
	return threadActionFixture(t, self.store, finding)
}

// The person's decision, as they see it and then confirm it: the first sheet's digest is the one they confirm.
func (self *testThreadEnclave) decide(t *testing.T, filed *ThreadVersion, verb string) *ThreadPreview {
	t.Helper()
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: verb}
	sheet, err := self.device.PreviewThread(t.Context(), choice)
	if err != nil || sheet.Blocked != "" {
		t.Fatalf("the %s sheet %+v, %v", verb, sheet, err)
	}
	if err := self.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
		t.Fatalf("%s: %v", verb, err)
	}
	return sheet
}

// The thread as the store has it now.
func (self *testThreadEnclave) thread(t *testing.T, filed *ThreadVersion) *Thread {
	t.Helper()
	version, err := self.store.Get(t.Context(), filed.Thread.Id)
	if err != nil {
		t.Fatal(err)
	}
	return version.Thread
}

// Whether the container's repository still has the branch at the filed tip.
func (self *testThreadEnclave) holds(t *testing.T, filed *ThreadVersion) bool {
	t.Helper()
	return strings.Contains(threadTestGit(t, self.work, "for-each-ref", "--format=%(refname) %(objectname)"),
		GitBranchPrefix+filed.Thread.Where.Branch+" "+filed.Thread.Where.Oid.String())
}

// The device archives the branch, the enclave removes it, and Restore puts it back where it was.
func TestThreadContainerDropAndRestore(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	sheet := world.decide(t, filed, ThreadDrop)
	if sheet.Loss == nil || len(sheet.Loss.Commits) != 1 || sheet.Loss.Commits[0] != filed.Thread.Where.Oid.String() || sheet.Loss.Repository != "/workspace" ||
		!slices.Contains(sheet.Lines, "Restore requires this same device and its protected local key (sam-laptop).") ||
		!slices.Contains(sheet.Lines, "Restore puts this back in build1, and only until that enclave is stopped: its disk ends then.") {
		t.Fatalf("the sheet %+v", sheet)
	}
	dropped := world.thread(t, filed)
	if dropped.State != ThreadStateDropped || dropped.Close.By != ThreadCloserPerson || *dropped.Source.SidecarId != world.enclave || world.holds(t, filed) || len(world.archive.body) == 0 {
		t.Fatalf("dropped as %+v, archived %d bytes", dropped, len(world.archive.body))
	}
	world.decide(t, filed, ThreadRestore)
	if restored := world.thread(t, filed); restored.State != ThreadStateOpen || !world.holds(t, filed) {
		t.Fatalf("restored as %+v", restored)
	}
	if !slices.Equal(slices.Compact(world.asked), []string{threadContainerInspect, threadContainerRemove, threadContainerRestorable, threadContainerRestore}) {
		t.Errorf("the enclave was asked %v", world.asked)
	}
}

// What the person saw is what goes: a branch that moved after the sheet stays, and nothing was removed.
func TestThreadContainerDropRefusesAMovedBranch(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
	sheet, err := world.device.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	moved := world.more(t)
	if err := world.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("the moved branch's drop: %v", err)
	}
	if held := world.thread(t, filed); held.State != ThreadStateOpen || threadTestGit(t, world.work, "rev-parse", "fix-cache") != moved || slices.Contains(world.asked, threadContainerRemove) {
		t.Fatalf("the thread is %+v after %v", held, world.asked)
	}
}

// Work that moved on where no run is left to end is read again for the sheet, by the enclave and under the run that left
// it, and the person drops what is there now. What nobody filed is not filed by the way, except on that thread's branch.
func TestThreadContainerDropLooksAgain(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	moved := strings.TrimSpace(world.more(t))
	threadTestGit(t, world.work, "branch", "another", "fix-cache")
	threadTestGit(t, world.work, "checkout", "-q", "another")
	threadTestGit(t, world.work, "commit", "-q", "--allow-empty", "-m", "an agent at work")
	threadTestGit(t, world.work, "checkout", "-q", "main")
	sheet := world.decide(t, filed, ThreadDrop)
	if sheet.Loss == nil || sheet.Loss.Tip != moved || !slices.Contains(world.asked, threadContainerLook) {
		t.Fatalf("the sheet %+v after %v", sheet.Loss, world.asked)
	}
	dropped := world.thread(t, filed)
	if dropped.State != ThreadStateDropped || dropped.Where.Oid.String() != moved || *dropped.Source.RunId != *filed.Thread.Source.RunId || *dropped.Source.SidecarId != world.enclave {
		t.Fatalf("dropped as %+v", dropped)
	}
	versions, err := world.store.List(t.Context())
	if err != nil || len(versions) != 1 {
		t.Fatalf("the look filed %d threads, %v", len(versions), err)
	}
	world.decide(t, filed, ThreadRestore)
	if tip := strings.TrimSpace(threadTestGit(t, world.work, "rev-parse", "fix-cache")); tip != moved {
		t.Fatalf("restored at %s", tip)
	}
}

// An enclave that takes its time over its work holds up no other thread of the person's and no other sheet.
func TestThreadContainerDropHoldsNothingWhileTheEnclaveWorks(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	drops, heard := world.device.threads.work.drops, map[string]int{}
	world.hears = func(op string) {
		heard[op]++
		for name, lock := range map[string]interface {
			TryLock() bool
			Unlock()
		}{"the threads": &world.store.writeLock, "the journals": &drops.stateLock} {
			if !lock.TryLock() {
				t.Errorf("%s are held while the enclave works on %s", name, op)
				continue
			}
			lock.Unlock()
		}
	}
	world.decide(t, filed, ThreadDrop)
	world.decide(t, filed, ThreadRestore)
	for _, op := range []string{threadContainerInspect, threadContainerRemove, threadContainerRestorable, threadContainerRestore} {
		if heard[op] == 0 {
			t.Errorf("the enclave never heard %s", op)
		}
	}
}

// The work changes between the device's last look and the removal: the enclave removes nothing and says so, and the
// person can look at the work and drop it as it is now.
func TestThreadContainerDropAgainAfterNothingWasRemoved(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
	sheet, err := world.device.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	moved := ""
	world.hears = func(op string) {
		if op == threadContainerRemove && moved == "" {
			moved = strings.TrimSpace(world.more(t))
		}
	}
	if err := world.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); !errors.Is(err, errThreadContainerKept) || !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("a drop of work that changed: %v", err)
	}
	if held := world.thread(t, filed); held.State != ThreadStateOpen || strings.TrimSpace(threadTestGit(t, world.work, "rev-parse", "fix-cache")) != moved {
		t.Fatalf("the thread is %+v", held)
	}
	if err := world.device.threads.work.drops.cleanup(t.Context()); err != nil || len(world.archive.proofs) != 1 || len(world.archive.body) != 0 {
		t.Fatalf("the archive of a drop that removed nothing is still there: %d bytes, %v", len(world.archive.body), err)
	}
	// each Drop writes a path of its own, and the fixture holds one
	world.archive.path, world.archive.history, world.archive.proofs = "", nil, nil
	if sheet := world.decide(t, filed, ThreadDrop); sheet.Loss.Tip != moved {
		t.Fatalf("the second sheet %+v", sheet.Loss)
	}
	if dropped := world.thread(t, filed); dropped.State != ThreadStateDropped {
		t.Fatalf("dropped as %+v", dropped)
	}
}

// A drop that finds the enclave out of reach waits on this device, which carries it out once the enclave answers, and
// Restore waits for it too.
func TestThreadContainerDropWaitsForTheEnclave(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	world.away = true
	sheet := world.decide(t, filed, ThreadDrop)
	if !slices.Contains(sheet.Lines, "Drop waits for build1") {
		t.Fatalf("the sheet %+v", sheet)
	}
	if waiting := world.thread(t, filed); waiting.State != ThreadStateOpen || waiting.DropMillis == 0 || waiting.Next != "Drop waits for build1" || len(world.archive.body) != 0 {
		t.Fatalf("waiting as %+v", waiting)
	}
	select {
	case <-world.device.threads.work.drops.wake:
	default:
		t.Error("the monitor was not told of the drop this device carries out")
	}
	carry := world.device.threads.work.carryDrops
	if err := carry(t.Context()); !errors.Is(err, errThreadContainerUnreachable) {
		t.Fatalf("carried out while the enclave was away: %v", err)
	}
	if waiting := world.thread(t, filed); waiting.State != ThreadStateOpen || waiting.DropMillis == 0 || !world.holds(t, filed) {
		t.Fatalf("no longer waiting: %+v", waiting)
	}
	world.away = false
	if err := carry(t.Context()); err != nil {
		t.Fatal(err)
	}
	if dropped := world.thread(t, filed); dropped.State != ThreadStateDropped || world.holds(t, filed) || len(world.archive.body) == 0 {
		t.Fatalf("carried out as %+v", dropped)
	}
	world.away = true
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadRestore}
	if sheet, err := world.device.PreviewThread(t.Context(), choice); err != nil || sheet.Blocked != "build1 can't be reached. Start it, then restore this" {
		t.Fatalf("Restore without the enclave: %+v, %v", sheet, err)
	}
	world.away = false
	world.decide(t, filed, ThreadRestore)
	if !world.holds(t, filed) {
		t.Fatal("the branch was not restored")
	}
}

// A holder whose name nobody knows still holds the work: the drop waits for it, named as what it is.
func TestThreadContainerDropWaitsForAHolderWithoutAName(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	world.away = true
	nameless := func(ctx context.Context, holder Id) *threadContainerFiles {
		files := world.files(ctx, holder)
		if files != nil {
			files.name = ""
		}
		return files
	}
	work := &world.device.threads.work
	work.container, work.drops.container = nameless, nameless
	world.decide(t, filed, ThreadDrop)
	if waiting := world.thread(t, filed); waiting.State != ThreadStateOpen || waiting.DropMillis == 0 || waiting.Next != "Drop waits for the device that holds the work" {
		t.Fatalf("waiting as %+v", waiting)
	}
}

// Another of the person's devices neither carries the drop out nor restores from this device's archive.
func TestThreadContainerDropIsItsOwnDevices(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	world.away = true
	world.decide(t, filed, ThreadDrop)
	world.away = false
	phone := NewId()
	world.archive.place.Holder, world.log.writer = phone, phone
	if err := world.device.threads.work.carryDrops(t.Context()); err != nil || len(world.asked) != 0 || !world.holds(t, filed) {
		t.Fatalf("the phone carried out the laptop's drop: %v, %v", world.asked, err)
	}
	world.archive.place.Holder, world.log.writer = world.laptop, world.laptop
	if err := world.device.threads.work.carryDrops(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.archive.place.Holder, world.log.writer = phone, phone
	entries, err := world.device.threads.work.drops.local.threadFoldersStore()
	if err != nil {
		t.Fatal(err)
	}
	listed, err := entries.List(threadDropJournalPrefix)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range listed {
		// the journal is the laptop's own
		if err := entries.Remove(entry.Name); err != nil {
			t.Fatal(err)
		}
	}
	sheet, err := world.device.PreviewThread(t.Context(), &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadRestore})
	if err != nil || sheet.Blocked != "Restore this on sam-laptop, which dropped it and holds its archive's key" {
		t.Fatalf("the phone's Restore: %+v, %v", sheet, err)
	}
}

// The link ends after the enclave removed the work and before it said so. The device looks again once it can, and
// closes the drop it had already archived.
func TestThreadContainerDropSurvivesALostAnswer(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
	sheet, err := world.device.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	world.lost = threadContainerRemove
	if err := world.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); !errors.Is(err, errThreadContainerUnreachable) {
		t.Fatalf("the lost answer: %v", err)
	}
	if held := world.thread(t, filed); held.State != ThreadStateOpen || world.holds(t, filed) {
		t.Fatalf("after the lost answer: %+v", held)
	}
	drops := world.device.threads.work.drops
	if err := drops.reconcile(t.Context()); !errors.Is(err, errThreadContainerUnreachable) {
		t.Fatalf("settled without the enclave: %v", err)
	}
	world.away, world.lost = false, ""
	if err := drops.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if dropped := world.thread(t, filed); dropped.State != ThreadStateDropped {
		t.Fatalf("settled as %+v", dropped)
	}
	world.decide(t, filed, ThreadRestore)
	if !world.holds(t, filed) {
		t.Fatal("the branch was not restored from the archive")
	}
}

// The enclave's own check sees the work gone before the device hears that it was removed, and the person renames the
// thread meanwhile. Neither takes the drop back: it settles with its archive, and Restore puts the work back.
func TestThreadContainerDropSettlesAfterTheEnclavesOwnCheck(t *testing.T) {
	for _, key := range []string{"unmerged:fix-cache", "uncommitted:workspace"} {
		world := newTestThreadEnclave(t)
		if key == "uncommitted:workspace" {
			threadTestGit(t, world.work, "checkout", "-q", "fix-cache")
			threadTestWrite(t, world.work, "notes.txt", "loose\n")
		}
		filed := world.file(t, key)
		choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
		sheet, err := world.device.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		world.lost = threadContainerRemove
		if err := world.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); !errors.Is(err, errThreadContainerUnreachable) {
			t.Fatalf("%s: the lost answer: %v", key, err)
		}
		world.away, world.lost = false, ""
		if _, err := world.store.Change(t.Context(), filed.Thread.Id, RecordSourceApprover, func(thread *Thread) error {
			thread.Title = "the cache"
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := world.files(t.Context(), world.enclave).look(t.Context(), filed.Thread); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		seen, err := world.store.Get(t.Context(), filed.Thread.Id)
		if err != nil || seen.WriterSidecarId != world.enclave || seen.Thread.State == ThreadStateOpen {
			t.Fatalf("%s: the enclave's check left %+v, %v", key, seen, err)
		}
		if err := world.device.threads.work.drops.reconcile(t.Context()); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if dropped := world.thread(t, filed); dropped.State != ThreadStateDropped || dropped.Close.By != ThreadCloserPerson {
			t.Fatalf("%s: settled as %+v", key, dropped)
		}
		world.decide(t, filed, ThreadRestore)
		if key == "unmerged:fix-cache" && !world.holds(t, filed) {
			t.Errorf("%s: the branch was not restored", key)
		}
		if content, err := os.ReadFile(filepath.Join(world.work, "notes.txt")); key != "unmerged:fix-cache" && (err != nil || string(content) != "loose\n") {
			t.Errorf("%s: the file came back as %q, %v", key, content, err)
		}
	}
}

// A person who closed the thread another way before the drop settled closed it: the drop does not write over that.
func TestThreadContainerDropLeavesAnotherCloseAlone(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
	sheet, err := world.device.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	world.lost = threadContainerRemove
	if err := world.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err == nil {
		t.Fatal("the lost answer was a success")
	}
	world.away, world.lost = false, ""
	if _, err := world.store.Close(t.Context(), filed.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserPerson, Evidence: ThreadEvidenceReachable, AtMillis: world.store.Now().UnixMilli()}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	if err := world.device.threads.work.drops.reconcile(t.Context()); !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("settled over the person's close: %v", err)
	}
	if held := world.thread(t, filed); held.State != ThreadStateFinished {
		t.Fatalf("the thread is %+v", held)
	}
}

// The enclave stopped before the device heard whether the work was removed. It was archived, and its disk is no more.
func TestThreadContainerDropSettlesOnceTheEnclaveStopped(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
	sheet, err := world.device.PreviewThread(t.Context(), choice)
	if err != nil {
		t.Fatal(err)
	}
	world.lost = threadContainerRemove
	if err := world.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err == nil {
		t.Fatal("the lost answer was a success")
	}
	world.gone = true
	if err := world.device.threads.work.drops.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if dropped := world.thread(t, filed); dropped.State != ThreadStateDropped {
		t.Fatalf("settled as %+v", dropped)
	}
}

// An enclave's stop takes its disk with it. Drop closes the thread alone, and Restore reopens it and says so.
func TestThreadContainerDropOfAStoppedEnclave(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	world.gone = true
	sheet := world.decide(t, filed, ThreadDrop)
	if !slices.Contains(sheet.Lines, "build1 was stopped, and the disk this work was on ended with it. There is nothing to archive or remove, so only this thread is dropped. Restore the thread within 30 days.") {
		t.Fatalf("the sheet %+v", sheet)
	}
	if dropped := world.thread(t, filed); dropped.State != ThreadStateDropped || len(world.asked) != 0 || len(world.archive.body) != 0 {
		t.Fatalf("dropped as %+v, asked %v", dropped, world.asked)
	}
	world.decide(t, filed, ThreadRestore)
	if reopened := world.thread(t, filed); reopened.State != ThreadStateOpen {
		t.Fatalf("reopened as %+v", reopened)
	}
	sheet, err := world.device.PreviewThread(t.Context(), &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadFinish})
	if err != nil || sheet.Blocked != "build1 was stopped, and the disk this work was on ended with it. There is nothing to finish" {
		t.Fatalf("Finish of a stopped enclave's work: %+v, %v", sheet, err)
	}
}

// What the last check could not read before the enclave stopped, no check ever will. The person can let go of it.
func TestThreadContainerDropOfWhatAStoppedEnclaveNeverRead(t *testing.T) {
	world := newTestThreadEnclave(t)
	run, agent := NewId(), NewId()
	world.log.writer = world.enclave
	filed := threadActionFixture(t, world.store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnreadable, Unverified: true, Found: true, Title: "workspace could not be read",
		Where: ThreadWhere{Repository: "/workspace"}, Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent, SidecarId: &world.enclave}})
	world.log.writer = world.laptop
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
	if sheet, err := world.device.PreviewThread(t.Context(), choice); !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("a running enclave's unread folder: %+v, %v", sheet, err)
	}
	world.gone = true
	world.decide(t, filed, ThreadDrop)
	if dropped := world.thread(t, filed); dropped.State != ThreadStateDropped || len(world.archive.body) != 0 {
		t.Fatalf("dropped as %+v", dropped)
	}
}

// The sheet of a Finish looks again too, and the thread is finished in the vault before the enclave hears of the merge.
func TestThreadContainerFinishLooksAgainAndSettlesLast(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	moved, approvals := strings.TrimSpace(world.more(t)), 0
	runner := &testThreadSettlingRunner{threadRecordedRunner: &threadRecordedRunner{calls: map[string][]string{}}, tip: moved}
	runner.settled = func(version *ThreadVersion) {
		runner.note(ThreadFinishStep{Repository: "/workspace", Branch: "fix-cache"}, "settle")
		if held := world.thread(t, filed); held.State != ThreadStateFinished || version.Thread.State != ThreadStateFinished {
			t.Errorf("the enclave hears of the merge while the thread is %+v", held)
		}
	}
	host := &world.device.threads.work
	host.branch = func(*threadContainerFiles) ThreadFinishRunner { return runner }
	host.approve = threadTestGate(&approvals)
	sheet := world.decide(t, filed, ThreadFinish)
	if len(sheet.Plan.Items) != 1 || sheet.Plan.Items[0].Tip != moved || approvals != 1 || !slices.Contains(world.asked, threadContainerLook) {
		t.Fatalf("the sheet %+v under %d approvals, asked %v", sheet.Plan, approvals, world.asked)
	}
	if calls := runner.calls["/workspace"]; len(calls) == 0 || !slices.Contains(calls, "fix-cache publish") ||
		slices.Index(calls, "fix-cache settle") < slices.Index(calls, "fix-cache publish") {
		t.Errorf("the runner did %v", calls)
	}
	if finished := world.thread(t, filed); finished.State != ThreadStateFinished {
		t.Errorf("finished as %+v", finished)
	}
}

// A runner of a branch whose tip is known, told when to settle.
type testThreadSettlingRunner struct {
	*threadRecordedRunner
	tip     string
	settled func(version *ThreadVersion)
}

// The step at the known tip; changed at any other.
func (self *testThreadSettlingRunner) Inspect(ctx context.Context, v *ThreadVersion, practice string) (*ThreadFinishStep, error) {
	if v.Thread.Where.Oid.String() != self.tip {
		return nil, ErrThreadReviewChanged
	}
	step, err := self.threadRecordedRunner.Inspect(ctx, v, practice)
	if err == nil {
		step.Tip, step.Practice, step.Destination = self.tip, ThreadFinishMerge, "git.example/app"
	}
	return step, err
}

// Tells the test.
func (self *testThreadSettlingRunner) settle(ctx context.Context, version *ThreadVersion) {
	self.settled(version)
}

// The enclave moves no default branch, whichever device asks: neither a commit there nor a push of it.
func TestThreadContainerMovesNoDefaultBranch(t *testing.T) {
	world := newTestThreadEnclave(t)
	threadTestWrite(t, world.work, "main.txt", "changed\n")
	filed := world.file(t, "uncommitted:workspace")
	ran := []string{}
	world.container.git = func(_ context.Context, _ string, args []string) (*GitResult, error) {
		ran = append(ran, args[0])
		return &GitResult{}, nil
	}
	snapshot, err := world.files(t.Context(), world.enclave).work(t.Context(), threadContainerRead, filed.Thread, nil)
	if err != nil || filed.Thread.Where.Branch != "main" {
		t.Fatalf("the work on %s: %v", filed.Thread.Where.Branch, err)
	}
	for _, op := range []string{threadContainerCommit, threadContainerPush} {
		if _, err := world.files(t.Context(), world.enclave).work(t.Context(), op, filed.Thread, func(work *threadContainerWork) {
			work.Inventory = threadContainerDigest(snapshot.Snapshot)
		}); !errors.Is(err, ErrThreadNeedsOwner) || len(ran) != 0 {
			t.Errorf("%s of main: %v after git %v", op, err, ran)
		}
	}
}

// An agent that holds the worker up is given no longer than a request has.
func TestThreadContainerWorkEnds(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	world.container.stalls = true
	world.store.Settings().ContainerWorkTimeout = time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := world.files(ctx, world.enclave).work(ctx, threadContainerInspect, filed.Thread, nil); !errors.Is(err, errThreadContainerScan) {
		t.Errorf("a stalled worker answers %v", err)
	}
}

// Why an enclave's work can't be finished now is on its sheet, and no standing approval covers any of it.
func TestThreadContainerFinishSaysWhyNot(t *testing.T) {
	world := newTestThreadEnclave(t)
	filed := world.file(t, "unmerged:fix-cache")
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadFinish}
	blocked := func(want string) {
		t.Helper()
		sheet, err := world.device.PreviewThread(t.Context(), choice)
		if err != nil || sheet.Blocked != want || sheet.Plan != nil {
			t.Errorf("the sheet %+v, %v, want %q", sheet, err, want)
			return
		}
		if err := world.device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err == nil {
			t.Error("a blocked Finish was applied")
		}
	}
	blocked("Only a branch whose origin is in EVS can be finished from here. Finish this one in build1")
	world.away = true
	blocked("build1 can't be reached. Start it, then finish this")
	world.away = false
	always := *choice
	always.Always = true
	if sheet, err := world.device.PreviewThread(t.Context(), &always); !errors.Is(err, ErrSidecarApprovalAuthority) {
		t.Errorf("a standing approval: %+v, %v", sheet, err)
	}
	if held := world.thread(t, filed); held.State != ThreadStateOpen || slices.Contains(world.asked, threadContainerPush) {
		t.Errorf("the thread %+v after %v", held, world.asked)
	}
}

// Uncommitted work comes back byte for byte, a file nobody added included.
func TestThreadContainerDropUncommitted(t *testing.T) {
	world := newTestThreadEnclave(t)
	threadTestGit(t, world.work, "worktree", "add", "-q", "-b", "linked", filepath.Join(world.container.root, "linked"))
	linked := filepath.Join(world.container.root, "linked")
	threadTestWrite(t, linked, "main.txt", "changed\n")
	threadTestWrite(t, linked, "notes.txt", "loose\n")
	filed := world.file(t, "worktree:linked")
	sheet := world.decide(t, filed, ThreadDrop)
	if sheet.Loss.Worktree != "/linked" || len(sheet.Loss.Files) != 2 {
		t.Fatalf("the sheet's files %+v", sheet.Loss)
	}
	if _, err := os.Lstat(linked); !os.IsNotExist(err) {
		t.Fatalf("the worktree stands: %v", err)
	}
	world.decide(t, filed, ThreadRestore)
	for name, want := range map[string]string{"main.txt": "changed\n", "notes.txt": "loose\n"} {
		if got, err := os.ReadFile(filepath.Join(linked, name)); err != nil || string(got) != want {
			t.Errorf("%s came back as %q, %v", name, got, err)
		}
	}
}

// The person's bounds hold for the change of the working tree as they do for the look before it.
func TestThreadContainerDropKeepsTheScansBounds(t *testing.T) {
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace")
	threadTestGit(t, work, "repack", "-q", "-a", "-d")
	threadTestWrite(t, work, "main.txt", "changed\n")
	settings := DefaultThreadSettings()
	thread := threadTestFindings(container.scans(t, "/workspace", settings)[0])["uncommitted:workspace"]
	thread.Where.Repository, thread.Where.Worktree = work, work
	local := &threadDropLocal{settings: settings, container: container.root}
	snapshot, err := local.inspect(t.Context(), thread)
	if err != nil {
		t.Fatal(err)
	}
	repo, closeRepo, err := local.writable(t.Context(), thread)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRepo()
	settings.Scan.PackCount = 0
	if err := snapshot.changeWorking(t.Context(), repo, settings.Scan, false); !errors.Is(err, ErrThreadScanPack) {
		t.Errorf("a tree in a pack past the bound: %v", err)
	}
	if content, err := os.ReadFile(filepath.Join(work, "main.txt")); err != nil || string(content) != "changed\n" {
		t.Errorf("the file is %q, %v", content, err)
	}
}

// A drop that waited for the enclave and then meets a file larger than an archive holds asks the person again, and waits
// no longer.
func TestThreadContainerWaitingDropOfALargeFileAsksAgain(t *testing.T) {
	world := newTestThreadEnclave(t)
	linked := filepath.Join(world.container.root, "linked")
	threadTestGit(t, world.work, "worktree", "add", "-q", "-b", "linked", linked)
	threadTestWrite(t, linked, "capture.bin", strings.Repeat("0123456789abcdef", 256))
	filed := world.file(t, "worktree:linked")
	world.store.Settings().Scan.Git.FileByteCount = 1024
	world.away = true
	world.decide(t, filed, ThreadDrop)
	world.away = false
	if err := world.device.threads.work.carryDrops(t.Context()); err != nil {
		t.Errorf("the drop goes on waiting: %v", err)
	}
	if after := world.thread(t, filed); after.State != ThreadStateOpen || after.DropMillis != 0 || !strings.Contains(after.Next, "more work than an archive takes") {
		t.Errorf("the thread %+v", after)
	}
	if _, err := os.Lstat(filepath.Join(linked, "capture.bin")); err != nil || len(world.archive.body) != 0 {
		t.Errorf("the file %v, archived %d bytes", err, len(world.archive.body))
	}
}

// The container's agents can answer for its worker. An inventory that is no scan's is archived nowhere and asks for no
// removal.
func TestThreadContainerDropRefusesForgedInventories(t *testing.T) {
	forged := func(change func(snapshot *threadDropSnapshot)) func([]byte) []byte {
		return func(answer []byte) []byte {
			worked, snapshot := &threadContainerWorked{}, &threadDropSnapshot{}
			if err := json.Unmarshal(answer, worked); err != nil {
				t.Fatal(err)
			}
			if len(worked.Snapshot) == 0 {
				// the look a refused inventory leads to
				return answer
			}
			if err := json.Unmarshal(worked.Snapshot, snapshot); err != nil {
				t.Fatal(err)
			}
			change(snapshot)
			worked.Snapshot, _ = json.Marshal(snapshot)
			answer, _ = json.Marshal(worked)
			return answer
		}
	}
	for name, forge := range map[string]func([]byte) []byte{
		"no answer":        func([]byte) []byte { return []byte("{") },
		"an unknown word":  func([]byte) []byte { return []byte(`{"refused":"later"}`) },
		"another branch":   forged(func(s *threadDropSnapshot) { s.Loss.Branch = "main" }),
		"a device's word":  forged(func(s *threadDropSnapshot) { s.Loss.Holder = "sam-laptop" }),
		"a deadline":       forged(func(s *threadDropSnapshot) { s.Loss.RestoreUntilMillis = 1 }),
		"no commit's name": forged(func(s *threadDropSnapshot) { s.Loss.Commits = []string{"\x1b[2J"} }),
		"a path outside":   forged(func(s *threadDropSnapshot) { s.Loss.Files = []ThreadDropFile{{Name: "../key", State: "Modified"}} }),
		"a control code":   forged(func(s *threadDropSnapshot) { s.Loss.Files = []ThreadDropFile{{Name: "a", State: "\x1b[2J"}} }),
		"changed objects": forged(func(s *threadDropSnapshot) {
			for id, object := range s.Objects {
				object.Data = append(object.Data, ' ')
				s.Objects[id] = object
				break
			}
		}),
		"other bytes": func(answer []byte) []byte {
			return []byte(strings.Replace(string(answer), `"HasEmptyRefs":false,`, `"HasEmptyRefs":false,"More":1,`, 1))
		},
	} {
		world := newTestThreadEnclave(t)
		filed := world.file(t, "unmerged:fix-cache")
		world.forge = forge
		choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
		if sheet, err := world.device.PreviewThread(t.Context(), choice); err == nil {
			t.Errorf("%s: the sheet %+v", name, sheet)
		}
		if !world.holds(t, filed) || len(world.archive.body) != 0 || slices.Contains(world.asked, threadContainerRemove) {
			t.Errorf("%s: asked %v", name, world.asked)
		}
	}
}

// The enclave does only what its own thread names, and only the reviewed inventory.
func TestThreadContainerWorkIsTheThreadsOwn(t *testing.T) {
	for name, variant := range map[string]struct {
		change  func(world *testThreadEnclave, work *threadContainerWork)
		foreign bool
		want    string
	}{
		"another repository":    {change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Thread.Repository = "/home" }, want: "kept"},
		"another branch":        {change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Thread.Branch = "main" }, want: "kept"},
		"another worktree":      {change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Thread.Worktree = "/home" }, want: "kept"},
		"another device's":      {foreign: true, change: func(*testThreadEnclave, *threadContainerWork) {}, want: "kept"},
		"another device's look": {foreign: true, change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Op = threadContainerLook }, want: "changed"},
		"another inventory":     {change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Inventory = threadContainerDigest(nil) }, want: "kept"},
		"no thread":             {change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Thread.Id = threadReviewId(NewId()) }, want: "failed"},
		"no such request":       {change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Op = "erase" }, want: "failed"},
		"a commit of a branch":  {change: func(_ *testThreadEnclave, work *threadContainerWork) { work.Op = threadContainerCommit }, want: "owner"},
	} {
		world := newTestThreadEnclave(t)
		filed := world.file(t, "unmerged:fix-cache")
		if variant.foreign {
			world.daemon.threads.store.(*testThreadEnclaveStore).device = NewId()
		}
		work := &threadContainerWork{Op: threadContainerRemove, Thread: threadContainerThreadOf(filed.Thread)}
		variant.change(world, work)
		request, err := json.Marshal(work)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := world.daemon.answerThreadContainerWork(t.Context(), request)
		worked := &threadContainerWorked{}
		if err != nil || json.Unmarshal(answer, worked) != nil || worked.Refused != variant.want || len(worked.Snapshot) != 0 {
			t.Errorf("%s: answered %s, %v", name, answer, err)
		}
		if !world.holds(t, filed) {
			t.Errorf("%s: the branch is gone", name)
		}
	}
}

// A container's Git reaches a repository by the network's id alone, and the person's device lists the same one by the
// network's label. A Finish takes both, and no other network's and no other repository's address.
func TestThreadContainerOriginIsTheListedRepository(t *testing.T) {
	network, repo := NewId(), NewId()
	address := func(name string, id Id) string { return (&GitRemoteUrl{Network: name, RepoId: id}).String() }
	for _, variant := range []struct {
		name    string
		origin  string
		listed  string
		network Id
		want    bool
	}{
		{name: "the network's id, listed by its label", origin: address(network.String(), repo), listed: address("dana", repo), network: network, want: true},
		{name: "the network's id in 32 digits", origin: address(ToolIdDigits(network.String()), repo), listed: address("dana", repo), network: network, want: true},
		{name: "the label itself", origin: address("dana", repo), listed: address("dana", repo), network: network, want: true},
		{name: "a network with no label", origin: address(network.String(), repo), listed: address(network.String(), repo), network: network, want: true},
		{name: "another label", origin: address("mallory", repo), listed: address("dana", repo), network: network},
		{name: "another network's id", origin: address(NewId().String(), repo), listed: address("dana", repo), network: network},
		{name: "another repository", origin: address(network.String(), NewId()), listed: address("dana", repo), network: network},
		{name: "no listed address", origin: address(network.String(), repo), network: network},
		{name: "a device of no network", origin: address(Id{}.String(), repo), listed: address("dana", repo)},
	} {
		remote, err := ParseGitRemoteUrl(variant.origin)
		if err != nil {
			t.Fatal(err)
		}
		if taken := threadContainerOriginListed(remote, variant.listed, variant.network); taken != variant.want {
			t.Errorf("%s: taken %t", variant.name, taken)
		}
	}
}

// The person's device opens the origin that an enclave's container named, by the network's id, though it lists that
// repository by the network's label: where the enclave that holds the work writes it, and for no other device.
func TestThreadContainerAccessOpensTheOriginItsHolderWrites(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	repoId := net.grantedRepo("written", net.member, protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER)
	_, runner := net.sponsorVaultRunner(true)
	core := newTestRemoteHarnessCore(t, net, net.sponsorDevice)
	core.settings = DefaultSidecarSettings()
	clock := fixedClock{at: time.UnixMilli(net.log.State().SidecarRow(runner.sidecarId).GetAdmittedTimeMs())}
	address := func(network string) string { return (&GitRemoteUrl{Network: network, RepoId: repoId}).String() }
	listed := address("dana")
	network := newHarnessTestNetwork()
	network.identity = core.Identity()
	network.repoKinds[repoId] = protocol.RepoKind_REPO_KIND_GENERAL
	network.remotes = func(map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		return map[Id]EvsRepoRemote{repoId: {Url: listed}}
	}
	harness := &Harness{log: NewNoopLogger(), clock: clock, settings: DefaultHarnessSettings(), network: network}
	client := &EvsClient{}
	git := NewGitTool(harness, nil)
	git.evsOf = func(context.Context, *HarnessCall, *GitRemoteUrl) (*EvsClient, error) { return client, nil }
	harness.tools = newHarnessToolRegistry(harness, map[string]*HarnessToolSpec{
		HarnessToolGit: {Name: HarnessToolGit, Profiles: []HarnessProfile{HarnessProfileLocal},
			New: func(*Harness) (HarnessTool, error) { return git, nil }},
	})
	threads := &harnessThreads{harness: harness, store: newHarnessSidecarThreads(core, nil, clock)}
	origin := address(net.networkId.String())
	args, clientId, err := threads.containerAccess(t.Context(), runner.sidecarId, origin)
	if err != nil || args == nil || args.Evs != client || clientId != core.Identity().ClientId {
		t.Fatalf("the origin of the enclave's container opened as %+v for %s: %v", args, clientId, err)
	}
	// what its agents pushed is untrusted, which the merge carries on
	if err := args.Taint(t.Context()); err != nil {
		t.Error(err)
	}
	if args, _, err := threads.containerAccess(t.Context(), NewId(), origin); args != nil || !errors.Is(err, ErrSidecarApprovalAuthority) {
		t.Errorf("a holder that is no enclave of the network's opened %+v: %v", args, err)
	}
	if args, _, err := threads.containerAccess(t.Context(), runner.sidecarId, address("mallory")); args != nil || !errors.Is(err, ErrSidecarApprovalAuthority) {
		t.Errorf("another network's address opened %+v: %v", args, err)
	}
}

// A Finish takes an origin only where the enclave itself may read and write it in EVS: what its sponsor is granted there and
// no more, inside its own admission, and nothing once that is taken back.
func TestThreadContainerHolderReachesWhatItsSponsorWrites(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	stranger, _ := net.consentedMember("another member")
	writer, reader := protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER
	written, read := net.grantedRepo("written", net.member, writer), net.grantedRepo("read", net.member, reader)
	others := net.grantedRepo("another member's", stranger, writer)
	_, runner := net.sponsorVaultRunner(true)
	holder := runner.sidecarId
	check := func(when string, wrote bool) {
		t.Helper()
		for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
			row := phase.state.SidecarRow(holder)
			start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
			for _, variant := range []struct {
				name   string
				holder Id
				repoId Id
				at     time.Time
				want   bool
			}{
				{name: "a repository its sponsor writes", holder: holder, repoId: written, at: start, want: wrote},
				{name: "one its sponsor only reads", holder: holder, repoId: read, at: start},
				{name: "another member's", holder: holder, repoId: others, at: start},
				{name: "no repository", holder: holder, repoId: NewId(), at: start},
				{name: "before its admission", holder: holder, repoId: written, at: start.Add(-time.Millisecond)},
				{name: "after its admission", holder: holder, repoId: written, at: end},
				{name: "no device of the network", holder: NewId(), repoId: written, at: start},
			} {
				if reaches := threadContainerHolderReaches(phase.state, variant.holder, variant.repoId, variant.at); reaches != variant.want {
					t.Errorf("%s, %s, %s: %t", when, phase.name, variant.name, reaches)
				}
			}
		}
	}
	check("granted", true)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{
		Header: net.header(), RepoId: written.Bytes(), Subject: net.member.Bytes(),
	})
	check("taken back", false)
	if threadContainerHolderReaches(nil, holder, written, time.Now()) {
		t.Error("an enclave reaches a repository of no verified network")
	}
}
