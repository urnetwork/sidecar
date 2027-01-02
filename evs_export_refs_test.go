//go:build !js

// What `ur evs export` writes with no ref named, and what a folder holds of an export that did not finish (§11.12's
// export row; evs_export_refs.go, evs_export_file.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A repo whose refs each hold one commit of a file of their own.
type evsTestExportRefs struct {
	t       *testing.T
	world   *evsTestWorld
	history *evsTestGitHistory
	email   string
	tips    map[string]EvsGitOid
}

// The repo with main pushed; it skips the test where there is no system git.
func newEvsTestExportRefs(t *testing.T) *evsTestExportRefs {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no system git")
	}
	world := newEvsTestWorld(t)
	// a DELETE on a shared ref is an admin's (§11.8's refs table)
	world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.signer.sidecarId.Bytes()}}
	email := evsTestId("world client").String() + evsCommitterDomain
	self := &evsTestExportRefs{
		t: t, world: world, email: email, tips: map[string]EvsGitOid{},
		history: &evsTestGitHistory{t: t, store: newEvsTestGitStore(), email: email},
	}
	self.push(world, "main")
	return self
}

// Pushes the ref of name's one commit.
func (self *evsTestExportRefs) push(world *evsTestWorld, name string) {
	self.t.Helper()
	content := "of " + name + "\n"
	tip, sealed := self.history.commit(self.history.tree(map[string]EvsGitOid{"a.txt": self.history.blob(content)}, nil), self.email)
	world.pushGitUpdate(&evsTestGitUpdate{
		refName: []byte(name), newTip: &tip, commits: []*protocol.EvsSealedCommit{sealed},
		changes: []*evsTestChange{{path: "a.txt", content: []byte(content)}},
	})
	self.tips[name] = tip
}

// Pushes another ref with a commit of its own, and answers its world.
func (self *evsTestExportRefs) other(name string) *evsTestWorld {
	self.t.Helper()
	other := self.world.otherRef([]byte(name))
	self.push(other, name)
	return other
}

// Exports the refs named, all of them where none is, as a client that has read nothing yet.
func (self *evsTestExportRefs) export(dir string, refNames ...string) (*EvsExportResult, error) {
	args := &EvsExportArgs{Dir: dir}
	for _, name := range refNames {
		args.RefNames = append(args.RefNames, []byte(name))
	}
	return self.world.reader(self.t, evsTestId("exporter")).client.Repo(self.world.repoId).Export(context.Background(), args)
}

// An export with no ref named writes every branch, main first, and not main alone: two whose names differ in case only,
// another sidecar's own and one with a slash each at its tip; and says what it leaves out, the logs of the agents'
// record and the index, with nothing said of a branch somebody deleted.
func TestEvsExportWithNoRefNamedWritesEveryBranch(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	owner := evsTestId("another sidecar")
	owned := string(EvsOwnedRefName(owner, "work"))
	for _, name := range []string{"topic", "Topic", "fix/one", owned} {
		refs.other(name)
	}
	record := string(RecordStreamRefName(owner))
	refs.other(record)
	refs.other("ur/index")
	gone := refs.other("gone")
	goneTip := refs.tips["gone"]
	gone.pushGitUpdate(&evsTestGitUpdate{flags: uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE), shape: protocol.EvsGitShape_EVS_GIT_DELETE, oldTip: &goneTip})
	func() {
		gone.stateLock.Lock()
		defer gone.stateLock.Unlock()
		gone.deleted = true
	}()

	dir := filepath.Join(t.TempDir(), "whole.git")
	result, err := refs.export(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"main", "Topic", "fix/one", "topic", owned}
	if len(result.Refs) != len(want) {
		t.Fatalf("exported %d refs, want %d: %+v", len(result.Refs), len(want), result.Refs)
	}
	for i, name := range want {
		tip := refs.tips[name]
		if exported := result.Refs[i]; exported.GitRef != "refs/heads/"+name || exported.Tip != tip {
			t.Errorf("ref %d is %s at %s, want %s at %s", i, exported.GitRef, exported.Tip, name, tip)
		}
		if got := strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "refs/heads/"+name)); got != hex.EncodeToString(tip[:]) {
			t.Errorf("git reads %s at %s, want %s", name, got, tip)
		}
		if content := evsTestGit(t, dir, "show", "refs/heads/"+name+":a.txt"); content != "of "+name+"\n" {
			t.Errorf("%s holds %q", name, content)
		}
	}
	evsTestGit(t, dir, "fsck", "--strict", "--no-dangling")
	leftOut := map[string]string{}
	for _, left := range result.LeftOut {
		leftOut[left.GitRef] = left.Reason
	}
	if len(leftOut) != 2 || !strings.Contains(leftOut["refs/heads/"+record], "ur record export") || !strings.Contains(leftOut["refs/heads/ur/index"], "derived") {
		t.Errorf("left out %v", leftOut)
	}
}

// Has the branch "again" deleted and made again under the repo's second key, and pushed to under its third, and answers
// its tip.
func (self *evsTestExportRefs) madeAgainBetweenTwoKeys() EvsGitOid {
	self.t.Helper()
	again := self.other("again")
	firstTip := self.tips["again"]
	again.pushGitUpdate(&evsTestGitUpdate{flags: uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE), shape: protocol.EvsGitShape_EVS_GIT_DELETE, oldTip: &firstTip})
	again.generation = 2
	self.push(again, "again")
	again.generation = 3
	secondTip := self.tips["again"]
	tip, sealed := self.history.commit(self.history.tree(map[string]EvsGitOid{"a.txt": self.history.blob("more\n")}, nil), self.email, secondTip)
	again.pushGitUpdate(&evsTestGitUpdate{
		oldTip: &secondTip, newTip: &tip, commits: []*protocol.EvsSealedCommit{sealed},
		changes: []*evsTestChange{{path: "a.txt", content: []byte("more\n")}},
	})
	return tip
}

// Pushes the ref of name, which the store holds no name of.
func (self *evsTestExportRefs) unnamed(name string) *evsTestWorld {
	self.t.Helper()
	unnamed := self.other(name)
	unnamed.stateLock.Lock()
	defer unnamed.stateLock.Unlock()
	unnamed.sealedRefName = nil
	return unnamed
}

// A branch that was deleted and made again seals its name under the key of that day. An export with no ref named finds it
// though the repo's key rotated before and since, and says of a ref the store holds no name of how it is exported.
func TestEvsExportNamesABranchMadeAgainBetweenTwoKeys(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	tip, nameless := refs.madeAgainBetweenTwoKeys(), refs.unnamed("nameless")
	result, err := refs.export(filepath.Join(t.TempDir(), "again.git"))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Refs) != 2 || result.Refs[1].GitRef != "refs/heads/again" || result.Refs[1].Tip != tip {
		t.Errorf("exported %+v, want main and again at %s", result.Refs, tip)
	}
	if len(result.LeftOut) != 1 || result.LeftOut[0].GitRef != "ref "+nameless.refId.String() || !strings.Contains(result.LeftOut[0].Reason, "--ref") {
		t.Errorf("left out %+v", result.LeftOut)
	}
}

// Every ref that a device goes through is called by its name: a branch by the one it sealed under the key of the day that it
// was made, though the repo's key rotated since, and the index and the git-lfs store, which seal none, by their ids. So the
// rules' list names the branch, and the index covers it.
func TestEvsRefsAreNamedByTheirIdsAndByEveryKeyOfTheRepo(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	refs.madeAgainBetweenTwoKeys()
	index, lfs := refs.unnamed(string(EvsIndexRefName)), refs.unnamed(string(EvsLfsRefName))
	again := refs.world.otherRef([]byte("again"))
	reader := refs.world.reader(t, evsTestId("reader of the names")).client
	repo, ctx := reader.Repo(refs.world.repoId), context.Background()
	for _, row := range []struct {
		name  []byte
		refId Id
	}{{name: EvsMainRefName, refId: refs.world.refId}, {name: EvsIndexRefName, refId: index.refId}, {name: EvsLfsRefName, refId: lfs.refId},
		{name: []byte("again"), refId: again.refId}} {
		if name, err := repo.prefixRefName(ctx, row.refId); err != nil || !bytes.Equal(name, row.name) {
			t.Errorf("%s is called %q, %v", row.name, name, err)
		}
	}
	if covered, _, err := repo.indexedRefs(ctx, nil); err != nil || len(covered) != 2 || !slices.Contains(covered, again.refId) {
		t.Errorf("the index covers %v, %v", covered, err)
	}
	ruled, err := reader.prefixRefs(ctx, &evsPrefixJudge{client: reader, reserved: map[Id]*evsReservedRefIds{}}, refs.world.repoId, 0)
	if err != nil || !slices.ContainsFunc(ruled, func(ref *EvsPrefixRef) bool { return ref.RefId == again.refId && string(ref.Name) == "again" }) {
		t.Errorf("the rules' refs: %+v, %v", ruled, err)
	}
	nameless := refs.unnamed("nameless")
	if name, err := repo.prefixRefName(ctx, nameless.refId); name != nil || !errors.Is(err, ErrEvsSealInvalid) {
		t.Errorf("a branch that the store holds no name of is called %q, %v", name, err)
	}
}

// A named ref the repo does not hold is said, with the one it does hold written.
func TestEvsExportSaysANamedRefItHoldsNothingOf(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	refs.world.otherRef([]byte("typo"))
	result, err := refs.export(filepath.Join(t.TempDir(), "one.git"), "main", "typo", "ur/lfs")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Refs) != 1 || len(result.LeftOut) != 2 || result.LeftOut[0].GitRef != "refs/heads/typo" || result.LeftOut[1].GitRef != "refs/heads/ur/lfs" {
		t.Fatalf("exported %+v, left out %+v", result.Refs, result.LeftOut)
	}
}

// What an export that was stopped left is no repository to git, so nobody takes a part for the whole; the next export
// into the folder makes it anew, with nothing of the first in it.
func TestEvsExportStoppedPartWayIsNoRepositoryUntilMadeAnew(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	dir := filepath.Join(t.TempDir(), "again.git")
	stopped, err := newEvsGitObjectWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := stopped.write(evsGitBlobKind, []byte("erased from the repo since\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, evsExportOriginalsName), 0o755); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("git", "--git-dir="+dir, "rev-parse", "--git-dir")
	if out, err := command.CombinedOutput(); err == nil {
		t.Fatalf("git takes an unfinished export for a repository: %s", out)
	}
	if words, err := os.ReadFile(filepath.Join(dir, evsExportUnfinishedName)); err != nil || !strings.Contains(string(words), "has not finished") {
		t.Fatalf("an unfinished export says %q, %v", words, err)
	}

	if _, err := refs.export(dir); err != nil {
		t.Fatalf("the export run again: %v", err)
	}
	evsTestGit(t, dir, "fsck", "--strict", "--no-dangling")
	if (&evsGitDirectoryFiles{dir: dir}).has(stale) {
		t.Error("the export made anew holds an object of the one that stopped")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "ur-export-*")); len(left) != 0 {
		t.Errorf("left in the export: %v", left)
	}
	if _, err := refs.export(dir); !errors.Is(err, ErrEvsExport) {
		t.Errorf("an export over a whole one: %v", err)
	}
}

// An export into a folder that another one still writes is refused, however the folder is named, and takes nothing the
// first wrote: that one ends whole. It took the half of the first for a stopped export's and removed it.
func TestEvsExportLeavesAFolderToTheExportThatWritesIt(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	refs.other("topic")
	parent := t.TempDir()
	dir, link := filepath.Join(parent, "whole.git"), filepath.Join(parent, "link.git")
	// the folder stands while the link is made: Windows has links to directories and links to files
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no links on this disk")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	begun := atomic.Bool{}
	seconds := make(chan error, 2)
	refs.world.beforeRead = func(read *protocol.EvsReadRequest) {
		if begun.CompareAndSwap(false, true) {
			for _, name := range []string{dir, link} {
				_, err := refs.export(name)
				seconds <- err
			}
		}
	}
	result, err := refs.export(dir)
	if err != nil || len(result.Refs) != 2 {
		t.Fatalf("the first export: %+v, %v", result, err)
	}
	for range cap(seconds) {
		if err := <-seconds; !errors.Is(err, ErrEvsExport) {
			t.Errorf("an export into a folder another one writes: %v", err)
		}
	}
	evsTestGit(t, dir, "fsck", "--strict", "--no-dangling")
	for _, name := range []string{"main", "topic"} {
		if content := evsTestGit(t, dir, "show", "refs/heads/"+name+":a.txt"); content != "of "+name+"\n" {
			t.Errorf("%s holds %q", name, content)
		}
	}
}

// A folder with a file of the person's under a name an export writes is refused, the file as it was.
func TestEvsExportLeavesAPersonsFileAlone(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	for _, name := range []string{"config", "objects"} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("mine\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := refs.export(dir); !errors.Is(err, ErrEvsExport) {
			t.Errorf("a folder holding a file %s: %v", name, err)
		}
		if content, err := os.ReadFile(path); err != nil || string(content) != "mine\n" {
			t.Errorf("the person's %s after a refused export: %q %v", name, content, err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Errorf("a refused export left %v in the folder, %v", entries, err)
		}
	}
}

// A commit between two pushes that was sent as a diff of a file somebody has since erased cannot be written back, and
// nothing is wrong with the push that carries it: the export ends as erased, with no alarm about the push's signer, and
// its folder is no repository.
func TestEvsExportEndsAtAHistoryDiffOfAnErasedFile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no system git")
	}
	world := newEvsTestWorld(t)
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_RECORD
	email := evsTestId("world client").String() + evsCommitterDomain
	history := &evsTestGitHistory{t: t, store: newEvsTestGitStore(), email: email}
	slotId := NewEvsSlotId()
	c0, sealed0 := history.commit(history.tree(map[string]EvsGitOid{"notes.txt": history.blob("a secret\n")}, nil), email)
	world.pushGitUpdate(&evsTestGitUpdate{
		refName: EvsMainRefName, newTip: &c0, commits: []*protocol.EvsSealedCommit{sealed0},
		changes: []*evsTestChange{{path: "notes.txt", content: []byte("a secret\n"), slotId: &slotId}},
	})
	c1, sealed1 := history.commit(history.tree(map[string]EvsGitOid{"notes.txt": history.blob("a secret, and more\n")}, nil), email, c0)
	c2, sealed2 := history.commit(history.tree(map[string]EvsGitOid{"notes.txt": history.blob("nothing\n")}, nil), email, c1)
	world.pushGitUpdate(&evsTestGitUpdate{
		oldTip: &c0, newTip: &c2, commits: []*protocol.EvsSealedCommit{sealed1, sealed2},
		history: []*evsTestHistoryBlob{{content: []byte("a secret, and more\n"), base: []byte("a secret\n")}},
		changes: []*evsTestChange{{path: "notes.txt", content: []byte("nothing\n")}},
	})
	world.eraseSlotKey(t, slotId)
	evsTestEraseJudged(t, EvsErasedKey{SlotId: slotId, KeyIndex: 0})

	dir := filepath.Join(t.TempDir(), "erased.git")
	reader := world.reader(t, evsTestId("exporter"))
	if _, err := reader.client.Repo(world.repoId).Export(context.Background(), &EvsExportArgs{Dir: dir}); !errors.Is(err, ErrEvsErased) {
		t.Fatalf("an export over a diff of an erased file: %v", err)
	}
	if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an export that ended has a HEAD: %v", err)
	}
}

// An export becomes a repository only once everything else of it is on the disk to stay: one whose drive takes the last of
// it no more, as when it was pulled out, is none, and each object was synced whole.
func TestEvsExportIsNoRepositoryBeforeTheDiskHoldsIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "synced.git")
	writer, err := newEvsGitObjectWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := writer.files.(*evsGitDirectoryFiles)
	syncedByteCounts := []int64{}
	files.syncFile = func(file *os.File) error {
		info, err := file.Stat()
		if err == nil {
			syncedByteCounts = append(syncedByteCounts, info.Size())
		}
		return err
	}
	oid, err := writer.write(evsGitBlobKind, []byte("kept in place of the repo\n"))
	if err != nil {
		t.Fatal(err)
	}
	hexOid := hex.EncodeToString(oid[:])
	object, err := os.Stat(filepath.Join(dir, "objects", hexOid[:2], hexOid[2:]))
	if err != nil || len(syncedByteCounts) != 1 || syncedByteCounts[0] != object.Size() {
		t.Fatalf("the object's syncs, by the bytes it held: %v, %v", syncedByteCounts, err)
	}
	if err := writer.setRef("refs/heads/main", oid); err != nil {
		t.Fatal(err)
	}
	gone := errors.New("the drive is gone")
	files.syncFolder = func(string) error {
		if _, err := os.Stat(filepath.Join(dir, "packed-refs")); err != nil {
			t.Errorf("the last sync comes before the refs: %v", err)
		}
		return gone
	}
	if err := writer.finish(); !errors.Is(err, gone) {
		t.Fatalf("an export whose drive went: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "HEAD")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("it is a repository all the same: %v", err)
	}
	files.syncFolder = evsExportSyncFolder
	if err := writer.finish(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "HEAD")); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "objects", "tmp-*")); len(left) != 0 {
		t.Errorf("left beside the objects: %v", left)
	}
}

// An export ends only once the disk holds the name that makes it a repository: a power failure after its word left a
// folder that git took for none, and the next export into it removed it all. One whose drive does not take that name
// is no repository, and an export into its folder makes it anew.
func TestEvsExportEndsOnceTheDiskHoldsItsHead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ended.git")
	headAt := filepath.Join(dir, "HEAD")
	begin := func() *evsGitObjectWriter {
		writer, err := newEvsGitObjectWriter(dir)
		if err != nil {
			t.Fatal(err)
		}
		oid, err := writer.write(evsGitBlobKind, []byte("kept in place of the repo\n"))
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.setRef("refs/heads/main", oid); err != nil {
			t.Fatal(err)
		}
		return writer
	}
	// whether HEAD stood as each sync of the folder began
	headStood := []bool{}
	gone := errors.New("the drive is gone")
	writer := begin()
	writer.files.(*evsGitDirectoryFiles).syncFolder = func(string) error {
		_, err := os.Lstat(headAt)
		headStood = append(headStood, err == nil)
		if err == nil {
			return gone
		}
		return nil
	}
	if err := writer.finish(); !errors.Is(err, gone) {
		t.Errorf("an export whose drive went before it took HEAD: %v", err)
	}
	if !slices.Equal(headStood, []bool{false, true}) {
		t.Errorf("whether HEAD stood at each sync: %v", headStood)
	}
	if _, err := os.Lstat(headAt); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("it is a repository all the same: %v", err)
	}
	if err := begin().finish(); err != nil {
		t.Fatal(err)
	}
	if head, err := os.ReadFile(headAt); err != nil || string(head) != "ref: refs/heads/main\n" {
		t.Errorf("made anew: %q %v", head, err)
	}
}
