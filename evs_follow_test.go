//go:build !ios_extension && !sidecar_http

package sidecar

// EvsRepo.FollowFolder (DESIGN-COMPUTE.md §58.5.1; WASM-15) on the push stand-in of evs_plan_test.go, whose pushes are
// made by the real writer and served with the world's log, beside the lease stand-in of evs_subscribe_test.go.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer of a world that takes subscriptions.
func newEvsFollowTestWriter(t *testing.T) *evsTestWriter {
	leases := newEvsTestLeases(nil)
	writer := newEvsTestWriterThrough(t, func(server http.Handler) http.Handler {
		leases.next = server
		return leases
	})
	leases.world = writer.world
	return writer
}

// Writes files by their paths in one push, "" removing one.
func (self *evsTestWriter) writeTogether(t *testing.T, pathContents map[string]string) {
	t.Helper()
	writes := []*EvsPathWrite{}
	for path, content := range pathContents {
		self.server.know(path)
		write := &EvsPathWrite{Path: path, Remove: content == ""}
		if content != "" {
			write.Content = bytes.NewReader([]byte(content))
		}
		writes = append(writes, write)
	}
	slices.SortFunc(writes, func(a *EvsPathWrite, b *EvsPathWrite) int { return strings.Compare(a.Path, b.Path) })
	before, _ := self.world.head()
	if _, err := self.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: writes}); err != nil {
		t.Fatal(err)
	}
	if after, _ := self.world.head(); after != before+1 {
		t.Fatalf("the files were written in %d pushes", after-before)
	}
}

func (self *evsTestWriter) mustWrite(t *testing.T, path string, content string) {
	t.Helper()
	bytesOf := []byte(content)
	if content == "" {
		bytesOf = nil
	}
	if _, err := self.write(t, path, bytesOf); err != nil {
		t.Fatal(err)
	}
}

// Removes a folder with what is in it. The stand-in marks the folder alone, and evs's fold everything under it.
func (self *evsTestWriter) removeFolder(t *testing.T, folder string) {
	t.Helper()
	self.mustWrite(t, folder, "")
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	marker := self.world.paths[folder].removal
	for path, state := range self.world.paths {
		if !strings.HasPrefix(path, folder+"/") || state.removal != nil {
			continue
		}
		state.newest += 1
		state.removal = &protocol.EvsRemovalMarker{PushId: marker.GetPushId(), RemovalVersion: marker.GetRemovalVersion(), PathVersion: state.newest}
		if state.removals == nil {
			state.removals = map[uint64]*protocol.EvsRemovalMarker{}
		}
		state.removals[state.newest], state.rows = state.removal, nil
	}
}

func (self *evsTestWriter) follow(t *testing.T, folder string, since string) *evsFolderFollower {
	t.Helper()
	follower, err := self.repo.FollowFolder(t.Context(), &EvsFollowArgs{Folder: folder, Since: since})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(follower.Close)
	return follower.(*evsFolderFollower)
}

// What the follower tells next, as text.
func (self *evsFolderFollower) told(t *testing.T) []string {
	t.Helper()
	changes, err := self.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, change := range changes.Changes {
		texts = append(texts, map[EvsFolderOp]string{EvsFolderCreated: "created ", EvsFolderWritten: "written ", EvsFolderRemoved: "removed "}[change.Op]+change.Path)
	}
	if changes.Rescan {
		texts = append(texts, "rescan")
	}
	return texts
}

func (self *evsFolderFollower) wants(t *testing.T, what string, want ...string) {
	t.Helper()
	if got := self.told(t); !slices.Equal(got, want) {
		t.Errorf("%s was told as %q, want %q", what, got, want)
	}
}

// Each file that a push created, wrote or removed is told by its name below the folder, whatever made its folder, and
// nothing of a folder beside it. A folder that is removed is told as its files, and a rename as both.
func TestEvsFollowNamesWhatAPushChanged(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/a", "one")
	writer.mustWrite(t, "docs/deep/b", "one")
	writer.mustWrite(t, "docs-of-others/c", "one")
	follower := writer.follow(t, "docs", "")
	root := writer.follow(t, "", "")
	follower.wants(t, "what was there before")

	writer.mustWrite(t, "docs/a", "two")
	follower.wants(t, "a written file", "written a")
	writer.mustWrite(t, "docs/new", "one")
	follower.wants(t, "a new file", "created new")
	writer.mustWrite(t, "docs/deep/er/d", "one")
	follower.wants(t, "a file in a new folder", "created deep/er/d")
	writer.mustWrite(t, "docs-of-others/c", "two")
	follower.wants(t, "a file beside the folder")
	writer.writeTogether(t, map[string]string{"docs/new": "", "docs/newer": "one"})
	follower.wants(t, "a renamed file", "removed new", "created newer")
	writer.removeFolder(t, "docs/deep")
	follower.wants(t, "a removed folder", "removed deep/b", "removed deep/er/d")
	writer.mustWrite(t, "docs/deep/b", "again")
	follower.wants(t, "a file made again", "created deep/b")
	writer.removeFolder(t, "docs")
	follower.wants(t, "the folder itself, removed", "removed a", "removed deep/b", "removed newer")
	writer.mustWrite(t, "docs/a", "three")
	follower.wants(t, "the folder itself, made again", "created a")

	root.wants(t, "the whole ref, read at once",
		"written docs/a", "created docs/new", "created docs/deep/er/d", "written docs-of-others/c", "removed docs/new", "created docs/newer",
		"removed docs/deep/b", "removed docs/deep/er/d", "created docs/deep/b", "removed docs/a", "removed docs/deep/b", "removed docs/newer", "created docs/a")
}

// A folder that isn't there yet is followed, and a file isn't.
func TestEvsFollowBeginsBeforeItsFolder(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/a", "one")
	follower := writer.follow(t, "drafts/today", "")
	writer.mustWrite(t, "drafts/today/x", "one")
	follower.wants(t, "the first file", "created x")
	if _, err := writer.repo.FollowFolder(t.Context(), &EvsFollowArgs{Folder: "docs/a"}); !errors.Is(err, ErrEvsFollowFile) {
		t.Errorf("following a file: %v", err)
	}
}

// From each change on, a follower gets exactly what came after it, also from the middle of a push of several files. The
// name of a file that is gone is in the push that created it alone, so from a point between the two its removal is a
// rescan.
func TestEvsFollowGoesOnAfterEachChange(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/before", "one")
	first := writer.follow(t, "docs", "")
	writer.writeTogether(t, map[string]string{"docs/a": "one", "docs/b": "one", "docs/c": "one"})
	writer.mustWrite(t, "docs/a", "two")
	writer.writeTogether(t, map[string]string{"docs/b": "", "docs/d": "one"})
	all, err := first.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	texts := func(changes []*EvsFolderChange) []string {
		texts := []string{}
		for _, change := range changes {
			texts = append(texts, fmt.Sprint(change.Op, " ", change.Path))
		}
		return texts
	}
	if len(all.Changes) != 6 || all.Rescan {
		t.Fatalf("it was told %v", texts(all.Changes))
	}
	// docs/b is created in the first push, whose last change is the third, and removed by the fifth change
	const createdThrough, removed = 2, 4
	for i, change := range all.Changes {
		after, err := writer.follow(t, "docs", change.Since).Next(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		want, rescan := texts(all.Changes[i+1:]), createdThrough <= i && i <= removed
		if rescan {
			want = texts(all.Changes[min(i+1, removed):removed])
		}
		if got := texts(after.Changes); after.Rescan != rescan || !slices.Equal(got, want) {
			t.Errorf("after change %d it was told %v, a rescan %t, want %v, %t", i, got, after.Rescan, want, rescan)
		}
	}
}

// What can't be named is a rescan, and what changes after it is named again: a file that was removed while nobody
// followed, and more pushes than one read names. A point that a program made up is one too, without an alarm on whoever
// signed the log.
func TestEvsFollowTellsWhatItCannotName(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/a", "one")
	writer.mustWrite(t, "docs/b", "one")
	since := writer.follow(t, "docs", "").point.String()
	writer.mustWrite(t, "docs/a", "")
	// this device lists the folder without the file, so nothing it holds names that any more
	writer.follow(t, "docs", "")
	late := writer.follow(t, "docs", since)
	late.wants(t, "a file removed unseen", "rescan")
	writer.mustWrite(t, "docs/b", "")
	late.wants(t, "a file removed after the rescan", "removed b")

	late.pushCount = 2
	for _, path := range []string{"docs/c", "docs/d", "docs/e"} {
		writer.mustWrite(t, path, "one")
	}
	late.wants(t, "three pushes where two are named", "rescan")
	writer.mustWrite(t, "docs/c", "")
	late.wants(t, "a file removed after the many", "removed c")

	events := len(*writer.test.events)
	head, _ := writer.world.head()
	forged := hex.EncodeToString(evsTestBytes("made up", 32))
	for _, made := range []string{fmt.Sprintf("%d-%s", head-1, forged), fmt.Sprintf("%d-%s", head+7, forged)} {
		writer.follow(t, "docs", made).wants(t, "a made-up point", "rescan")
	}
	if len(*writer.test.events) != events {
		t.Errorf("a made-up point raised %+v", (*writer.test.events)[events:])
	}
	for _, made := range []string{"7", "seven-" + forged, "7-" + forged[2:], "7-" + forged + "-0", "7-" + forged + "-1-1", "-7-" + forged} {
		if _, err := writer.repo.FollowFolder(t.Context(), &EvsFollowArgs{Folder: "docs", Since: made}); !errors.Is(err, ErrEvsFollowSince) {
			t.Errorf("following from %q: %v", made, err)
		}
	}
}

// A folder that was removed and made again while nobody followed is a rescan: its listing has the files of the new one
// alone, and nobody told which the old one had.
func TestEvsFollowKnowsNoFolderFromAfterItsRemoval(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/deep/a", "one")
	writer.mustWrite(t, "docs/deep/b", "one")
	since := writer.follow(t, "docs", "").point.String()
	writer.removeFolder(t, "docs/deep")
	writer.mustWrite(t, "docs/deep/a", "two")
	late := writer.follow(t, "docs", since)
	late.wants(t, "a folder that was made anew unseen", "rescan")
	writer.removeFolder(t, "docs/deep")
	late.wants(t, "the same folder, removed after the rescan", "removed deep/a")
}

// A push whose record evs no longer has is a rescan, and one that it can't serve for now is read again, with nothing
// told twice or left out.
func TestEvsFollowReadsAPushAgain(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/a", "one")
	follower := writer.follow(t, "docs", "")
	writer.mustWrite(t, "docs/a", "")
	writer.mustWrite(t, "docs/b", "one")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if changes, err := follower.Next(ctx); err == nil || len(changes.Changes) != 0 {
		t.Fatalf("a read that was given up told %+v, %v", changes, err)
	}
	follower.wants(t, "the same, read again", "removed a", "created b")

	writer.mustWrite(t, "docs/c", "one")
	writer.world.stateLock.Lock()
	writer.world.missingRecords = true
	writer.world.stateLock.Unlock()
	follower.wants(t, "a push without its record", "rescan")
}

// Names are opened in the epoch of the push that wrote them, across a move of the path epoch, which itself is nothing.
func TestEvsFollowCrossesAPathEpoch(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/a", "one")
	writer.mustWrite(t, "docs/b", "one")
	follower := writer.follow(t, "docs", "")
	writer.mustWrite(t, "docs/c", "one")
	writer.gkm.newest = 2
	writer.world.cutOver(2)
	writer.world.copyAll()
	writer.mustWrite(t, "docs/d", "one")
	writer.mustWrite(t, "docs/a", "")
	follower.wants(t, "what changed in two epochs", "created c", "created d", "removed a")
}

// A signer that is passed over isn't told, and what it created is still known by name.
func TestEvsFollowPassesOverASigner(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/a", "one")
	passed := true
	follower, err := writer.repo.FollowFolder(t.Context(), &EvsFollowArgs{Folder: "docs", Skip: func(signerId Id, _ uint64) bool {
		return passed && signerId == writer.world.signer.sidecarId
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	told := follower.(*evsFolderFollower)
	writer.mustWrite(t, "docs/b", "one")
	told.wants(t, "a push that is passed over")
	passed = false
	writer.mustWrite(t, "docs/b", "")
	told.wants(t, "the removal of its file", "removed b")
}

// Each change says who signed it and what its run was marked with, and the subscription says that there is one.
func TestEvsFollowSaysWhoseAChangeIs(t *testing.T) {
	writer := newEvsFollowTestWriter(t)
	writer.mustWrite(t, "docs/a", "one")
	follower := writer.follow(t, "docs", "")
	for i, tainted := range []bool{false, true} {
		written, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Tainted: tainted, Writes: []*EvsPathWrite{
			{Path: "docs/a", Content: strings.NewReader(fmt.Sprint("tainted ", tainted))}}})
		if err != nil {
			t.Fatal(err)
		}
		// evs tells whoever subscribed, the writer's own device too
		writer.test.clock.advance(time.Second)
		writer.world.hint(writer.test, uint64(100+i))
		writer.test.client.subscriber.runDue(t.Context())
		select {
		case <-follower.Changed():
		default:
			t.Error("a change gave no signal")
		}
		changes, err := follower.Next(t.Context())
		if err != nil || len(changes.Changes) != 1 {
			t.Fatalf("it was told %+v, %v", changes, err)
		}
		change := changes.Changes[0]
		if change.SignerSidecarId != writer.world.signer.sidecarId || change.Provenance == nil || change.Provenance.Tainted != tainted {
			t.Errorf("a push with tainted %t is of %s, with %+v", tainted, change.SignerSidecarId, change.Provenance)
		}
		if change.Version == 0 || change.Version != written.Version {
			t.Errorf("a push at version %d is told as one at %d", written.Version, change.Version)
		}
	}
}

// The tree gives up the files of a removed folder alone, and says where it never knew them.
func TestEvsFollowTreeKeepsNamesByFolder(t *testing.T) {
	tree := newEvsFolderTree()
	tree.empty("")
	tree.add("", "a", false)
	tree.add("", "deep", true)
	if _, all := tree.remove("deep", false, 9); all {
		t.Error("a folder that was never listed gave up its files")
	}
	tree.add("", "deep", true)
	tree.empty("deep")
	tree.add("deep", "b", false)
	tree.add("", "deeper", false)
	if files, all := tree.remove("deep", false, 9); !all || !slices.Equal(files, []string{"deep/b"}) {
		t.Errorf("the folder gave up %v, %t", files, all)
	}
	for listed, want := range map[uint64]bool{8: true, 9: false, 10: false} {
		tree.add("", "deep", true)
		tree.empty("deep")
		tree.add("deep", "b", false)
		tree.folderVersions["deep"] = listed
		if _, all := tree.remove("deep", false, 9); all != want {
			t.Errorf("a folder that was listed at %d gave up its files to a removal at 9: %t", listed, all)
		}
		tree.forget("deep")
	}
	if files, all := tree.remove("", true, 9); !all || !slices.Equal(slices.Sorted(slices.Values(files)), []string{"a", "deeper"}) {
		t.Errorf("the whole gave up %v, %t", files, all)
	}
	if _, listed := tree.folderNames[""]; !listed {
		t.Error("the removed folder isn't followed on")
	}
}
