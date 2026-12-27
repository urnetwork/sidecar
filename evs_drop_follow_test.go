//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A drop that follows a file's renames (evs_drop_follow.go; FS-93), over git pushes of a real publisher.

package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A git publisher whose client reaches the drop routes, every dry run's lists taken as they are.
type evsTestFollowDrops struct {
	*evsTestPublisher
	tip *EvsGitOid
}

func newEvsTestFollowDrops(t *testing.T) *evsTestFollowDrops {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	match := true
	server := &evsTestDropServer{writer: publisher.writer, listMatch: &match}
	client := publisher.writer.test.client
	client.args.Transport = &evsTestTransport{handler: server}
	client.http.transport = wrapSidecarApiTransport(client.args.Transport)
	return &evsTestFollowDrops{evsTestPublisher: publisher}
}

// Pushes a commit of files on the last one, and on others.
func (self *evsTestFollowDrops) push(files map[string]string, others ...EvsGitOid) EvsGitOid {
	self.t.Helper()
	parents := []EvsGitOid{}
	if self.tip != nil {
		parents = append(parents, *self.tip)
	}
	commit := self.commit(files, append(parents, others...)...)
	if _, err := self.publish("main", &commit); err != nil {
		self.t.Fatal(err)
	}
	self.tip = &commit
	return commit
}

// The dry run of paths, as "path < later path: versions" of each lineage in the paths' order, and what it leaves out as
// "path < later path: reason".
func (self *evsTestFollowDrops) dryRun(follow bool, paths ...string) (*EvsDropPreview, []string, []string) {
	self.t.Helper()
	preview, err := self.writer.repo.DropHistoryPreview(self.t.Context(), &EvsDropPreviewArgs{Paths: paths, Follow: follow})
	if err != nil {
		self.t.Fatal(err)
	}
	taken, left := []string{}, []string{}
	count := uint64(0)
	for _, lineage := range preview.Lineages {
		taken = append(taken, fmt.Sprintf("%s < %s: %d", lineage.Path, lineage.LaterPath, lineage.DropPath.GetCount()))
		count += uint64(lineage.DropPath.GetCount())
	}
	if count != preview.VersionCount {
		self.t.Fatalf("the dry run counts %d versions of %d", preview.VersionCount, count)
	}
	for _, out := range preview.LeftOut {
		left = append(left, fmt.Sprintf("%s < %s: %s", out.Path, out.LaterPath, out.Reason))
	}
	slices.Sort(taken)
	slices.Sort(left)
	return preview, taken, left
}

func (self *evsTestFollowDrops) want(got []string, want ...string) {
	self.t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		self.t.Fatalf("got %q, want %q", got, want)
	}
}

// A file moved twice, over folders that are gone, edited at each path, once in a merge: every earlier path is a lineage
// of the drop with its versions, and the drop's text is still the path that was named. Without follow the drop takes
// the named path alone.
func TestEvsDropFollowsRenames(t *testing.T) {
	world := newEvsTestFollowDrops(t)
	world.push(map[string]string{"first/deep/z.md": "one\n", "other.md": "o\n"})
	world.push(map[string]string{"first/deep/z.md": "two\n", "other.md": "o\n"})
	base := *world.tip
	// a branch moves the file, main goes on beside it, and the merge brings the move
	branch := world.commit(map[string]string{"second/y.md": "two\n", "other.md": "o\n"}, base)
	world.push(map[string]string{"first/deep/z.md": "two\n", "other.md": "o two\n"})
	world.push(map[string]string{"second/y.md": "two\n", "other.md": "o two\n"}, branch)
	world.push(map[string]string{"second/y.md": "three\n", "other.md": "o two\n"})
	world.push(map[string]string{"x.md": "three\n", "other.md": "o two\n"})
	world.push(map[string]string{"x.md": "four\n", "other.md": "o two\n"})

	preview, taken, left := world.dryRun(true, "x.md")
	world.want(taken, "x.md < : 2", "second/y.md < x.md: 2", "first/deep/z.md < second/y.md: 2")
	world.want(left)
	if EvsDropConfirmText(preview) != "x.md" || !slices.Contains(preview.Stays(), EvsDropFollowMoved) {
		t.Fatalf("the text %q, %q", EvsDropConfirmText(preview), preview.Stays())
	}
	for _, lineage := range preview.Lineages {
		boundary := uint32(EvsDropBoundaryRemoved)
		if lineage.Path == "x.md" {
			boundary = EvsDropBoundaryWritten
		}
		if lineage.DropPath.GetBoundary() != boundary {
			t.Errorf("%s at boundary %d", lineage.Path, lineage.DropPath.GetBoundary())
		}
	}
	preview, taken, left = world.dryRun(false, "x.md")
	world.want(taken, "x.md < : 2")
	world.want(left)
	if slices.Contains(preview.Stays(), EvsDropFollowMoved) {
		t.Fatal("a drop that follows nothing speaks of moves")
	}
}

// A copy is a file of its own: following it finds nothing, and following the file it was made of doesn't take it. Of
// two files created from one that was moved, one is that file and the other a copy.
func TestEvsDropFollowLeavesCopies(t *testing.T) {
	world := newEvsTestFollowDrops(t)
	world.push(map[string]string{"a.md": "same\n"})
	world.push(map[string]string{"a.md": "same\n", "copy.md": "same\n"})
	_, taken, left := world.dryRun(true, "copy.md")
	world.want(taken, "copy.md < : 1")
	world.want(left)
	world.push(map[string]string{"moved.md": "same\n", "twin.md": "same\n", "copy.md": "same\n"})
	_, taken, left = world.dryRun(true, "moved.md")
	world.want(taken, "moved.md < : 1", "a.md < moved.md: 1")
	world.want(left)
	_, taken, left = world.dryRun(true, "twin.md")
	world.want(taken, "twin.md < : 1")
	world.want(left)
}

// A path that another file has used, after the move or before the file came to it, is left out by name with the reason,
// and the file is followed on past it. Named itself, it is dropped whole.
func TestEvsDropFollowLeavesAReusedPath(t *testing.T) {
	world := newEvsTestFollowDrops(t)
	world.push(map[string]string{"start.md": "mine\n", "between.md": "another's\n", "k.md": "k\n"})
	world.push(map[string]string{"start.md": "mine\n", "k.md": "k\n"})
	world.push(map[string]string{"between.md": "mine\n", "k.md": "k\n"})
	world.push(map[string]string{"end.md": "mine\n", "k.md": "k\n"})
	_, taken, left := world.dryRun(true, "end.md")
	world.want(taken, "end.md < : 1", "start.md < between.md: 1")
	world.want(left, "between.md < end.md: "+EvsDropLeftOutReused)

	world.push(map[string]string{"end.md": "mine\n", "start.md": "a new one\n", "k.md": "k\n"})
	preview, taken, left := world.dryRun(true, "end.md")
	world.want(taken, "end.md < : 1")
	world.want(left, "between.md < end.md: "+EvsDropLeftOutReused, "start.md < between.md: "+EvsDropLeftOutReused)
	if !slices.ContainsFunc(preview.Stays(), func(sentence string) bool {
		return strings.HasPrefix(sentence, "start.md, an earlier path of between.md: another file")
	}) {
		t.Fatalf("the person is told %q", preview.Stays())
	}
	_, taken, left = world.dryRun(true, "end.md", "start.md")
	world.want(taken, "end.md < : 1", "start.md < : 2")
	world.want(left, "between.md < end.md: "+EvsDropLeftOutReused)
}

// A file that was moved away and back is followed through both lives of its path, each path once. One that was moved
// and changed in one push is a new file, and its drop takes nothing of the old path.
func TestEvsDropFollowBackAndChanged(t *testing.T) {
	world := newEvsTestFollowDrops(t)
	world.push(map[string]string{"a.md": "text\n", "k.md": "k\n"})
	world.push(map[string]string{"b.md": "text\n", "k.md": "k\n"})
	world.push(map[string]string{"a.md": "text\n", "k.md": "k\n"})
	_, taken, left := world.dryRun(true, "a.md")
	world.want(taken, "a.md < : 2", "b.md < a.md: 1")
	world.want(left)
	world.push(map[string]string{"c.md": "text, changed\n", "k.md": "k\n"})
	_, taken, left = world.dryRun(true, "c.md")
	world.want(taken, "c.md < : 1")
	world.want(left)
}

// The act takes what the dry run showed: a push after it is no part of the drop, and a path left out stays out.
func TestEvsDropFollowKeepsTheDryRunsLists(t *testing.T) {
	world := newEvsTestFollowDrops(t)
	world.push(map[string]string{"old.md": "text\n", "k.md": "k\n"})
	world.push(map[string]string{"new.md": "text\n", "k.md": "k\n"})
	preview, taken, _ := world.dryRun(true, "new.md")
	world.want(taken, "new.md < : 1", "old.md < new.md: 1")
	kept := world.writer.test.client.dropPreview(world.writer.world.repoId, preview.PreviewId)
	if kept != preview || len(kept.Batches) != 1 || len(kept.Batches[0].Lineages) != 2 {
		t.Fatalf("the drop names %+v", kept)
	}
	for _, lineage := range kept.Batches[0].Lineages {
		if !slices.Contains(preview.Lineages, lineage) {
			t.Fatalf("the drop takes %s, which was not shown", lineage.Path)
		}
	}
}

// Changes the keys of main's paths, as a mapper's push and its finished copy do: later pushes name every path by new
// tokens, and what was removed before is another lineage.
func (self *evsTestFollowDrops) changePathKeys(epoch uint64) {
	self.t.Helper()
	self.writer.gkm.newest = epoch
	self.writer.world.cutOver(epoch)
	self.writer.world.copyAll()
}

// Across a change of the path keys a file is followed by pushes of both keys: a path it left after the change is in the
// drop with its versions from before it, and a life that ended before the change is left out and said, for a path that
// was found and for the one that was named. None of that life's versions is counted.
func TestEvsDropFollowAcrossAKeyChange(t *testing.T) {
	world := newEvsTestFollowDrops(t)
	world.push(map[string]string{"a.md": "draft\n", "k.md": "k\n"})
	world.push(map[string]string{"a.md": "text\n", "k.md": "k\n"})
	world.push(map[string]string{"b.md": "text\n", "k.md": "k\n"})
	world.changePathKeys(2)
	world.push(map[string]string{"a.md": "text\n", "k.md": "k\n"})
	older := "a.md < b.md: " + EvsDropLeftOutOlder
	_, taken, left := world.dryRun(true, "a.md")
	world.want(taken, "a.md < : 1", "b.md < a.md: 1")
	world.want(left, older)

	world.push(map[string]string{"c.md": "text\n", "k.md": "k\n"})
	preview, taken, left := world.dryRun(true, "c.md")
	world.want(taken, "c.md < : 1", "a.md < c.md: 1", "b.md < a.md: 1")
	world.want(left, older)
	if !slices.Contains(preview.Stays(), "a.md, an earlier path of b.md: "+EvsDropLeftOutOlder+".") {
		t.Fatalf("the person is told %q", preview.Stays())
	}
	for _, lineage := range preview.Lineages {
		epochs := []uint64{}
		for _, named := range lineage.DropPath.GetLineage() {
			epochs = append(epochs, named.GetEpoch())
		}
		want := []uint64{2}
		if lineage.Path == "b.md" {
			want = []uint64{2, 1}
		}
		if !slices.Equal(epochs, want) {
			t.Errorf("%s is dropped in the keys %v, want %v", lineage.Path, epochs, want)
		}
	}
}

// A path's versions reach the life a move ended only where they hold its removal by the move's own push: not where the
// walk stopped above it, nor by a removal of another push or a write of the same one.
func TestEvsDropFollowReachesTheMove(t *testing.T) {
	move, other := evsTestId("move"), evsTestId("other push")
	creation := &EvsHistoryVersion{Version: 1, CommitVersion: 7, PushId: move, Created: true}
	removal := &EvsHistoryVersion{Version: 3, CommitVersion: 7, PushId: move, Removed: true}
	written := &EvsHistoryVersion{Version: 2, CommitVersion: 5, PushId: other}
	if !evsDropReaches([]*EvsHistoryVersion{removal, written}, creation) {
		t.Error("the removal by the move isn't seen")
	}
	for name, versions := range map[string][]*EvsHistoryVersion{
		"no versions":               {},
		"a walk that stopped above": {{Version: 5, CommitVersion: 9, PushId: other}, {Version: 4, CommitVersion: 8, PushId: other, Created: true}},
		"another push's removal":    {{Version: 3, CommitVersion: 7, PushId: other, Removed: true}, written},
		"a write by the move":       {{Version: 3, CommitVersion: 7, PushId: move}, written},
	} {
		if evsDropReaches(versions, creation) {
			t.Errorf("%s: reaches the move", name)
		}
	}
}
