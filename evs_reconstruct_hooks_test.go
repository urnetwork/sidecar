//go:build sidecar_testhooks && (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// How often a device opens a file's content for one read.

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device names each file content it opens by its own id and the content's oid, once per read: a listing and a read of
// the version alone open none.
func TestEvsReconstructNamesWhatADeviceOpens(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "a.txt", "alpha\n", false)
	world.write(t, "b.txt", "beta\n", false)
	opened := []string{}
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "evs.reconstruct.opened" {
			opened = append(opened, key)
		}
	}})
	defer SetTestHooks(nil)

	if _, err := world.repo.List(t.Context(), &EvsReadArgs{}); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 0 {
		t.Fatalf("a listing opened %q", opened)
	}
	out, err := world.access(false).Search(t.Context(), &RgArgs{Args: []string{"beta", "ur://fixture/repo/b.txt"}})
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("the search failed: %v", err)
	}
	// git hash-object of "beta\n"
	want := world.reader.client.args.Identity().SidecarId.String() + ":65b2df87f7df3aeedef04be96703e55ac19c2cfb"
	if !slices.Equal(opened, []string{want}) || !testBarrierKeyPattern.MatchString(want) {
		t.Errorf("one read opened %q, wanted %q", opened, want)
	}
}

// A search whose repo moves under it asks for no file at the head it is about to leave, and opens none: a head that moves
// right as a search comes to its file, once every step before has read the old one, costs neither.
func TestRgEvsOpensNothingForAHeadThatMoved(t *testing.T) {
	// a search on a device of its own, with a push landing as it checks its file's grant for the time numbered moveAt: how
	// often it checked that before it first asked the store for the file, and how often it asked for it and opened it
	search := func(moveAt int) (int, int, int) {
		world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
		world.write(t, "b.txt", "beta\n", false)
		listing, err := world.repo.List(t.Context(), &EvsReadArgs{})
		if err != nil {
			t.Fatal(err)
		}
		checked, checkedBefore, asked, opened := 0, 0, 0, 0
		file := world.writer.world.tokens("b.txt").Bytes()
		world.writer.world.beforeRead = func(read *protocol.EvsReadRequest) {
			// the newest version is asked for; its records are fetched by the version that came
			if slices.ContainsFunc(read.GetPaths(), func(path *protocol.EvsReadPath) bool {
				return path.GetVersion() == 0 && slices.ContainsFunc(path.GetTokenPaths(), func(source *protocol.EvsSourcePath) bool {
					return bytes.Equal(bytes.Join(source.GetTokenPath(), nil), file)
				})
			}) {
				if asked == 0 {
					checkedBefore = checked
				}
				asked += 1
			}
		}
		access := world.access(false)
		access.Repos[0].Allow = func(_ string, name string) bool {
			if name != "b.txt" {
				return true
			}
			checked += 1
			if checked == moveAt {
				world.write(t, "c.txt", "gamma\n", false)
				if _, err := world.repo.readHeadAlone(t.Context(), listing.RefId, true); err != nil {
					t.Error(err)
				}
			}
			return true
		}
		SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
			// git hash-object of "beta\n"
			if name == "evs.reconstruct.opened" && strings.HasSuffix(key, ":65b2df87f7df3aeedef04be96703e55ac19c2cfb") {
				opened += 1
			}
		}})
		defer SetTestHooks(nil)
		out, err := access.Search(t.Context(), &RgArgs{Args: []string{"beta", "ur://fixture/repo/b.txt"}})
		if err != nil || out.ExitCode != 0 {
			t.Fatalf("the search answered %+v: %v", out, err)
		}
		return checkedBefore, asked, opened
	}
	last, asked, opened := search(0)
	if last == 0 || asked != 1 || opened != 1 {
		t.Fatalf("a search of one file checked its grant %d times, asked for it %d times and opened it %d times", last, asked, opened)
	}
	if checked, asked, opened := search(last); checked <= last || asked != 1 || opened != 1 {
		t.Fatalf("a search a push crossed as it came to the file asked for it %d times and opened it %d times, the push at check %d of %d", asked, opened, last, checked)
	}
}
