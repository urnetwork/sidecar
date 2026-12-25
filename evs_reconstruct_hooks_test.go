//go:build sidecar_testhooks && (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// How often a device opens a file's content for one read.

import (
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

// A search whose repo moves under it opens no file at the head it is about to leave.
func TestRgEvsOpensNothingForAHeadThatMoved(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "b.txt", "beta\n", false)
	listing, err := world.repo.List(t.Context(), &EvsReadArgs{})
	if err != nil {
		t.Fatal(err)
	}
	moved := false
	access := world.access(false)
	access.Repos[0].Allow = func(_ string, name string) bool {
		if name == "b.txt" && !moved {
			moved = true
			world.write(t, "c.txt", "gamma\n", false)
			if _, err := world.repo.readHeadAlone(t.Context(), listing.RefId, true); err != nil {
				t.Error(err)
			}
		}
		return true
	}
	opened := 0
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		// git hash-object of "beta\n"
		if name == "evs.reconstruct.opened" && strings.HasSuffix(key, ":65b2df87f7df3aeedef04be96703e55ac19c2cfb") {
			opened += 1
		}
	}})
	defer SetTestHooks(nil)
	out, err := access.Search(t.Context(), &RgArgs{Args: []string{"beta", "ur://fixture/repo/b.txt"}})
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("the search a push crossed answered %+v: %v", out, err)
	}
	if !moved || opened != 1 {
		t.Fatalf("a search a push crossed opened the file %d times, the push made %t", opened, moved)
	}
}
