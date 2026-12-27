//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A directory is mounted for one repo, the one its person chose: an agent can't mount another there, under another name of
// the directory either, nor move the person's mount away from it. The person's own mount of another repo takes it over, and
// the one that had it is served no more, after a new start too.
func TestEvsMountDirIsThePersons(t *testing.T) {
	git := evsTestGitRunner(t)
	store, state := newEvsTestStore(t), t.TempDir()
	open := func() *EvsMounts {
		mounts, err := NewEvsMounts(newEvsTestClient(t, http.NotFoundHandler(), store).client, state, git)
		if err != nil {
			t.Fatal(err)
		}
		if err := mounts.Load(t.Context()); err != nil {
			t.Fatal(err)
		}
		return mounts
	}
	mounts := open()
	first, second := evsTestId("the person's repo"), evsTestId("another repo")
	dir, elsewhere := t.TempDir(), t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := mounts.Add(t.Context(), first, &EvsMountArgs{Dir: dir, Person: true}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{dir, dir + "/.", link} {
		if _, err := mounts.Add(t.Context(), second, &EvsMountArgs{Dir: name, AgentLabel: "agent one"}); !errors.Is(err, ErrEvsMountDirTaken) {
			t.Errorf("an agent's mount of another repo at %s: %v", name, err)
		}
	}
	if _, ok := mounts.Get(second); ok {
		t.Error("the refused mount stands")
	}
	if mount, err := mounts.Add(t.Context(), first, &EvsMountArgs{Dir: elsewhere, AgentLabel: "agent one"}); err != nil || mount.Dir != dir || !mount.Served() {
		t.Errorf("an agent moved the person's mount: %+v %v", mount, err)
	}

	// one that names no directory, a git helper's, leaves the person's
	if mount, err := mounts.Add(t.Context(), first, &EvsMountArgs{AgentLabel: "agent one"}); err != nil || mount.Dir != dir || !mount.Served() {
		t.Errorf("a mount without a directory: %+v %v", mount, err)
	}
	for _, name := range []string{dir, dir + "/.", link} {
		if mount := mounts.MountOf(name); mount == nil || mount.RepoId != first {
			t.Errorf("the mount that %s has: %+v", name, mount)
		}
	}
	if mount := mounts.MountOf(elsewhere); mount != nil {
		t.Errorf("a directory that nobody mounted has %+v", mount)
	}

	released := []Id{}
	take := func(repoId Id, dir string) {
		released = released[:0]
		mount, err := mounts.Add(t.Context(), repoId, &EvsMountArgs{Dir: dir, Person: true, Released: func(repoId Id) { released = append(released, repoId) }})
		if err != nil || mount.Dir != dir || !mount.Served() {
			t.Fatalf("the person's own mount at %s: %+v %v", dir, mount, err)
		}
	}
	// a directory of its own that then becomes a link to the first repo's: mounted again, it says who lost theirs
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Mkdir(moved, 0o700); err != nil {
		t.Fatal(err)
	}
	if take(second, moved); len(released) != 0 {
		t.Errorf("a directory of its own released %v", released)
	}
	if err := errors.Join(os.Remove(moved), os.Symlink(dir, moved)); err != nil {
		t.Fatal(err)
	}
	if take(second, moved); !slices.Equal(released, []Id{first}) {
		t.Errorf("the link released %v", released)
	}
	if take(first, dir); !slices.Equal(released, []Id{second}) {
		t.Errorf("the first repo's own mount released %v", released)
	}
	if take(second, dir); !slices.Equal(released, []Id{first}) {
		t.Errorf("the other repo's mount released %v", released)
	}
	for _, mounts := range []*EvsMounts{mounts, open()} {
		if mount, ok := mounts.Get(first); !ok || mount.Dir != "" || mount.Served() || mount.HttpPassword() == "" {
			t.Errorf("the repo that had the directory: %+v %t", mount, ok)
		}
		if mount, ok := mounts.Get(second); !ok || mount.Dir != dir || !mount.Served() {
			t.Errorf("the repo that has it now: %+v %t", mount, ok)
		}
	}
}
