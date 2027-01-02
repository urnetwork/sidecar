//go:build unix && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// A working copy with a few files and git's own folder, or a file in its place that says where it is.
func newTestNamedCopy(t *testing.T, pointsTo string) *os.Root {
	t.Helper()
	place := t.TempDir()
	gits := scriptGitName
	if pointsTo != "" {
		gits = pointsTo
		if err := os.WriteFile(filepath.Join(place, scriptGitName), []byte("gitdir: "+pointsTo+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{gits + "/config": "as git wrote it\n", gits + "/hooks/one": "one\n", "a": "a\n", "d/b": "b\n", "d/in/c": "c\n", "d/inner/.git/config": "the inner one's\n",
		// a submodule, whose own folder of git's is in the outer one's
		"d/sub/.git": "gitdir: ../../.git/modules/sub\n", "d/sub/f": "f\n", gits + "/modules/sub/config": "the submodule's\n"} {
		at := filepath.Join(place, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(place)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// Every file and link of the copy with what it holds, git's own among them.
func testNamedCopyStands(t *testing.T, copied *os.Root) map[string]string {
	t.Helper()
	stands := map[string]string{}
	if err := filepath.WalkDir(copied.Name(), func(at string, entry fs.DirEntry, err error) error {
		name, _ := filepath.Rel(copied.Name(), at)
		if err != nil || entry.IsDir() {
			return err
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(at)
			stands[name] = "-> " + target
			return err
		}
		text, err := os.ReadFile(at)
		stands[name] = string(text)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return stands
}

// Saves one change as a script does that has read what is there, and answers why it wasn't made, "" where it was.
func testNamedSave(t *testing.T, copied *os.Root, change ScriptChange) string {
	t.Helper()
	if stat, err := scriptCopyStat(copied, change.Path); err == nil && stat.Version != nil && !change.Folder {
		change.BaseVersion = stat.Version.Version
	}
	reply, err := scriptCopySave(copied, []*ScriptChange{&change})
	if err != nil {
		return err.Error()
	}
	if reply.Refusal != nil {
		return reply.Refusal.Text
	}
	return ""
}

// A save refuses every name that git takes for its own folder, and every path that a link leads into it: on every system the same
// names, since a repository goes from one to the other, and at every depth. Nothing of the copy is changed then. Names that only
// look alike are everybody's, and so is a link itself.
func TestASaveKeepsOffWhatIsGits(t *testing.T) {
	const own = "only git changes its own files"
	type link struct{ name, to string }
	for _, one := range []struct {
		// What .git says instead of being a folder.
		pointsTo string
		links    []link
		names    []string
		// Where it may be saved.
		isFree bool
	}{
		{names: []string{".git/config", ".git/hooks/new", ".git/new/in", ".git"}},
		{names: []string{".GIT/config", ".GIT/hooks/new", ".GIT/new/in", ".GIT", ".Git/config", ".gIt/hooks/new"}},
		{names: []string{".g\u200cit/config", ".git\u200d/config", "\ufeff.git/config", "\uff0egit/config", ".g\u0130t/config"}},
		{names: []string{".git./config", ".git /config", ".git. . /config", "git~1/config", "GIT~1/hooks/new", ".git::$INDEX_ALLOCATION/config", ".GIT:x/config"}},
		{names: []string{"d/.git/config", "d/in/.GIT/config", "new/in/.git/hooks/new", "d/inner/.git/config", "d/inner/.Git/hooks/new", "d/in/.git", `d\.git\config`, `.git\config`}},
		{names: []string{"d/sub/.git", "d/sub/.GIT", "d/sub/.git/config", ".git/modules/sub/config", ".git/modules/sub/hooks/new"}},
		{links: []link{{name: "g", to: ".git"}}, names: []string{"g/config", "g/hooks/new", "g/new/in", "g/modules/sub/config"}},
		{links: []link{{name: "d/sub/g", to: "../../.git/modules/sub"}}, names: []string{"d/sub/g/config", "d/sub/g/hooks/new"}},
		{links: []link{{name: "g", to: ".GIT"}}, names: []string{"g/config", "g/hooks/new"}},
		{links: []link{{name: "d/g", to: "../.git/hooks"}}, names: []string{"d/g/one", "d/g/new", "d/g/in/new"}},
		{links: []link{{name: "g", to: "d/../.git/hooks"}}, names: []string{"g/one", "g/new"}},
		{links: []link{{name: "d/in/g", to: "../../far"}, {name: "far", to: "near"}, {name: "near", to: ".git"}}, names: []string{"d/in/g/config", "far/hooks/new", "near/config"}},
		{links: []link{{name: "g", to: "d/inner"}}, names: []string{"g/.git/config"}},
		{pointsTo: "store", names: []string{".git", "store/config", "store/hooks/one", "store/hooks/new", "store/new"}},
		{pointsTo: "d/../store", links: []link{{name: "g", to: "store"}, {name: "h", to: "store/hooks"}}, names: []string{"g/config", "h/new", "h/one", "g/modules/sub/config"}},

		{names: []string{".github/config", ".gitignore", ".gitattributes", ".gitmodules", "d/.gitkeep", "git", "git/config", "d/git", "x.git/config", ".gi/t", "git~10", "a~1"}, isFree: true},
		{links: []link{{name: "way", to: "d"}, {name: "far", to: "way/in"}}, names: []string{"way/b", "way/new", "far/c", "far/more/new", "way/sub/f", "d/sub/new"}, isFree: true},
		{pointsTo: "store", names: []string{"stores/config", "a", "d/b"}, isFree: true},
	} {
		for _, name := range one.names {
			for says, change := range map[string]ScriptChange{"write": {Path: name, Content: []byte("mine\n")}, "remove": {Path: name, Remove: true}, "remove the folder": {Path: name, Remove: true, Folder: true}} {
				copied := newTestNamedCopy(t, one.pointsTo)
				for _, link := range one.links {
					if err := copied.Symlink(link.to, link.name); err != nil {
						t.Fatal(err)
					}
				}
				before := testNamedCopyStands(t, copied)
				got := testNamedSave(t, copied, change)
				if one.isFree {
					text, err := copied.ReadFile(name)
					if got == own || says == "write" && (got != "" || err != nil || string(text) != "mine\n") || says == "remove" && !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("%s %q, links %q: answered %q, and there is %q, %v", says, name, one.links, got, text, err)
					}
					continue
				}
				if got != own {
					t.Errorf("%s %q, links %q, .git %q: answered %q, want %q", says, name, one.links, one.pointsTo, got, own)
				}
				if after := testNamedCopyStands(t, copied); !maps.Equal(after, before) {
					t.Errorf("%s %q, links %q, .git %q: left %q\nwant %q", says, name, one.links, one.pointsTo, after, before)
				}
			}
		}
	}
}

// A link that leads to one of git's files is written through nowhere, and may be removed, which leaves the file.
func TestASaveWritesThroughNoLinkToAFileOfGits(t *testing.T) {
	for _, to := range []string{".git/config", ".GIT/config", ".git/hooks/new", "other"} {
		copied := newTestNamedCopy(t, "")
		for name, to := range map[string]string{"g": to, "other": ".git/hooks/one"} {
			if err := copied.Symlink(to, name); err != nil {
				t.Fatal(err)
			}
		}
		before := testNamedCopyStands(t, copied)
		if got := testNamedSave(t, copied, ScriptChange{Path: "g", Content: []byte("mine\n")}); got != errScriptGit.Error() {
			t.Errorf("to %s: answered %q", to, got)
		}
		if after := testNamedCopyStands(t, copied); !maps.Equal(after, before) {
			t.Errorf("to %s: left %q\nwant %q", to, after, before)
		}
		if got := testNamedSave(t, copied, ScriptChange{Path: "g", Remove: true}); got != "" {
			t.Errorf("to %s: the link can't be removed, %q", to, got)
		}
		delete(before, "g")
		if after := testNamedCopyStands(t, copied); !maps.Equal(after, before) {
			t.Errorf("to %s, the link removed: left %q\nwant %q", to, after, before)
		}
	}
}

// What is looked at is what is changed. A folder on the way, or the file, that somebody swaps for a link between the two leads a
// save nowhere else: what was followed is held open, and what isn't the same any more is refused.
func TestASaveChangesWhatItLookedAt(t *testing.T) {
	swap := func(copied *os.Root, name string, to string) {
		if err := errors.Join(copied.Rename(name, "away"), copied.Symlink(to, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, one := range []struct {
		says string
		// Changes d/b, or removes it, with somebody in between.
		change func(copied *os.Root) error
		// What becomes of d/b, which is at away/b or at d/b by then.
		at, holds string
		isMoved   bool
	}{
		{says: "the folder, before the file is written", at: "away/b", holds: "mine\n", change: func(copied *os.Root) error {
			place, err := scriptCopyFollow(copied, scriptCopyGits(copied), "d/b", true, true)
			if err != nil {
				return err
			}
			defer place.Close()
			swap(copied, "d", ".git")
			_, err = place.write([]byte("mine\n"))
			return err
		}},
		{says: "the folder, before a new file is made", at: "away/b", holds: "b\n", change: func(copied *os.Root) error {
			place, err := scriptCopyFollow(copied, scriptCopyGits(copied), "d/new", true, true)
			if err != nil {
				return err
			}
			defer place.Close()
			swap(copied, "d", ".git/hooks")
			_, err = place.write([]byte("mine\n"))
			return err
		}},
		{says: "the file, before it is written", at: "away", holds: "a\n", isMoved: true, change: func(copied *os.Root) error {
			place, err := scriptCopyFollow(copied, scriptCopyGits(copied), "a", true, true)
			if err != nil {
				return err
			}
			defer place.Close()
			swap(copied, "a", ".git/config")
			_, err = place.write([]byte("mine\n"))
			return err
		}},
		{says: "the folder, before it is opened", at: "away/b", holds: "b\n", isMoved: true, change: func(copied *os.Root) error {
			info, err := copied.Lstat("d")
			if err != nil {
				return err
			}
			swap(copied, "d", ".git")
			next, err := scriptCopyEnter(copied, "d", info)
			if err == nil {
				next.Close()
			}
			return err
		}},
	} {
		copied := newTestNamedCopy(t, "")
		gits := func() string {
			settings, err := copied.ReadFile(".git/config")
			hooks, hooksErr := fs.ReadDir(copied.FS(), ".git/hooks")
			own, ownErr := fs.ReadDir(copied.FS(), ".git")
			return fmt.Sprintf("%s%d %d %v", settings, len(hooks), len(own), errors.Join(err, hooksErr, ownErr))
		}
		before := gits()
		err := one.change(copied)
		if errors.Is(err, errScriptMoved) != one.isMoved || !one.isMoved && err != nil {
			t.Errorf("%s: %v", one.says, err)
		}
		if after := gits(); after != before {
			t.Errorf("%s: git's own are %q, and were %q", one.says, after, before)
		}
		if text, err := copied.ReadFile(one.at); err != nil || string(text) != one.holds {
			t.Errorf("%s: %s holds %q, %v", one.says, one.at, text, err)
		}
	}
}
