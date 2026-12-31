//go:build unix && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Every file and link below directory with what is in it, its mode and when it was written.
func testFolderBytes(t *testing.T, directory string) map[string]string {
	t.Helper()
	held := map[string]string{}
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		content := []byte{}
		if entry.Type().IsRegular() {
			if content, err = os.ReadFile(name); err != nil {
				return err
			}
		}
		held[strings.TrimPrefix(name, directory)] = info.Mode().String() + " " + info.ModTime().String() + "\n" + string(content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// Runs the git that ur has in it, as the daemon does for a script.
func testOwnGit(t *testing.T, directory string, args ...string) {
	t.Helper()
	files, closeFiles, err := NewGitOsFileSystem(directory, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	result := GitRun(t.Context(), &GitRunArgs{FileSystem: files, Dir: directory, Settings: DefaultGitSettings(), Args: args, Committer: &GitCommitter{ClientId: Id{1}, Name: "person"}})
	if result.ExitCode != 0 {
		t.Fatalf("git %s: exit %d: %s", strings.Join(args, " "), result.ExitCode, result.Stderr)
	}
}

// After a start of the daemon nobody knew that git writes a repository, and `git status` in its folder took the clone there for
// an old export: it was deleted, with a commit that wasn't pushed, a changed file and a new one. The same went for a clone of a
// repository that is one of files now, and for whatever was added to an export. A folder is removed only where all that is in it
// is the export's; else the command says which folder stays, and not a byte of it changes.
func TestAScriptNeverRemovesWhatIsOnlyInItsCopy(t *testing.T) {
	git := func(t *testing.T, directory string, args ...string) { threadTestGit(t, directory, args...) }
	clone := func(t *testing.T, directory string) {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		git(t, directory, "init", "-q")
		threadTestWrite(t, directory, "a.txt", "one\n")
		threadTestWrite(t, directory, ".gitignore", "local.env\n")
		git(t, directory, "add", ".")
		git(t, directory, "commit", "-q", "-m", "not pushed")
		threadTestWrite(t, directory, "a.txt", "stashed\n")
		git(t, directory, "stash", "-q")
		threadTestWrite(t, directory, "a.txt", "changed\n")
		threadTestWrite(t, directory, "new.txt", "untracked\n")
		threadTestWrite(t, directory, "local.env", "ignored\n")
	}
	for _, one := range []struct {
		name string
		// What the device holds of the repository's mode, "" where it doesn't know.
		mode string
		// Whether an export was made there first, as one of the version before.
		isExport bool
		// Whether git goes on in the folder as it is, and nothing is refused.
		isClone bool
		change  func(t *testing.T, directory string)
	}{
		{name: "a clone, its mode unknown", isClone: true, change: clone},
		{name: "a clone of a Git repository", mode: scriptRefModeGit, isClone: true, change: clone},
		{name: "half a clone of a Git repository", mode: scriptRefModeGit, change: func(t *testing.T, directory string) {
			if err := os.MkdirAll(filepath.Join(directory, ".git", "objects"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a clone of what is one of files now", mode: scriptRefModeFile, change: clone},
		{name: "half a clone", change: func(t *testing.T, directory string) {
			if err := os.MkdirAll(filepath.Join(directory, ".git", "objects"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "files alone", change: func(t *testing.T, directory string) {
			if err := os.MkdirAll(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			threadTestWrite(t, directory, "new.txt", "mine\n")
		}},
		{name: "an export with a commit", isExport: true, change: func(t *testing.T, directory string) {
			threadTestWrite(t, directory, "src/a.go", "package a // mine\n")
			testOwnGit(t, directory, "commit", "-am", "mine")
			testOwnGit(t, directory, "reset", "--hard", "HEAD~1")
		}},
		{name: "an export with a staged file", isExport: true, change: func(t *testing.T, directory string) {
			threadTestWrite(t, directory, "new.txt", "mine\n")
			testOwnGit(t, directory, "add", "new.txt")
			if err := os.Remove(filepath.Join(directory, "new.txt")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "an export with a changed file", isExport: true, change: func(t *testing.T, directory string) {
			threadTestWrite(t, directory, "src/a.go", "package a // mine\n")
		}},
		{name: "an export with an ignored file", isExport: true, change: func(t *testing.T, directory string) {
			if err := os.MkdirAll(filepath.Join(directory, ".git", "info"), 0o700); err != nil {
				t.Fatal(err)
			}
			threadTestWrite(t, directory, ".git/info/exclude", "local.env\n")
			threadTestWrite(t, directory, "local.env", "mine\n")
		}},
		{name: "an export with a tag", isExport: true, change: func(t *testing.T, directory string) { testOwnGit(t, directory, "tag", "mine") }},
		{name: "an export with a branch", isExport: true, change: func(t *testing.T, directory string) { testOwnGit(t, directory, "branch", "mine") }},
	} {
		world := newTestContentWorld(t)
		files := newTestScriptFiles(world.repoId, world.reader(t, world.signer.sidecarId).client.Repo(world.repoId))
		files.copies = t.TempDir()
		files.network.(*harnessEvsRepoNetwork).remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
			return map[Id]EvsRepoRemote{world.repoId: {RefMode: one.mode}}
		}
		params := &ScriptCopyParams{RepoId: world.repoId}
		directory := filepath.Join(files.copies, world.repoId.String())
		if one.isExport {
			made, err := files.copy(t.Context(), params)
			if err != nil || made.Refusal != nil || made.Directory != directory {
				t.Fatalf("%s: an export: %+v, %v", one.name, made, err)
			}
			testOwnGit(t, directory, "reset", "--hard")
			world.push(&evsTestChange{path: "src/a.go", content: []byte("package a // three\n")})
		}
		one.change(t, directory)
		before := testFolderBytes(t, files.copies)
		way, err := files.copy(t.Context(), params)
		if one.isClone && (err != nil || *way != ScriptCopyReply{Directory: directory}) {
			t.Errorf("%s: %+v, %v", one.name, way, err)
		}
		if !one.isClone && (err != nil || way.Refusal == nil || way.Refusal.Kind != ScriptDenied || !strings.Contains(way.Refusal.Text, directory)) {
			t.Errorf("%s: %+v, %v", one.name, way, err)
		}
		after := testFolderBytes(t, files.copies)
		for name, content := range before {
			if after[name] != content {
				t.Errorf("%s: %q was %q and is %q", one.name, name, content, after[name])
			}
		}
		if len(after) != len(before) {
			t.Errorf("%s: %d names were there, and %d are", one.name, len(before), len(after))
		}
	}
}

// An export that nobody added anything to is made again once the repository has moved, after git has worked in it, and
// nothing is left beside it. One from before its objects were counted goes too.
func TestAnExportAloneIsMadeAgain(t *testing.T) {
	for _, isOld := range []bool{false, true} {
		world := newTestContentWorld(t)
		files := newTestScriptFiles(world.repoId, world.reader(t, world.signer.sidecarId).client.Repo(world.repoId))
		files.copies = t.TempDir()
		params := &ScriptCopyParams{RepoId: world.repoId}
		// what a stop left of an earlier one
		if err := os.MkdirAll(filepath.Join(files.copies, world.repoId.String()+scriptCopyPartSuffix, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		for version, content := range []string{"package a // two\n", "package a // three\n", "package a // four\n"} {
			if 0 < version {
				world.push(&evsTestChange{path: "src/a.go", content: []byte(content)})
			}
			made, err := files.copy(t.Context(), params)
			if err != nil || made.Refusal != nil || !made.History || !made.Reset {
				t.Fatalf("version %d, old mark %t: %+v, %v", version, isOld, made, err)
			}
			testOwnGit(t, made.Directory, "reset", "--hard")
			testOwnGit(t, made.Directory, "status")
			testOwnGit(t, made.Directory, "log", "--oneline")
			if held, err := os.ReadFile(filepath.Join(made.Directory, "src", "a.go")); err != nil || string(held) != content {
				t.Errorf("version %d, old mark %t: %q, %v", version, isOld, held, err)
			}
			if isOld {
				mark := filepath.Join(made.Directory, ".git", scriptHistoryName)
				held, err := os.ReadFile(mark)
				if err != nil {
					t.Fatal(err)
				}
				number, _, _ := strings.Cut(string(held), " ")
				if err := os.WriteFile(mark, []byte(number), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if entries, err := os.ReadDir(files.copies); err != nil || len(entries) != 1 {
				t.Errorf("version %d, old mark %t: beside it %v, %v", version, isOld, entries, err)
			}
			if again, err := files.copy(t.Context(), params); err != nil || again.Refusal != nil || again.Reset {
				t.Errorf("version %d, old mark %t, standing still: %+v, %v", version, isOld, again, err)
			}
		}
	}
}

// While its mode wasn't known a Git repository was given an export of its history, and git worked on in that as in a clone,
// where nothing can be pushed from. Once the mode is known the export gives way to a clone.
func TestAnExportGivesWayToAClone(t *testing.T) {
	world := newTestContentWorld(t)
	files := newTestScriptFiles(world.repoId, world.reader(t, world.signer.sidecarId).client.Repo(world.repoId))
	files.copies = t.TempDir()
	params := &ScriptCopyParams{RepoId: world.repoId}
	made, err := files.copy(t.Context(), params)
	if err != nil || !made.History {
		t.Fatalf("an export: %+v, %v", made, err)
	}
	testOwnGit(t, made.Directory, "reset", "--hard")
	files.network = &scriptGitNetwork{harnessDesignNetwork: files.network, gitId: world.repoId}
	change := &ScriptSaveParams{RepoId: world.repoId, Changes: []*ScriptChange{{Path: "new.txt", Content: []byte("mine\n")}}}
	if saved, err := files.save(t.Context(), change); err != nil || saved.Refusal == nil || saved.Refusal.Kind != ScriptUncopied {
		t.Errorf("a change while the export stands: %+v, %v", saved, err)
	}
	if way, err := files.copy(t.Context(), params); err != nil || way.Refusal != nil || !way.Clone || way.History {
		t.Errorf("the way for a clone: %+v, %v", way, err)
	}
	if left, err := os.ReadDir(files.copies); err != nil || len(left) != 0 {
		t.Errorf("the export's place holds %v, %v", left, err)
	}
}
