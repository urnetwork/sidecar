//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SKL-19. A clone says what it made, and one into a folder that holds something says that nothing was cloned, what stands
// there and the call that works. git's own words stay git's, and come first.
func TestGitCloneSaysWhatItDid(t *testing.T) {
	world, network := newGitTestFolderWorld(t)
	writer := newTestHarnessGitRepository(t)
	world.tool.evsOf = func(context.Context, *HarnessCall, *GitRemoteUrl) (*EvsClient, error) { return writer.test.client, nil }
	root := world.workspace.HostPath()
	put := func(name string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte("mine\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		name string
		// "" for a call of the model's own
		folder string
		argv   []string
		want   string
	}{
		{name: "the first clone", argv: []string{"clone", "lantern"},
			want: "Cloning into 'lantern'...\n[sidecar] lantern is your clone of /evs/lantern, branch main, 1 file: README.md\n"},
		{name: "the same again", argv: []string{"clone", "lantern"},
			want: "fatal: destination path 'lantern' already exists and is not an empty directory.\nexit status 128\n[sidecar] Nothing was cloned: lantern is already your clone of /evs/lantern, and nothing in it was changed. Work there\n"},
		{name: "again from a script in a folder of the network", folder: "/evs/lantern", argv: []string{"clone", "/evs/lantern"},
			want: "|fatal: destination path 'lantern' already exists and is not an empty directory.\n|[sidecar] Nothing was cloned: /tmp/lantern is already your clone of /evs/lantern, and nothing in it was changed. Work there\n"},
		{name: "a script's first", folder: "/tmp", argv: []string{"clone", "lantern", "deep/two"},
			want: "|Cloning into 'deep/two'...\n|[sidecar] deep/two is your clone of /evs/lantern, branch main, 1 file: README.md\n"},
		{name: "a folder with something else", argv: []string{"clone", "lantern", "notes"},
			want: "fatal: destination path 'notes' already exists and is not an empty directory.\nexit status 128\n[sidecar] Nothing was cloned: the folder notes of your workspace holds a.txt, b/. Another folder: git clone lantern notes-3\n"},
		{name: "the clone of another", argv: []string{"clone", "lantern", "lamp"},
			want: "fatal: destination path 'lamp' already exists and is not an empty directory.\nexit status 128\n[sidecar] Nothing was cloned: lamp is your clone of /evs/house. Another folder: git clone lantern lamp-2\n"},
	} {
		if step.name == "a folder with something else" {
			put("notes/a.txt")
			put("notes/b/c.txt")
			put("notes-2/d.txt")
			world.clone(network, "house", "lamp")
		}
		if answer, err := world.streams(step.folder, step.argv...); err != nil || answer != step.want {
			t.Errorf("%s: %v\n%q\nnot %q", step.name, err, answer, step.want)
		}
	}
	if status, err := world.streams("/tmp", "-C", "lantern", "status", "--short"); err != nil || status != "||" {
		t.Errorf("a script's git says more than git does: %q, %v", status, err)
	}
}

// A repository with no commit yet has no files to name.
func TestGitCloneOfAnEmptyRepository(t *testing.T) {
	world, _ := newGitTestFolderWorld(t)
	want := "Cloning into 'lantern'...\nwarning: You appear to have cloned an empty repository.\n[sidecar] lantern is your clone of /evs/lantern, branch main, which has no commit yet\n"
	if answer, err := world.streams("", "clone", "lantern"); err != nil || answer != want {
		t.Errorf("%v\n%q\nnot %q", err, answer, want)
	}
}

// Up to six names, then how many files each folder has. A name that could be read as our own words is quoted.
func TestGitNoteFiles(t *testing.T) {
	many := []string{"README.md"}
	for i := range 380 {
		many = append(many, "src/"+strings.Repeat("a", i+1))
	}
	for i := range 31 {
		many = append(many, "docs/"+strings.Repeat("a", i+1))
	}
	for want, names := range map[string][]string{
		"1 file: mast.md":                                 {"mast.md"},
		"3 files: README.md, notes.md, src/":              {"README.md", "src/a.go", "notes.md"},
		"412 files: src/ 380, docs/ 31, README.md":        many,
		"8 files: a/ 2, b, c, d, e, f and 1 more":         {"a/1", "a/2", "b", "c", "d", "e", "f", "g"},
		"2 files: \"a. Nothing was cloned: b\", größe.md": {"größe.md", "a. Nothing was cloned: b"},
	} {
		if text := gitNoteFiles(names); text != want {
			t.Errorf("%q, not %q", text, want)
		}
	}
}

// What a call answers, and for a script its standard output, its standard error and what we say, with bars between them.
func (self *gitTestToolWorld) streams(folder string, argv ...string) (string, error) {
	self.t.Helper()
	result, err := self.result(folder, argv...)
	if err != nil {
		return "", err
	}
	if folder != "" {
		return result.Text + "|" + result.diagnostics + "|" + result.said, nil
	}
	return result.Text, nil
}
