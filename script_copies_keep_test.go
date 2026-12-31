//go:build unix && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// An old export goes, and an old clone only where nothing in it is only there. What was used lately stays. An export went
// without a look, with what a person had put into its folder.
func TestOldScriptCopiesGoOnceNothingIsOnlyThere(t *testing.T) {
	base, now := t.TempDir(), time.Unix(1800000000, 0)
	make := func(name string, age time.Duration, history bool) {
		t.Helper()
		directory := filepath.Join(base, name)
		for _, folder := range []string{".git/objects", ".git/refs"} {
			if err := os.MkdirAll(filepath.Join(directory, folder), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		files := []string{".git/HEAD", ".git/index"}
		if history {
			files = append(files, ".git/"+scriptHistoryName)
		}
		if !strings.HasSuffix(name, "alone") {
			files = append(files, "a.txt")
		}
		for _, file := range files {
			if err := os.WriteFile(filepath.Join(directory, file), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, file := range append(files, ".git/objects", ".git/refs", ".git", ".") {
			if err := os.Chtimes(filepath.Join(directory, file), now.Add(-age), now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
	}
	const day = 24 * time.Hour
	make("run1/export-old-alone", 20*day, true)
	make("run1/export-old-and-more", 20*day, true)
	make("run1/export-new-alone", day, true)
	make("run1/export"+scriptCopyGoneSuffix, 20*day, false)
	make("run1/export"+scriptCopyPartSuffix, day, false)
	make("run2/clone-done", 20*day, false)
	make("run3/clone-unpushed", 20*day, false)
	make("person/clone-new", day, false)
	asked := []string{}
	pruneScriptCopies(t.Context(), base, now.Add(-14*day), func(directory string) bool {
		asked = append(asked, filepath.Base(directory))
		return strings.Contains(directory, "clone-done")
	})
	left, err := filepath.Glob(filepath.Join(base, "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range left {
		left[i], _ = filepath.Rel(base, left[i])
	}
	if !slices.Equal(left, []string{"person/clone-new", "run1/export-new-alone", "run1/export-old-and-more", "run1/export.part", "run3/clone-unpushed"}) || !slices.Equal(asked, []string{"export-old-and-more", "clone-done", "clone-done" + scriptCopyAwaySuffix, "clone-unpushed"}) {
		t.Errorf("left %v, asked about %v", left, asked)
	}
	if _, err := os.Stat(filepath.Join(base, "run2")); !os.IsNotExist(err) {
		t.Errorf("an empty folder stays: %v", err)
	}
}

// A clone that nobody had used for two weeks went although a file of this device was only there: git leaves it out by a rule, and
// so nothing told of it. Such a file keeps the clone. A folder that is left out whole doesn't, nor does a file that git has all the
// same. Before all of the state is deleted, the copies that hold something are named, with what it is.
func TestAFileThatGitLeavesOutKeepsItsCopy(t *testing.T) {
	const day = 24 * time.Hour
	state := t.TempDir()
	base := filepath.Join(state, scriptCopiesName, "network")
	origin := filepath.Join(t.TempDir(), "origin")
	if err := os.MkdirAll(origin, 0o700); err != nil {
		t.Fatal(err)
	}
	threadTestGit(t, origin, "init", "-q")
	threadTestWrite(t, origin, "a.txt", "one\n")
	threadTestWrite(t, origin, ".gitignore", "*.env\n/built/\n")
	threadTestWrite(t, origin, "shared.env", "of everybody\n")
	threadTestGit(t, origin, "add", "-f", ".")
	threadTestGit(t, origin, "commit", "-q", "-m", "one")
	write := func(directory string, name string, content string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(directory, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		threadTestWrite(t, directory, name, content)
	}
	held := func(directory string) string {
		words, err := scriptCopyHeld(t.Context(), directory)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(words, ", ")
	}
	wants, left := []string{}, []string{}
	for _, one := range []struct {
		name   string
		change func(directory string)
		want   string
	}{
		{name: "a-clone", change: func(string) {}},
		{name: "b-built", change: func(directory string) { write(directory, "built/out.bin", "made\n") }},
		{name: "c-env", change: func(directory string) { write(directory, "local.env", "KEY=mine\n") }, want: "local.env, which git leaves out"},
		{name: "d-env-below", change: func(directory string) {
			write(directory, "built/out.bin", "made\n")
			write(directory, "conf/dev.env", "KEY=mine\n")
		}, want: "conf/dev.env, which git leaves out"},
		{name: "e-commit", change: func(directory string) {
			write(directory, "a.txt", "two\n")
			threadTestGit(t, directory, "commit", "-q", "-am", "two")
		}, want: "commits that aren't pushed"},
		{name: "f-stash", change: func(directory string) {
			write(directory, "a.txt", "two\n")
			threadTestGit(t, directory, "stash", "-q")
		}, want: "a stash"},
		{name: "g-new", change: func(directory string) { write(directory, "new.txt", "mine\n") }, want: "changed or new files"},
	} {
		directory := filepath.Join(base, "run", one.name)
		if err := os.MkdirAll(filepath.Dir(directory), 0o700); err != nil {
			t.Fatal(err)
		}
		threadTestGit(t, filepath.Dir(directory), "clone", "-q", origin, one.name)
		one.change(directory)
		if words := held(directory); words != one.want {
			t.Errorf("%s holds %q, want %q", one.name, words, one.want)
		}
		if one.want != "" {
			wants, left = append(wants, directory+": "+one.want), append(left, one.name)
		}
	}
	named, err := ScriptCopiesAlone(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, copied := range named {
		texts = append(texts, copied.Directory+": "+strings.Join(copied.Held, ", "))
	}
	if !slices.Equal(texts, wants) {
		t.Errorf("named %q, want %q", texts, wants)
	}
	pruneScriptCopies(t.Context(), base, time.Now().Add(day), func(directory string) bool { return held(directory) == "" })
	entries, err := os.ReadDir(filepath.Join(base, "run"))
	if err != nil {
		t.Fatal(err)
	}
	stays := []string{}
	for _, entry := range entries {
		stays = append(stays, entry.Name())
	}
	if !slices.Equal(stays, left) {
		t.Errorf("left %q, want %q", stays, left)
	}
}
