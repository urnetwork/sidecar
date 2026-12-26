//go:build !js && !ios_extension && !sidecar_http

// The packs here are made and indexed by stock git, a program of the machine, which a js program can't start.
// git_pack_index_test.go holds the packs made by hand, in every build.

package sidecar

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A repository of many versions of two files, a folder and a tag.
func newTestGitPackSource(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	run := func(arguments ...string) {
		t.Helper()
		command := exec.Command("git", arguments...)
		command.Dir = dir
		command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull,
			"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@people.example", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@people.example")
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", arguments, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for at := range 400 {
		lines = append(lines, fmt.Sprintf("line %d of a file that changes a little each time", at))
	}
	for version := range 30 {
		lines[version*7%len(lines)] = fmt.Sprintf("changed in version %d", version)
		for _, name := range []string{"notes.txt", "docs/guide.txt"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(name+"\n"+strings.Join(lines, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		run("add", "-A")
		run("commit", "-q", "-m", fmt.Sprintf("Version %d", version))
	}
	run("tag", "-a", "-m", "The first", "v1", "HEAD~20")
	return dir
}

// A pack of everything in dir by stock git.
func testGitPackOf(t testing.TB, dir string, arguments ...string) []byte {
	t.Helper()
	command := exec.Command("git", append([]string{"pack-objects", "--all", "--stdout", "-q", "--window=20", "--depth=40"}, arguments...)...)
	command.Dir, command.Stdin = dir, strings.NewReader("")
	pack, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	return pack
}

// The index of a real pack is stock git's to the byte: with deltas by offset and by oid, and with no room to keep a
// base. Every commit, tree and tag is told of once, under the oid its content has.
func TestGitIndexPack(t *testing.T) {
	dir := newTestGitPackSource(t)
	for _, arguments := range [][]string{{"--delta-base-offset"}, {}, {"--window=0"}} {
		pack := testGitPackOf(t, dir, arguments...)
		name := filepath.Join(t.TempDir(), "stock.pack")
		if err := os.WriteFile(name, pack, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("git", "index-pack", name).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		want, err := os.ReadFile(strings.TrimSuffix(name, ".pack") + ".idx")
		if err != nil {
			t.Fatal(err)
		}
		for _, cacheByteCount := range []int64{1 << 20, 40_000, 0} {
			limits := testGitPackIndexLimits()
			limits.cacheByteCount = cacheByteCount
			told := map[EvsGitOid]string{}
			rows, sum, err := testGitIndexPack(t, pack, limits, func(oid EvsGitOid, kind string, content []byte) error {
				if _, twice := told[oid]; twice || evsGitObjectOid(kind, content) != oid {
					t.Errorf("%v: %s %s told again or under another's oid", arguments, kind, oid)
				}
				told[oid] = kind
				return nil
			})
			if err != nil {
				t.Fatalf("%v, %d kept: %v", arguments, cacheByteCount, err)
			}
			index := &bytes.Buffer{}
			if err := gitWritePackIndex(index, rows, sum); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(index.Bytes(), want) {
				t.Errorf("%v, %d kept: another index than git's", arguments, cacheByteCount)
			}
			kinds := map[string]int{}
			for _, kind := range told {
				kinds[kind] += 1
			}
			if kinds[evsGitCommitKind] != 30 || kinds[evsGitTagKind] != 1 || kinds[evsGitTreeKind] != 60 || len(kinds) != 3 {
				t.Errorf("%v: told of %v", arguments, kinds)
			}
		}
	}
}
