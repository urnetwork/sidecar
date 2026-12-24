// ur release fetch (cmd_release_fetch.go), what a build copies a release from: it writes only what ur update's check
// and ur release verify both pass, and leaves nothing on any refusal.

package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Runs ur release with this world's updater.
func (self *testUpdateWorld) runRelease(arguments ...string) (int, string, string) {
	self.t.Helper()
	cli, stdout, stderr := newTestUrCli("")
	cli.settings.Update = self.settings
	cli.updateHost = self.host
	cli.getenv = func(name string) string { return self.environment[name] }
	code := cli.main(context.Background(), append([]string{"ur", "release"}, arguments...))
	return code, stdout.String(), stderr.String()
}

func testReleaseFetchNames(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestReleaseFetchWritesTheCheckedRelease(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	release := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	archive := "ur-" + testUpdateNew + "-linux-amd64.tar.gz"
	directory := filepath.Join(t.TempDir(), "site", "release")
	code, stdout, stderr := world.runRelease("fetch", directory, archive)
	if code != 0 || stdout != testUpdateNew+"\n" {
		t.Fatalf("ur release fetch: %d %q %q", code, stdout, stderr)
	}
	want := []string{"SHA256SUMS", "SHA256SUMS.mldsa", "SHA256SUMS.sig", "ur-release.json", archive}
	slices.Sort(want)
	if names := testReleaseFetchNames(t, directory); !slices.Equal(names, want) {
		t.Errorf("wrote %q, want %q", names, want)
	}
	for name, content := range map[string][]byte{archive: release.files[archive], "ur-release.json": release.statement, "SHA256SUMS": release.sums} {
		if data, err := os.ReadFile(filepath.Join(directory, name)); err != nil || string(data) != string(content) {
			t.Errorf("%s is not the release's: %v", name, err)
		}
	}
	if code, _, stderr := world.runRelease("verify", directory); code != 0 {
		t.Errorf("ur release verify: %d %q", code, stderr)
	}
	// a directory that is there is never written over
	if code, _, stderr := world.runRelease("fetch", directory); code == 0 || !strings.Contains(stderr, "is there already") {
		t.Errorf("a second fetch into it: %d %q", code, stderr)
	}
}

func TestReleaseFetchRefusalsLeaveNothing(t *testing.T) {
	archive := "ur-" + testUpdateNew + "-linux-amd64.tar.gz"
	for name, testCase := range map[string]struct {
		spoil func(world *testUpdateWorld, release *testUpdateRelease)
		files []string
		code  int
		words string
	}{
		"no release": {code: urReleaseFetchExitNone, words: "no release of ur is published yet", spoil: func(world *testUpdateWorld, release *testUpdateRelease) {
			world.github.markLatest("")
		}},
		"signed by another pair": {code: urExitFailed, words: "refused", spoil: func(world *testUpdateWorld, release *testUpdateRelease) {
			world.release(testUpdateNew, 2, testUpdateStart, false)
		}},
		"a changed file": {code: urExitFailed, words: archive, spoil: func(world *testUpdateWorld, release *testUpdateRelease) {
			changed := slices.Clone(release.files[archive])
			changed[len(changed)-1] ^= 1
			world.github.put(testUpdateFilePath(testUpdateNew, archive), changed)
		}},
		"a file of another name": {code: urExitFailed, words: "lists no", files: []string{"index.html"}, spoil: func(world *testUpdateWorld, release *testUpdateRelease) {}},
		"a path for a name":      {code: urExitFailed, words: "lists no", files: []string{"../" + archive}, spoil: func(world *testUpdateWorld, release *testUpdateRelease) {}},
		"an older release than one seen": {code: urExitFailed, words: "older", spoil: func(world *testUpdateWorld, release *testUpdateRelease) {
			world.release(testUpdateLater, 1, testUpdateStart, false)
			if code, _, stderr := world.runRelease("fetch", filepath.Join(world.t.TempDir(), "release")); code != 0 {
				world.t.Fatalf("the later release: %q", stderr)
			}
			world.github.markLatest(testUpdateNew)
		}},
	} {
		world := newTestUpdateWorld(t, testUpdateOld)
		release := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		testCase.spoil(world, release)
		files := testCase.files
		if files == nil {
			files = []string{archive}
		}
		parent := t.TempDir()
		code, stdout, stderr := world.runRelease(append([]string{"fetch", filepath.Join(parent, "release")}, files...)...)
		if code != testCase.code || stdout != "" || !strings.Contains(stderr, testCase.words) {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
		if names := testReleaseFetchNames(t, parent); len(names) != 0 {
			t.Errorf("%s left %q", name, names)
		}
	}
}
