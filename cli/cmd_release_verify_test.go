// ur release verify's round trip and refusals (§4.10; owner decision 1149), over a release as the updater tests'
// stand-in publishes it. Every key is a throwaway one made here.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func releaseTestSum(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func writeReleaseTestFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A downloaded release: every file of it in one folder.
type releaseTestFixture struct {
	world     *testUpdateWorld
	release   *testUpdateRelease
	directory string
}

func newReleaseTestFixture(t *testing.T) *releaseTestFixture {
	t.Helper()
	world := newTestUpdateWorld(t, testUpdateOld)
	fixture := &releaseTestFixture{world: world, release: world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false), directory: t.TempDir()}
	for path, content := range world.github.files {
		fixture.write(filepath.Base(path), content)
	}
	return fixture
}

func (self *releaseTestFixture) write(name string, content []byte) {
	self.world.t.Helper()
	writeReleaseTestFile(self.world.t, filepath.Join(self.directory, name), content)
}

func (self *releaseTestFixture) remove(name string) {
	self.world.t.Helper()
	if err := os.Remove(filepath.Join(self.directory, name)); err != nil {
		self.world.t.Fatal(err)
	}
}

func (self *releaseTestFixture) verify() (int, string) {
	self.world.t.Helper()
	code, stdout, stderr := self.world.runRelease("verify", self.directory)
	return code, stdout + stderr
}

func TestReleaseVerifyPassesBothSignatures(t *testing.T) {
	fixture := newReleaseTestFixture(t)
	missing := "ur_" + testUpdateNew + "_amd64.deb"
	fixture.remove(missing)
	// install.sh's own signature is another file of the release: neither read nor in the way
	fixture.write("SHA256SUMS.sshsig", []byte("-----BEGIN SSH SIGNATURE-----\n"))
	code, output := fixture.verify()
	if code != urExitOk {
		t.Fatalf("a release signed by both keys was refused: %d\n%s", code, output)
	}
	for _, want := range []string{
		"Ed25519 signature good", "ML-DSA-87 signature good", "ur-release.json: good", testUpdateArchiveName(testUpdateNew) + ": good",
		missing + ": not here", "built from github.com/urnetwork/sidecar at " + testUpdateCommit, "release verified",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("no %q in:\n%s", want, output)
		}
	}
	if len(fixture.world.github.requestPaths()) != 0 {
		t.Errorf("ur release verify asked for %v", fixture.world.github.requestPaths())
	}
}

func TestReleaseVerifyRefusals(t *testing.T) {
	archive := testUpdateArchiveName(testUpdateNew)
	resign := func(fixture *releaseTestFixture, keys *testUpdateKeys, sums []byte) {
		sig, sigs := keys.sign(t, sums)
		fixture.write("SHA256SUMS.sig", sig)
		fixture.write("SHA256SUMS.sigs", sigs)
	}
	for name, testCase := range map[string]struct {
		spoil func(fixture *releaseTestFixture)
		want  string
	}{
		"no sums":            {func(fixture *releaseTestFixture) { fixture.remove("SHA256SUMS") }, "the release has no SHA256SUMS;"},
		"no SHA256SUMS.sig":  {func(fixture *releaseTestFixture) { fixture.remove("SHA256SUMS.sig") }, "the release has no SHA256SUMS.sig;"},
		"no SHA256SUMS.sigs": {func(fixture *releaseTestFixture) { fixture.remove("SHA256SUMS.sigs") }, "the release has no SHA256SUMS.sigs;"},
		"other keys": {func(fixture *releaseTestFixture) {
			resign(fixture, fixture.world.keys(2), fixture.release.sums)
		}, "not signed by both release keys"},
		"another ML-DSA-87 key": {func(fixture *releaseTestFixture) {
			resign(fixture, &testUpdateKeys{ed25519: fixture.world.keys(1).ed25519, mldsa: fixture.world.keys(2).mldsa}, fixture.release.sums)
		}, "ed25519 good, ml-dsa-87 missing"},
		"another Ed25519 key": {func(fixture *releaseTestFixture) {
			resign(fixture, &testUpdateKeys{ed25519: fixture.world.keys(2).ed25519, mldsa: fixture.world.keys(1).mldsa}, fixture.release.sums)
		}, "ed25519 bad, ml-dsa-87 good"},
		"signatures over other bytes": {func(fixture *releaseTestFixture) {
			resign(fixture, fixture.world.keys(1), append([]byte("x"), fixture.release.sums...))
		}, "not signed by both release keys"},
		"malformed signatures": {func(fixture *releaseTestFixture) { fixture.write("SHA256SUMS.sigs", []byte("AAAA\n")) }, "ml-dsa-87 bad"},
		"changed sums": {func(fixture *releaseTestFixture) {
			fixture.write("SHA256SUMS", []byte(strings.Replace(string(fixture.release.sums), releaseTestSum(fixture.release.files[archive]), strings.Repeat("b", 64), 1)))
		}, "not signed by both release keys"},
		"a changed statement": {func(fixture *releaseTestFixture) {
			fixture.write("ur-release.json", append(slices.Clone(fixture.release.statement), ' '))
		}, "ur-release.json does not match its signed sum"},
		"a changed archive": {func(fixture *releaseTestFixture) {
			fixture.write(archive, append(slices.Clone(fixture.release.files[archive]), 'x'))
		}, archive + " does not match its signed sum"},
	} {
		fixture := newReleaseTestFixture(t)
		testCase.spoil(fixture)
		code, output := fixture.verify()
		if code != urExitFailed || !strings.Contains(output, "refused") || !strings.Contains(output, testCase.want) || strings.Contains(output, "release verified") || strings.Contains(output, "built from") {
			t.Errorf("%s: %d\n%s", name, code, output)
		}
	}
}
