// What ur update takes from GitHub's releases of the sidecar repository, and what it keeps (cmd_update_check.go; owner
// decision 1149): nothing of a release before its signatures verify, whichever of the two choices of keys signs it.
// Every key is a throwaway one made here.

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// The state file's bytes, nil where there is none.
func (self *testUpdateWorld) stateBytes() []byte {
	self.t.Helper()
	data, err := os.ReadFile(filepath.Join(self.state, "update.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		self.t.Fatal(err)
	}
	return data
}

// A newer version nobody signed changes nothing: not the state while its files are read, not the floor, the statement,
// its times or the last good check afterwards, no archive is asked for, and neither the state nor ur's words name it.
func TestUpdateKeepsNothingOfAnUnsignedRelease(t *testing.T) {
	file := func(name string) string { return testUpdateFilePath(testUpdateLater, name) }
	forge := map[string]func(world *testUpdateWorld, seen *testUpdateRelease, forged *testUpdateRelease){
		"signed by another pair": func(world *testUpdateWorld, seen *testUpdateRelease, forged *testUpdateRelease) {},
		"with no signatures": func(world *testUpdateWorld, seen *testUpdateRelease, forged *testUpdateRelease) {
			world.github.remove(file("SHA256SUMS.sig"))
			world.github.remove(file("SHA256SUMS.mldsa"))
		},
		"with one signature of the real pair": func(world *testUpdateWorld, seen *testUpdateRelease, forged *testUpdateRelease) {
			world.github.put(file("SHA256SUMS.sig"), releaseTestSshsig(t, world.pair(1).rsa, "ur-release", forged.sums))
		},
		"with no sums": func(world *testUpdateWorld, seen *testUpdateRelease, forged *testUpdateRelease) {
			world.github.remove(file("SHA256SUMS"))
		},
		"with an older release's signed sums": func(world *testUpdateWorld, seen *testUpdateRelease, forged *testUpdateRelease) {
			world.publish(seen, 1)
			for _, name := range []string{"SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.mldsa"} {
				world.github.put(file(name), world.github.files[testUpdateFilePath(seen.version, name)])
			}
			world.github.markLatest(testUpdateLater)
		},
		"with a key statement nobody signed": func(world *testUpdateWorld, seen *testUpdateRelease, forged *testUpdateRelease) {
			world.github.put(file("release-keys-2.json"), []byte(`{"n": 2, "`+testUpdateLater+`": 1}`))
		},
	}
	check := map[string]func(world *testUpdateWorld) string{
		"update": func(world *testUpdateWorld) string {
			code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
			if code != urExitFailed {
				t.Errorf("ur update exits %d", code)
			}
			return stdout + stderr
		},
		"--check": func(world *testUpdateWorld) string {
			code, stdout, stderr := world.update(nil, "--check")
			if code != urExitFailed {
				t.Errorf("ur update --check exits %d", code)
			}
			return stdout + stderr
		},
		"the daily check": func(world *testUpdateWorld) string {
			updater := world.updater()
			world.clock = updater.dailyStep(context.Background()).next
			step := updater.dailyStep(context.Background())
			if !step.checked || step.err == nil {
				t.Errorf("the daily check passed: %+v", step)
				return ""
			}
			return step.err.Error()
		},
	}
	for forgery, spoil := range forge {
		for name, run := range check {
			for _, seenBefore := range []bool{true, false} {
				world := newTestUpdateWorld(t, testUpdateOld)
				world.installScript(testUpdateOld)
				before := &urUpdateState{}
				seen := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
				if seenBefore {
					if code, _, stderr := world.update(nil, "--check"); code != urUpdateExitNewer {
						t.Fatalf("the release before: %d %q", code, stderr)
					}
					before = world.readState()
				}
				forged := world.release(testUpdateLater, 2, testUpdateStart, false)
				spoil(world, seen, forged)
				if name == "the daily check" {
					// its first step keeps the time it drew
					world.updater().dailyStep(context.Background())
				}
				asked := len(world.github.askedPaths())
				kept := world.stateBytes()
				reads := 0
				world.github.setDuring(func(path string) {
					if strings.HasPrefix(path, testUpdateFilePath(testUpdateLater, "")) {
						reads += 1
						if string(world.stateBytes()) != string(kept) {
							t.Errorf("%s, %s: the state changed before %s was read", forgery, name, path)
						}
					}
				})
				said := run(world)
				world.github.setDuring(nil)
				if reads < 2 {
					t.Errorf("%s, %s: only %d files of the release were read", forgery, name, reads)
				}
				state := world.readState()
				if state.Floor != before.Floor || state.StatementHash != before.StatementHash || !state.Signed.Equal(before.Signed) || !state.Expires.Equal(before.Expires) || !state.GoodAt.Equal(before.GoodAt) {
					t.Errorf("%s, %s: the state moved from %+v to %+v", forgery, name, before, state)
				}
				if strings.Contains(string(world.stateBytes()), testUpdateLater) || strings.Contains(said, testUpdateLater) {
					t.Errorf("%s, %s: the unsigned version is named: %q, state %s", forgery, name, said, world.stateBytes())
				}
				if !strings.Contains(said, "refused") {
					t.Errorf("%s, %s: %q", forgery, name, said)
				}
				for _, path := range world.github.askedPaths()[asked:] {
					if strings.HasPrefix(filepath.Base(path), "ur-2") || strings.HasPrefix(filepath.Base(path), "ur_") {
						t.Errorf("%s, %s: ur asked for %s", forgery, name, path)
					}
				}
				if target := world.linkTarget(); target != filepath.Join(world.settings.ScriptLibDirectory, testUpdateOld, "ur") || len(world.runner.sudoSteps()) != 0 {
					t.Errorf("%s, %s: the install changed: %s, %v", forgery, name, target, world.runner.sudoSteps())
				}
			}
		}
	}
}

// A statement that is not the one verified is never taken for it, even where it names the running release and the same
// time: the sums are read again, and it is refused rather than "up to date".
func TestUpdateChecksAChangedStatementOfTheSameRelease(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateNew)
	world.installScript(testUpdateNew)
	release := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	if code, stdout, _ := world.update(nil, "--check"); code != urExitOk || !strings.Contains(stdout, "ur "+testUpdateNew+" is the newest") {
		t.Fatalf("the signed statement: %d %q", code, stdout)
	}
	asked := len(world.github.askedPaths())
	if code, _, _ := world.update(nil, "--check"); code != urExitOk || len(world.github.askedPaths()) != asked+1 {
		t.Fatalf("the same bytes again asked for %v", world.github.askedPaths()[asked:])
	}
	good := world.readState()

	world.clock = world.clock.Add(time.Hour)
	world.github.put(testUpdateFilePath(testUpdateNew, "ur-release.json"), append(release.statement, ' '))
	code, stdout, stderr := world.update(nil, "--check")
	if code != urExitFailed || strings.Contains(stdout, "newest") || !strings.Contains(stderr, "ur-release.json is not the one the release's signed SHA256SUMS lists") {
		t.Fatalf("a changed statement: %d %q %q", code, stdout, stderr)
	}
	if state := world.readState(); !state.GoodAt.Equal(good.GoodAt) || state.StatementHash != good.StatementHash {
		t.Fatalf("a changed statement moved the state from %+v to %+v", good, state)
	}
}

// Whatever a statement nobody signed says, ur's refusal is in its own words, and the state stays small enough to read:
// a statement as long as its cap allows would otherwise stop every later check.
func TestUpdateRefusalsHoldNothingOfTheStatement(t *testing.T) {
	long := strings.Repeat("A", 60000)
	for name, statement := range map[string]string{
		"a version that is none":   `{"version": "\u001b[2J` + long + `", "signed": "2026-12-10T11:00:00Z", "expires": "2027-02-08T11:00:00Z"}`,
		"a time that is none":      `{"version": "` + testUpdateNew + `", "signed": "` + long + `"}`,
		"a member of another kind": `{"version": "` + testUpdateNew + `", "sizes": {"` + long + `": "x"}}`,
		"a size for no file":       `{"version": "` + testUpdateNew + `", "signed": "2026-12-10T11:00:00Z", "expires": "2027-02-08T11:00:00Z", "sizes": {"../` + long + `": 1}}`,
		"a commit that is none":    `{"version": "` + testUpdateNew + `", "commit": "` + long + `", "signed": "2026-12-10T11:00:00Z", "expires": "2027-02-08T11:00:00Z"}`,
		"no times":                 `{"version": "` + testUpdateNew + `", "artifacts": ["` + long + `"]}`,
		"not JSON":                 long,
	} {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		release := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		world.github.put(testUpdateFilePath(testUpdateNew, "ur-release.json"), []byte(statement))
		code, stdout, stderr := world.update(nil, "--check")
		if code != urExitFailed || !strings.Contains(stderr, "refused: ur-release.json") || strings.Contains(stdout+stderr, "AAAA") || strings.Contains(stdout+stderr, "\x1b") {
			t.Errorf("%s: %d %.300q %.300q", name, code, stdout, stderr)
		}
		if state := world.stateBytes(); 2048 < len(state) || strings.Contains(string(state), "AAAA") {
			t.Errorf("%s: the state is %d bytes", name, len(state))
		}
		world.github.put(testUpdateFilePath(testUpdateNew, "ur-release.json"), release.statement)
		if code, _, stderr := world.update(nil, "--check"); code != urUpdateExitNewer {
			t.Errorf("%s: the next check: %d %q", name, code, stderr)
		}
	}
	if text := urUpdateKeptText(strings.Repeat("é", 4000)); urUpdateKeptTextByteCount+3 < len(text) || !strings.HasSuffix(text, "é...") {
		t.Errorf("a long error is kept as %d bytes", len(text))
	}
}

// While the repository has no release, GitHub answers 404: ur says so, and keeps no floor. Once ur has seen a release,
// the same answer is a failure of another kind, and the floor stays.
func TestUpdateSaysWhereNoReleaseIsPublished(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	code, stdout, stderr := world.update(nil, "--check")
	if code != urExitFailed || !strings.Contains(stderr, "no release of ur is published yet at github.com/urnetwork/sidecar/releases") || strings.Contains(stdout, "newest") {
		t.Fatalf("no release: %d %q %q", code, stdout, stderr)
	}
	if state := world.readState(); state.Floor != "" || !state.GoodAt.IsZero() {
		t.Fatalf("no release moved the state: %+v", state)
	}
	if paths := world.github.askedPaths(); !slices.Equal(paths, []string{"/releases/latest/download/ur-release.json"}) {
		t.Fatalf("ur asked for %v", paths)
	}

	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	if code, _, stderr := world.update(nil, "--check"); code != urUpdateExitNewer {
		t.Fatalf("the first release: %d %q", code, stderr)
	}
	world.github.markLatest("")
	code, _, stderr = world.update(nil, "--check")
	if code != urExitFailed || strings.Contains(stderr, "published yet") || !strings.Contains(stderr, "GitHub has no newest release of ur now, though ur has seen one before") {
		t.Fatalf("a release taken away: %d %q", code, stderr)
	}
	if state := world.readState(); state.Floor != testUpdateNew {
		t.Fatalf("the floor is %q", state.Floor)
	}
}

// A release published while ur reads the one before: every file after the statement comes from the statement's own tag,
// so the check passes, and the next one finds the newer release.
func TestUpdateReadsOneReleaseByItsTag(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNext, 1, testUpdateStart.Add(-time.Minute), false)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	world.github.setDuring(func(path string) {
		if path == testUpdateFilePath(testUpdateNew, "SHA256SUMS") {
			world.github.markLatest(testUpdateNext)
		}
	})
	code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
	if code != urExitOk || !strings.Contains(stdout, "ur is "+testUpdateNew+" now") {
		t.Fatalf("%d %q %q", code, stdout, stderr)
	}
	want := []string{"/releases/latest/download/ur-release.json"}
	for _, name := range []string{"SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.mldsa", "release-keys-2.json", testUpdateArchiveName(testUpdateNew)} {
		want = append(want, testUpdateFilePath(testUpdateNew, name))
	}
	if asked := world.github.askedPaths(); !slices.Equal(asked, want) {
		t.Fatalf("ur asked for\n%s\nwant\n%s", strings.Join(asked, "\n"), strings.Join(want, "\n"))
	}
	world.github.setDuring(nil)
	if code, stdout, _ := world.update(nil, "--check"); code != urUpdateExitNewer || !strings.Contains(stdout, "ur "+testUpdateNext+" is out") {
		t.Fatalf("the next check: %d %q", code, stdout)
	}
}

// Every address is one of the sidecar repository's releases on GitHub, without its API.
func TestUpdateAddresses(t *testing.T) {
	settings := defaultUrUpdateSettings()
	version, err := parseUrUpdateVersion(testUpdateNew)
	if err != nil {
		t.Fatal(err)
	}
	for got, want := range map[string]string{
		settings.latestFileUrl("ur-release.json"):      "https://github.com/urnetwork/sidecar/releases/latest/download/ur-release.json",
		settings.releaseFileUrl(version, "SHA256SUMS"): "https://github.com/urnetwork/sidecar/releases/download/v" + testUpdateNew + "/SHA256SUMS",
		settings.releaseNotesUrl(version):              "https://github.com/urnetwork/sidecar/releases/tag/v" + testUpdateNew,
	} {
		if got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
}

// The app update keys, made here, and the signatures factury/release writes with them.
type testUpdateAppKeys struct {
	ed25519 ed25519.PrivateKey
	mldsa   *mldsa.PrivateKey
}

func newTestUpdateAppKeys(t *testing.T) *testUpdateAppKeys {
	t.Helper()
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return &testUpdateAppKeys{ed25519: private, mldsa: mldsaKey}
}

// The keys as a build that chose them would hold them.
func (self *testUpdateAppKeys) pinned() *urAppReleaseKeys {
	return &urAppReleaseKeys{keys: releasesig.Keys{
		Ed25519: []ed25519.PublicKey{self.ed25519.Public().(ed25519.PublicKey)},
		MlDsa87: []*mldsa.PublicKey{self.mldsa.PublicKey()},
	}}
}

// SHA256SUMS.sig and SHA256SUMS.sigs over sums.
func (self *testUpdateAppKeys) sign(t *testing.T, sums []byte) ([]byte, []byte) {
	t.Helper()
	edSignature := ed25519.Sign(self.ed25519, sums)
	mldsaSignature, err := self.mldsa.Sign(nil, sums, &mldsa.Options{Context: releasesig.ReleaseContext})
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(edSignature) + "\n"), releasesig.RenderSigs([]releasesig.SigLine{
		{Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, self.ed25519.Public().(ed25519.PublicKey)), Signature: edSignature},
		{Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, self.mldsa.PublicKey().Bytes()), Signature: mldsaSignature},
	})
}

// The other choice of keys, behind the same interface: with the keys our apps' updates are signed with, ur updates from
// a release both sign, and refuses one with either missing, made by another key, or another product's list.
func TestUpdateWithTheAppUpdateKeys(t *testing.T) {
	keys, other := newTestUpdateAppKeys(t), newTestUpdateAppKeys(t)
	file := func(name string) string { return testUpdateFilePath(testUpdateNew, name) }
	setUp := func() (*testUpdateWorld, *testUpdateRelease) {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		world.host.releaseKeys = func(settings *urUpdateSettings) (urReleaseKeys, error) { return keys.pinned(), nil }
		release := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		world.github.remove(file("SHA256SUMS.mldsa"))
		sig, sigs := keys.sign(t, release.sums)
		world.github.put(file("SHA256SUMS.sig"), sig)
		world.github.put(file("SHA256SUMS.sigs"), sigs)
		return world, release
	}
	world, _ := setUp()
	code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
	if code != urExitOk || !strings.Contains(stdout, "ur is "+testUpdateNew+" now") {
		t.Fatalf("signed by both: %d %q %q", code, stdout, stderr)
	}
	if state := world.readState(); state.Floor != testUpdateNew {
		t.Fatalf("the floor is %q", state.Floor)
	}

	for name, spoil := range map[string]func(world *testUpdateWorld, release *testUpdateRelease){
		"no SHA256SUMS.sigs": func(world *testUpdateWorld, release *testUpdateRelease) { world.github.remove(file("SHA256SUMS.sigs")) },
		"no SHA256SUMS.sig":  func(world *testUpdateWorld, release *testUpdateRelease) { world.github.remove(file("SHA256SUMS.sig")) },
		"no ML-DSA-87 signature": func(world *testUpdateWorld, release *testUpdateRelease) {
			_, sigs := keys.sign(t, release.sums)
			lines := strings.SplitAfter(string(sigs), "\n")
			world.github.put(file("SHA256SUMS.sigs"), []byte(lines[0]+lines[1]))
		},
		"another ML-DSA-87 key": func(world *testUpdateWorld, release *testUpdateRelease) {
			_, sigs := (&testUpdateAppKeys{ed25519: keys.ed25519, mldsa: other.mldsa}).sign(t, release.sums)
			world.github.put(file("SHA256SUMS.sigs"), sigs)
		},
		"another Ed25519 key": func(world *testUpdateWorld, release *testUpdateRelease) {
			sig, sigs := (&testUpdateAppKeys{ed25519: other.ed25519, mldsa: keys.mldsa}).sign(t, release.sums)
			world.github.put(file("SHA256SUMS.sig"), sig)
			world.github.put(file("SHA256SUMS.sigs"), sigs)
		},
		"another product's list": func(world *testUpdateWorld, release *testUpdateRelease) {
			sums := []byte(strings.Repeat("a", 64) + "  URnetwork-" + testUpdateNew + "-windows-x64.msi\n")
			sig, sigs := keys.sign(t, sums)
			world.github.put(file("SHA256SUMS"), sums)
			world.github.put(file("SHA256SUMS.sig"), sig)
			world.github.put(file("SHA256SUMS.sigs"), sigs)
		},
		"an older release's list": func(world *testUpdateWorld, release *testUpdateRelease) {
			sums := []byte(strings.ReplaceAll(string(release.sums), testUpdateNew, testUpdateOld))
			sums = []byte(strings.Replace(string(sums), releaseTestSum(release.statement), strings.Repeat("b", 64), 1))
			sig, sigs := keys.sign(t, sums)
			world.github.put(file("SHA256SUMS"), sums)
			world.github.put(file("SHA256SUMS.sig"), sig)
			world.github.put(file("SHA256SUMS.sigs"), sigs)
		},
	} {
		world, release := setUp()
		spoil(world, release)
		code, _, stderr := world.update(&testTty{lines: []string{"y"}})
		if code != urExitFailed || !strings.Contains(stderr, "refused") || world.readState().Floor != "" || len(world.runner.sudoSteps()) != 0 {
			t.Errorf("%s: %d %q", name, code, stderr)
		}
	}

	// ur release verify asks the same keys, and names the commit the release was built from
	world, release := setUp()
	directory := t.TempDir()
	for path, content := range world.github.files {
		writeReleaseTestFile(t, filepath.Join(directory, filepath.Base(path)), content)
	}
	verify := func() (int, string) {
		cli, stdout, stderr := newTestUrCli("")
		cli.settings.Update, cli.updateHost = world.settings, world.host
		code := cli.main(context.Background(), []string{"ur", "release", "verify", directory})
		return code, stdout.String() + stderr.String()
	}
	code, output := verify()
	if code != urExitOk || !strings.Contains(output, "Ed25519 signature good") || !strings.Contains(output, "ML-DSA-87 signature good") ||
		!strings.Contains(output, "built from github.com/urnetwork/sidecar at "+testUpdateCommit) || !strings.Contains(output, "release verified") {
		t.Fatalf("ur release verify: %d %s", code, output)
	}
	writeReleaseTestFile(t, filepath.Join(directory, "ur-release.json"), append(release.statement, ' '))
	if code, output := verify(); code != urExitFailed || strings.Contains(output, "built from") || strings.Contains(output, "release verified") {
		t.Fatalf("a changed statement: %d %s", code, output)
	}
}

// The environment's release: factury/release's TestUrUpdaterOwnCode names a folder with what its ur channel published
// and the public keys that signed it, and ur's own updater must take it. Skipped where it names none.
func TestUpdatePublishedRelease(t *testing.T) {
	directory := os.Getenv("UR_TEST_PUBLISHED_RELEASE")
	if directory == "" {
		t.Skip("UR_TEST_PUBLISHED_RELEASE names no release")
	}
	var public struct {
		Ed25519 []byte `json:"ed25519"`
		MlDsa87 []byte `json:"ml_dsa_87"`
	}
	if err := json.Unmarshal([]byte(os.Getenv("UR_TEST_PUBLISHED_KEYS")), &public); err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), public.MlDsa87)
	if err != nil {
		t.Fatal(err)
	}
	keys := &urAppReleaseKeys{keys: releasesig.Keys{Ed25519: []ed25519.PublicKey{public.Ed25519}, MlDsa87: []*mldsa.PublicKey{mldsaKey}}}

	world := newTestUpdateWorld(t, "2026.1.1-1")
	world.installScript("2026.1.1-1")
	world.host.releaseKeys = func(settings *urUpdateSettings) (urReleaseKeys, error) { return keys, nil }
	data, err := os.ReadFile(filepath.Join(directory, "ur-release.json"))
	if err != nil {
		t.Fatal(err)
	}
	statement, version, err := parseUrUpdateStatement(data)
	if err != nil {
		t.Fatal(err)
	}
	world.clock = statement.Signed.Add(time.Hour)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		world.github.put(testUpdateFilePath(version.text, entry.Name()), content)
	}
	world.github.markLatest(version.text)
	code, stdout, stderr := world.update(nil, "--dry-run")
	if code != urExitOk || !strings.Contains(stdout, "Update ur 2026.1.1-1 to "+version.text) {
		t.Fatalf("ur update --dry-run: %d %q %q", code, stdout, stderr)
	}
	if state := world.readState(); state.Floor != version.text || state.Expires.Sub(state.Signed) != 60*24*time.Hour {
		t.Fatalf("the state: %+v", state)
	}
	// every file is the one the signed sums list, and the statement's size of it
	verified, err := urReleaseVerifyDirectory(t.Context(), world.settings, directory, keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range statement.Artifacts {
		info, err := os.Stat(filepath.Join(directory, name))
		if err != nil || info.Size() != statement.Sizes[name] || !slices.Contains(verified, name+": good") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if statement.Commit == "" || !slices.Contains(verified, "built from github.com/urnetwork/sidecar at "+statement.Commit) {
		t.Errorf("no commit in %q", verified)
	}
}
