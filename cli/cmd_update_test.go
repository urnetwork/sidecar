// ur update's focused tests (DESIGN-COMPUTE §45; INTEGRATION.md 11.3.37's UPD entry points, in one process): each
// drives `ur update` from its argv through the check, the trust, the switch or the package manager to its result, in
// cmd_update_fixture_test.go's world. UPD-1 to UPD-5, UPD-6's Linux half, UPD-7, UPD-10 and UPD-13 each have their
// test here; the end-to-end TestE2eUserUpd* tests in Linux containers stay the integration developer's.

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	testUpdateFirst = "2026.12.8-1"
	testUpdateOld   = "2026.12.9-1"
	testUpdateNew   = "2026.12.10-2"
	testUpdateNext  = "2026.12.11-3"
	testUpdateLater = "2026.12.12-4"
)

func testUpdateArchiveName(version string) string {
	return "ur-" + version + "-linux-amd64.tar.gz"
}

// UPD-1: a script install updates after one preview and one yes; one rename switches; the release before stays.
func TestUpdateScriptInstallUpdatesAfterOneYes(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)

	code, stdout, stderr := world.update(nil, "--check")
	if code != urUpdateExitNewer || !strings.Contains(stdout, "ur "+testUpdateNew+" is out (this is "+testUpdateOld+")") {
		t.Fatalf("--check: %d %q %q", code, stdout, stderr)
	}

	// No: nothing changes, and no sudo runs
	before := world.snapshot()
	tty := &testTty{lines: []string{"n"}}
	code, stdout, stderr = world.update(tty)
	if code != urExitOk || !strings.Contains(tty.written.String(), "Update ur "+testUpdateOld+" to "+testUpdateNew+"? [y/N] ") {
		t.Fatalf("no: %d %q %q %q", code, stdout, stderr, tty.written.String())
	}
	if !maps.Equal(before, world.snapshot()) || len(world.runner.sudoSteps()) != 0 {
		t.Fatalf("no changed something: %v", world.runner.sudoSteps())
	}

	tty = &testTty{lines: []string{"y"}}
	code, stdout, stderr = world.update(tty)
	if code != urExitOk || stderr != "" {
		t.Fatalf("yes: %d %q %q", code, stdout, stderr)
	}
	for _, want := range []string{
		"Update ur " + testUpdateOld + " to " + testUpdateNew,
		"how it came    a script install",
		"signed by both release keys, 2026-12-10",
		"sudo cp -P " + filepath.Join(world.cache, testUpdateArchiveName(testUpdateNew)),
		"sudo chmod 0644 " + filepath.Join(world.settings.ScriptLibDirectory, ".incoming", testUpdateArchiveName(testUpdateNew)),
		"sudo mv -f " + filepath.Join(world.settings.ScriptBinDirectory, ".ur.new") + " " + filepath.Join(world.settings.ScriptBinDirectory, "ur"),
		"daemons        each of your daemons keeps " + testUpdateOld + " until its next idle minute, then restarts on " + testUpdateNew,
		"release notes  " + world.github.server.URL + "/releases/tag/v" + testUpdateNew,
		"ur is " + testUpdateNew + " now",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the update's output lacks %q:\n%s", want, stdout)
		}
	}
	world.runner.checkNamed(t, stdout)
	if target := world.linkTarget(); target != filepath.Join(world.settings.ScriptLibDirectory, testUpdateNew, "ur") {
		t.Fatalf("the link names %s", target)
	}
	output, err := exec.Command(filepath.Join(world.settings.ScriptBinDirectory, "ur"), "--version").Output()
	if err != nil || strings.TrimSpace(string(output)) != "ur "+testUpdateBinaryVersion(testUpdateNew) {
		t.Fatalf("ur --version through the link: %q %v", output, err)
	}
	if _, err := os.Stat(filepath.Join(world.settings.ScriptLibDirectory, testUpdateOld, "ur")); err != nil {
		t.Fatalf("the release before is not kept: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(world.settings.ScriptLibDirectory, ".incoming")); len(entries) != 0 {
		t.Fatalf(".incoming keeps %v", entries)
	}
	if _, err := os.Stat(filepath.Join(world.cache, testUpdateArchiveName(testUpdateNew))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the person's download is kept: %v", err)
	}
	selfTested := 0
	for _, call := range world.runner.calls {
		if call[0] == filepath.Join(world.settings.ScriptBinDirectory, "ur") {
			selfTested += 1
		}
	}
	if selfTested != 2 {
		t.Fatalf("the self-test ran %d commands", selfTested)
	}
	if state := world.readState(); state.Floor != testUpdateNew {
		t.Fatalf("the floor is %q", state.Floor)
	}
}

// UPD-2: each signature, listing or hash broken one way is refused before anything is unpacked or run, and the keys
// ur.io publishes are never read.
func TestUpdateRefusesAnythingButBothSignatures(t *testing.T) {
	base := "/app/ur/" + testUpdateNew + "/"
	cases := []struct {
		name  string
		spoil func(world *testUpdateWorld, release *testUpdateRelease)
		want  string
	}{
		{"no ML-DSA-87 signature", func(world *testUpdateWorld, release *testUpdateRelease) {
			world.urio.remove(base + "SHA256SUMS.mldsa")
		}, "SHA256SUMS.mldsa: there is none; both signatures are required"},
		{"an RSA signature another key made", func(world *testUpdateWorld, release *testUpdateRelease) {
			world.urio.put(base+"SHA256SUMS.sig", releaseTestSshsig(t, world.pair(2).rsa, "ur-release", release.sums))
		}, "not signed by both release keys"},
		{"an ML-DSA-87 signature under another context", func(world *testUpdateWorld, release *testUpdateRelease) {
			signature, err := world.pair(1).mldsa.Sign(nil, release.sums, &mldsa.Options{Context: "ur-release-other"})
			if err != nil {
				t.Fatal(err)
			}
			world.urio.put(base+"SHA256SUMS.mldsa", []byte("ml-dsa-87 ur-release "+base64.StdEncoding.EncodeToString(signature)+"\n"))
		}, "not signed by both release keys"},
		{"a latest.json the sums do not list", func(world *testUpdateWorld, release *testUpdateRelease) {
			world.urio.put("/app/ur/latest.json", append(slices.Clone(release.statement), ' '))
		}, "latest.json is not the ur-release.json"},
		{"an archive that is not its signed sum", func(world *testUpdateWorld, release *testUpdateRelease) {
			name := testUpdateArchiveName(testUpdateNew)
			tampered := slices.Clone(release.files[name])
			tampered[len(tampered)-1] ^= 1
			world.github.put("/releases/download/v"+testUpdateNew+"/"+name, tampered)
		}, "does not match its signed sum"},
		{"an attacker's published key and sums signed by it", func(world *testUpdateWorld, release *testUpdateRelease) {
			world.urio.put("/app/release-key.pub", releaseTestRsaLine(t, world.pair(2).rsa))
			world.urio.put("/app/release-key.mldsa", releaseTestMldsaLine(world.pair(2).mldsa))
			world.publish(release, 2)
		}, "not signed by both release keys"},
	}
	for _, testCase := range cases {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		release := world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		testCase.spoil(world, release)
		before := world.snapshot()
		code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
		if code != urExitFailed || !strings.Contains(stderr, "refused") || !strings.Contains(stderr, testCase.want) {
			t.Errorf("%s: %d %q %q", testCase.name, code, stdout, stderr)
		}
		if !maps.Equal(before, world.snapshot()) || len(world.runner.sudoSteps()) != 0 {
			t.Errorf("%s: the refusal changed something: %v", testCase.name, world.runner.sudoSteps())
		}
		for _, path := range world.urio.requestPaths() {
			if strings.HasPrefix(path, "/app/release-key.") {
				t.Errorf("%s: ur read %s, a key ur.io publishes", testCase.name, path)
			}
		}
	}
}

// UPD-2's Also: the sums verify, but the person's cached archive is changed between the first check and the copy, so
// the copy in root's folder fails its second check, and nothing is unpacked.
func TestUpdateSwappedDownloadFailsTheSecondCheck(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	cached := filepath.Join(world.cache, testUpdateArchiveName(testUpdateNew))
	world.runner.before = func(words []string) {
		if words[0] == "cp" && words[2] == cached {
			content, err := os.ReadFile(cached)
			if err != nil {
				t.Fatal(err)
			}
			content[len(content)-1] ^= 1
			if err := os.WriteFile(cached, content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
	if code != urExitFailed || !strings.Contains(stderr, "something changed it after the first check") || !strings.Contains(stderr, "nothing in use changed") {
		t.Fatalf("%d %q %q", code, stdout, stderr)
	}
	if target := world.linkTarget(); target != filepath.Join(world.settings.ScriptLibDirectory, testUpdateOld, "ur") {
		t.Fatalf("the link names %s", target)
	}
	if _, err := os.Stat(filepath.Join(world.settings.ScriptLibDirectory, testUpdateNew)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the new release was unpacked: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(world.settings.ScriptLibDirectory, ".incoming")); len(entries) != 0 {
		t.Fatalf(".incoming keeps %v", entries)
	}
	world.runner.checkNamed(t, stdout)
}

// UPD-2's Also: the person's download is swapped, between its first check and root's copy, for a link to a file only root
// can read. No copy of what the link names is made in root's folder, which everyone can read, and that file keeps its mode.
func TestUpdateLinkedDownloadIsNeverRead(t *testing.T) {
	const secret = "a synthetic file of root's\n"
	for _, packaged := range []bool{false, true} {
		world := newTestUpdateWorld(t, testUpdateOld)
		name, folder := testUpdateArchiveName(testUpdateNew), filepath.Join(world.settings.ScriptLibDirectory, ".incoming")
		if packaged {
			world.installPackage(testUpdateOld)
			world.runner.tools["dpkg"] = true
			world.runner.dpkgOwner = "ur\tURnetwork <support@ur.io>"
			name, folder = "ur_"+testUpdateNew+"_amd64.deb", world.settings.PackageCacheDirectory
		} else {
			world.installScript(testUpdateOld)
		}
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		private := filepath.Join(t.TempDir(), "private")
		if err := os.WriteFile(private, []byte(secret), 0o600); err != nil {
			t.Fatal(err)
		}
		cached, copied := filepath.Join(world.cache, name), filepath.Join(folder, name)
		swapped, looked := 0, 0
		world.runner.before = func(words []string) {
			if words[len(words)-1] == copied && words[len(words)-2] == cached {
				swapped += 1
				if err := errors.Join(os.Remove(cached), os.Symlink(private, cached)); err != nil {
					t.Fatal(err)
				}
				return
			}
			if info, err := os.Lstat(copied); swapped != 0 && err == nil {
				looked += 1
				if content, err := os.ReadFile(copied); info.Mode().IsRegular() && err == nil && string(content) == secret {
					t.Errorf("packaged %v: before %q root's folder holds the private file's content, mode %s", packaged, words, info.Mode())
				}
			}
		}
		code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
		if code != urExitFailed || swapped != 1 || looked == 0 || !strings.Contains(stderr, "is not a plain file, so something changed it after the first check") {
			t.Fatalf("packaged %v: swapped %d times, looked %d times: %d %q %q", packaged, swapped, looked, code, stdout, stderr)
		}
		if info, err := os.Stat(private); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("packaged %v: the private file: %v %v", packaged, info, err)
		}
		if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 || len(world.runner.managed) != 0 {
			t.Errorf("packaged %v: root's folder keeps %v: %v, and the managers ran %v", packaged, entries, err, world.runner.managed)
		}
		world.runner.checkNamed(t, stdout)
	}
}

// A terminal on which something else happens on the computer while its question stands open.
type testUpdateSlowTty struct {
	testTty
	meanwhile func()
}

func (self *testUpdateSlowTty) readLine() (string, error) {
	self.meanwhile()
	return self.testTty.readLine()
}

// UPD-4's Also: another update, or a rollback, ends while the person is asked. The steps they said yes to stand on the
// release in use before it: taken now they would put an older release back, remove the one in use, or link to one that
// is gone. Nothing is done, ur says so, and the other's work stands.
func TestUpdateStandsOnTheReleaseItAskedAbout(t *testing.T) {
	const moved = "names another release than it did when ur asked, so nothing was done: run ur update again"
	for _, test := range []struct {
		name      string
		args      []string
		packaged  bool
		meanwhile func(world *testUpdateWorld) error
		want      string
	}{
		{"a newer release put in place", nil, false, func(world *testUpdateWorld) error {
			world.installScript(testUpdateNext)
			return nil
		}, moved},
		{"the same release put in place", nil, false, func(world *testUpdateWorld) error {
			world.installScript(testUpdateNew)
			return nil
		}, moved},
		{"another update begun", nil, false, func(world *testUpdateWorld) error {
			return os.MkdirAll(filepath.Join(world.settings.ScriptLibDirectory, testUpdateNext), 0o755)
		}, "another update of ur began in "},
		{"a rollback, once a newer release is in use", []string{"--rollback"}, false, func(world *testUpdateWorld) error {
			world.installScript(testUpdateNext)
			return nil
		}, moved},
		{"a rollback to a release cleaned since", []string{"--rollback"}, false, func(world *testUpdateWorld) error {
			return os.RemoveAll(filepath.Join(world.settings.ScriptLibDirectory, testUpdateFirst))
		}, "ur " + testUpdateFirst + " is no longer kept in "},
		{"a package its manager updated", nil, true, func(world *testUpdateWorld) error {
			if err := os.Remove(world.settings.PackageBinPath); err != nil {
				return err
			}
			world.installPackage(testUpdateNext)
			return nil
		}, moved},
	} {
		world := newTestUpdateWorld(t, testUpdateOld)
		if test.packaged {
			world.installPackage(testUpdateOld)
			world.runner.tools["dpkg"] = true
			world.runner.dpkgOwner = "ur\tURnetwork <support@ur.io>"
		} else {
			world.installScript(testUpdateFirst)
			world.installScript(testUpdateOld)
		}
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		var stands map[string]string
		tty := &testUpdateSlowTty{testTty: testTty{lines: []string{"y"}}, meanwhile: func() {
			if err := test.meanwhile(world); err != nil {
				t.Fatal(err)
			}
			stands = world.snapshot()
		}}
		code, stdout, stderr := world.updateIn(context.Background(), tty, test.args...)
		if code != urExitFailed || !strings.Contains(stderr, test.want) {
			t.Errorf("%s: %d %q %q", test.name, code, stdout, stderr)
		}
		if steps := world.runner.sudoSteps(); stands == nil || len(steps) != 0 || !maps.Equal(stands, world.snapshot()) {
			t.Errorf("%s: sudo ran %q", test.name, steps)
		}
	}
}

// UPD-4's Also: Ctrl-C while the new release tests itself. It was not shown to work, so the link goes back and its folder
// goes, as after a test that failed; a Ctrl-C before the switch leaves no copy and no folder either.
func TestUpdateCtrlCGoesBack(t *testing.T) {
	for _, at := range []string{"the self-test", "the unpack"} {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		link := filepath.Join(world.settings.ScriptBinDirectory, "ur")
		pressed := 0
		world.host.run = func(runCtx context.Context, argv []string) ([]byte, error) {
			if pressed == 0 && (at == "the self-test" && argv[0] == link || at == "the unpack" && slices.Contains(argv, "tar")) {
				pressed += 1
				cancel()
			}
			return world.runner.run(runCtx, argv)
		}
		code, stdout, stderr := world.updateIn(ctx, &testTty{lines: []string{"y"}})
		if code == urExitOk || pressed != 1 || strings.Contains(stdout, "ur is "+testUpdateNew+" now") {
			t.Fatalf("%s: pressed %d times: %d %q %q", at, pressed, code, stdout, stderr)
		}
		if target := world.linkTarget(); target != filepath.Join(world.settings.ScriptLibDirectory, testUpdateOld, "ur") {
			t.Errorf("%s: the link names %s", at, target)
		}
		if _, err := os.Stat(filepath.Join(world.settings.ScriptLibDirectory, testUpdateNew)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the new release's folder stays: %v", at, err)
		}
		if entries, _ := os.ReadDir(filepath.Join(world.settings.ScriptLibDirectory, ".incoming")); len(entries) != 0 {
			t.Errorf("%s: .incoming keeps %v", at, entries)
		}
	}
}

// UPD-4's Also: Ctrl-C at sudo's first question for the password. Nothing was made, so nothing is taken back, and sudo,
// which would ask for the password again, does not run a second time, for what an update cut off before it left there
// either: the next ur update removes that first.
func TestUpdateCtrlCAtTheFirstPasswordAsksForNoOther(t *testing.T) {
	for _, testCase := range []struct{ packaged, left bool }{{}, {left: true}, {packaged: true}, {packaged: true, left: true}} {
		packaged := testCase.packaged
		world := newTestUpdateWorld(t, testUpdateOld)
		leftovers := []string{
			filepath.Join(world.settings.ScriptLibDirectory, ".incoming", "ur-"+testUpdateNew+"-linux-amd64.tar.gz"),
			filepath.Join(world.settings.ScriptLibDirectory, testUpdateNew, "ur"),
		}
		if packaged {
			leftovers = []string{filepath.Join(world.settings.PackageCacheDirectory, "ur_"+testUpdateNew+"_amd64.deb")}
			world.installPackage(testUpdateOld)
			world.runner.tools["dpkg"] = true
			world.runner.dpkgOwner = "ur\tURnetwork <support@ur.io>"
		} else {
			world.installScript(testUpdateOld)
		}
		for _, path := range leftovers {
			if !testCase.left {
				break
			}
			if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte("cut off"), 0o644)); err != nil {
				t.Fatal(err)
			}
		}
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		asked := 0
		world.host.run = func(runCtx context.Context, argv []string) ([]byte, error) {
			if argv[0] != "sudo" {
				return world.runner.run(runCtx, argv)
			}
			asked += 1
			cancel()
			return nil, errors.New("signal: interrupt")
		}
		before := world.snapshot()
		code, stdout, stderr := world.updateIn(ctx, &testTty{lines: []string{"y"}})
		if code != urExitFailed || asked != 1 || strings.Contains(stderr, "cleaning up failed") {
			t.Errorf("%+v: sudo asked %d times: %d %q %q", testCase, asked, code, stdout, stderr)
		}
		if !maps.Equal(before, world.snapshot()) {
			t.Errorf("%+v: something changed", testCase)
		}
	}
}

// Ctrl-C ends the rename of a rollback once it is done: ur says which release is in use then.
func TestUpdateRollbackCutOffAfterItsRenameSaysSo(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateFirst)
	world.installScript(testUpdateOld)
	world.host.run = func(runCtx context.Context, argv []string) ([]byte, error) {
		output, err := world.runner.run(runCtx, argv)
		if err == nil && argv[0] == "sudo" && slices.Contains(argv, "mv") {
			return output, errors.New("signal: interrupt")
		}
		return output, err
	}
	code, _, stderr := world.update(&testTty{lines: []string{"y"}}, "--rollback")
	if code != urExitFailed || !strings.Contains(stderr, "ur is "+testUpdateFirst+" all the same") || strings.Contains(stderr, "still") {
		t.Fatalf("%d %q", code, stderr)
	}
	if target := world.linkTarget(); target != filepath.Join(world.settings.ScriptLibDirectory, testUpdateFirst, "ur") {
		t.Fatalf("the link names %s", target)
	}
}

// UPD-3: no statement older than one seen, and no release at or below the running one; the floor survives a new ur.
func TestUpdateNeverTakesAnOlderStatement(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateNew)
	world.installScript(testUpdateNew)
	world.promote(testUpdateLater, 1, testUpdateStart.Add(-time.Hour), false)
	if code, stdout, stderr := world.update(nil, "--check"); code != urUpdateExitNewer {
		t.Fatalf("the newer statement: %d %q %q", code, stdout, stderr)
	}
	// ur.io replays an older signed statement
	world.promote(testUpdateNext, 1, testUpdateStart.Add(-2*time.Hour), false)
	for range 2 {
		code, stdout, stderr := world.update(nil, "--check")
		if code != urExitFailed || !strings.Contains(stderr, "ur.io sent an older release statement than one already seen") {
			t.Fatalf("the replay: %d %q %q", code, stdout, stderr)
		}
	}
	if state := world.readState(); state.Floor != testUpdateLater {
		t.Fatalf("the floor is %q", state.Floor)
	}
	// the same release signed earlier is a replay too
	world.promote(testUpdateLater, 1, testUpdateStart.Add(-3*time.Hour), false)
	if code, _, stderr := world.update(nil, "--check"); code != urExitFailed || !strings.Contains(stderr, "older release statement") {
		t.Fatalf("an older statement of the same release: %d %q", code, stderr)
	}

	// another person, whose ur runs newer than the statement: nothing is offered
	sam := newTestUpdateWorld(t, testUpdateNew)
	sam.installScript(testUpdateNew)
	sam.promote(testUpdateOld, 1, testUpdateStart.Add(-time.Hour), false)
	code, stdout, stderr := sam.update(&testTty{lines: []string{"y"}})
	if code != urExitOk || !strings.Contains(stdout, "ur "+testUpdateNew+" is the newest") || len(sam.runner.sudoSteps()) != 0 {
		t.Fatalf("an older release than the running one: %d %q %q", code, stdout, stderr)
	}
}

// UPD-3: a statement past its expires still moves ur forward, and ur says it can't confirm it's up to date; the
// holders' promotion again clears it.
func TestUpdateExpiredStatementStillMovesForward(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	world.clock = testUpdateStart.Add(61 * 24 * time.Hour)
	expired := "The newest release statement ur can find expired on 2027-02-08, so ur can't confirm it's up to date."
	code, stdout, stderr := world.update(nil, "--dry-run")
	if code != urExitOk || !strings.Contains(stdout, expired) || !strings.Contains(stdout, "Update ur "+testUpdateOld+" to "+testUpdateNew) || !strings.Contains(stdout, "Nothing was done") {
		t.Fatalf("an expired statement: %d %q %q", code, stdout, stderr)
	}
	if len(world.runner.sudoSteps()) != 0 {
		t.Fatalf("--dry-run ran %v", world.runner.sudoSteps())
	}
	code, stdout, _ = world.update(&testTty{lines: []string{"y"}})
	if code != urExitOk || !strings.Contains(stdout, "ur is "+testUpdateNew+" now") {
		t.Fatalf("the expired statement's update: %d %q", code, stdout)
	}

	// promoted again, with a fresh expires: the warning clears
	world.host.version = testUpdateNew
	world.promote(testUpdateNew, 1, world.clock.Add(-time.Hour), false)
	code, stdout, stderr = world.update(nil, "--check")
	if code != urExitOk || strings.Contains(stdout, "expired") {
		t.Fatalf("after the promotion again: %d %q %q", code, stdout, stderr)
	}
}

// UPD-3: a statement's age is judged by the latest of the clock, the api's time and signed, and a wrong clock is named.
func TestUpdateJudgesAgeByTheLatestTime(t *testing.T) {
	signed := testUpdateStart.Add(-time.Hour)
	setUp := func() *testUpdateWorld {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		world.promote(testUpdateNew, 1, signed, false)
		return world
	}

	// the clock 90 days back from a time past expires: still expired, by the api's time, and the clock named
	world := setUp()
	world.apiTime = testUpdateStart.Add(61 * 24 * time.Hour)
	world.apiKnown = true
	world.clock = world.apiTime.Add(-90 * 24 * time.Hour)
	_, stdout, _ := world.update(nil, "--check")
	if !strings.Contains(stdout, "expired on 2027-02-08") || !strings.Contains(stdout, "This computer's clock is") || !strings.Contains(stdout, "behind") {
		t.Fatalf("a clock set back: %q", stdout)
	}

	// 5 days ahead of the api's time with a fresh statement: not expired, the clock named
	world = setUp()
	world.apiTime = testUpdateStart
	world.apiKnown = true
	world.clock = testUpdateStart.Add(5 * 24 * time.Hour)
	_, stdout, _ = world.update(nil, "--check")
	if strings.Contains(stdout, "expired") || !strings.Contains(stdout, "This computer's clock is 5 days ahead of the api's time") {
		t.Fatalf("a clock ahead: %q", stdout)
	}
	// the same clock past expires with no api time from the last day counts alone
	world = setUp()
	world.clock = testUpdateStart.Add(61 * 24 * time.Hour)
	_, stdout, _ = world.update(nil, "--check")
	if !strings.Contains(stdout, "expired on") || strings.Contains(stdout, "clock is") {
		t.Fatalf("the clock alone: %q", stdout)
	}

	// a clock earlier than signed: wrong by definition, named, and age judged from signed
	world = setUp()
	world.clock = signed.Add(-2 * 24 * time.Hour)
	_, stdout, _ = world.update(nil, "--check")
	if strings.Contains(stdout, "expired") || !strings.Contains(stdout, "This computer's clock is 2 days behind: it is earlier than the newest release statement's signing") {
		t.Fatalf("a clock before signed: %q", stdout)
	}

	// no time moves ur backward: a clock far ahead still refuses a replay
	world = setUp()
	world.update(nil, "--check")
	world.promote("2026.12.8-9", 1, signed.Add(time.Hour), false)
	world.clock = testUpdateStart.Add(400 * 24 * time.Hour)
	if code, _, stderr := world.update(nil, "--check"); code != urExitFailed || !strings.Contains(stderr, "older release statement") {
		t.Fatalf("a replay under a far clock: %d %q", code, stderr)
	}
}

// UPD-4: a release whose binary exits at start fails its self-test, and the link goes back at once.
func TestUpdateSelfTestFailureGoesBackAtOnce(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), true)
	code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
	if code != urExitFailed || !strings.Contains(stderr, "failed its self-test") || !strings.Contains(stderr, "went back to "+testUpdateOld+" at once") {
		t.Fatalf("%d %q %q", code, stdout, stderr)
	}
	if target := world.linkTarget(); target != filepath.Join(world.settings.ScriptLibDirectory, testUpdateOld, "ur") {
		t.Fatalf("the link names %s", target)
	}
	if _, err := os.Stat(filepath.Join(world.settings.ScriptLibDirectory, testUpdateNew)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the failed release's folder stays: %v", err)
	}
	world.runner.checkNamed(t, stdout)
}

// UPD-4: an update cut off after the copy, or after the unpack, leaves ur working, and the next update cleans first;
// --rollback goes back, and the floor offers the newer release again; the release before is kept, no older one.
func TestUpdateCutOffLeavesUrWorking(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	link := filepath.Join(world.settings.ScriptBinDirectory, "ur")
	runs := func(version string) {
		t.Helper()
		output, err := exec.Command(link, "--version").Output()
		if err != nil || strings.TrimSpace(string(output)) != "ur "+testUpdateBinaryVersion(version) {
			t.Fatalf("ur through the link: %q %v, not %s", output, err, version)
		}
	}

	// killed after the copy: every step from the fourth on fails, cleanup included
	world.runner.failFrom = 3
	if code, _, stderr := world.update(&testTty{lines: []string{"y"}}); code != urExitFailed {
		t.Fatalf("the cut-off update: %d %q", code, stderr)
	}
	runs(testUpdateOld)
	if entries, _ := os.ReadDir(filepath.Join(world.settings.ScriptLibDirectory, ".incoming")); len(entries) != 1 {
		t.Fatalf("the cut-off copy: %v", entries)
	}
	world.runner.failFrom = -1
	code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
	if code != urExitOk || !strings.Contains(stdout, "left by an update that did not finish") {
		t.Fatalf("the next update: %d %q %q", code, stdout, stderr)
	}
	world.runner.checkNamed(t, stdout)
	runs(testUpdateNew)

	// killed after the unpack, on the next release
	world.host.version = testUpdateNew
	world.promote(testUpdateNext, 1, testUpdateStart, false)
	world.runner.failFrom = world.runner.sudoCount + 5
	if code, _, stderr := world.update(&testTty{lines: []string{"y"}}); code != urExitFailed {
		t.Fatalf("the cut-off update: %d %q", code, stderr)
	}
	runs(testUpdateNew)
	world.runner.failFrom = -1
	code, stdout, stderr = world.update(&testTty{lines: []string{"y"}})
	if code != urExitOk || !strings.Contains(stdout, "first, "+filepath.Join(world.settings.ScriptLibDirectory, testUpdateNext)+", left by an update") {
		t.Fatalf("the next update: %d %q %q", code, stdout, stderr)
	}
	runs(testUpdateNext)
	// the one before is kept, and no older one
	versions, err := urUpdateReleaseFolders(world.settings.ScriptLibDirectory)
	if err != nil || len(versions) != 2 || versions[0].text != testUpdateNext || versions[1].text != testUpdateNew {
		t.Fatalf("the kept releases: %v %v", versions, err)
	}

	// the disk fills during an unpack: the new folder goes, nothing in use changes
	world.host.version = testUpdateNext
	world.promote(testUpdateLater, 1, testUpdateStart.Add(time.Hour), false)
	world.runner.failWords = map[string]bool{"tar": true}
	if code, _, stderr := world.update(&testTty{lines: []string{"y"}}); code != urExitFailed || !strings.Contains(stderr, "nothing in use changed") {
		t.Fatalf("a full disk: %d %q", code, stderr)
	}
	runs(testUpdateNext)
	if _, err := os.Stat(filepath.Join(world.settings.ScriptLibDirectory, testUpdateLater)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the unpacked folder stays: %v", err)
	}

	// --rollback, then the floor offers the newer release again
	code, stdout, stderr = world.update(&testTty{lines: []string{"y"}}, "--rollback")
	if code != urExitOk || !strings.Contains(stdout, "ur is "+testUpdateNew+" again") {
		t.Fatalf("--rollback: %d %q %q", code, stdout, stderr)
	}
	world.runner.checkNamed(t, stdout)
	runs(testUpdateNew)
	world.host.version = testUpdateNew
	if code, stdout, _ := world.update(nil, "--check"); code != urUpdateExitNewer || !strings.Contains(stdout, "ur "+testUpdateLater+" is out") {
		t.Fatalf("after the rollback: %d %q", code, stdout)
	}
}

// UPD-5: each package kind updates through its own manager, from a copy checked again in root's folder, and ur writes
// no file a package owns; another vendor's package is left alone, and --rollback names the manager's way back.
func TestUpdatePackageInstallsThroughTheirManagers(t *testing.T) {
	cases := []struct {
		name  string
		tools []string
		set   func(runner *testUpdateRunner)
		file  string
		want  []string
	}{
		{"a .deb through apt-get", []string{"dpkg", "apt-get"}, func(runner *testUpdateRunner) { runner.dpkgOwner = "ur\tURnetwork <support@ur.io>" },
			"ur_" + testUpdateNew + "_amd64.deb", []string{"apt-get", "install"}},
		{"a .deb with no apt-get", []string{"dpkg"}, func(runner *testUpdateRunner) { runner.dpkgOwner = "ur\tURnetwork <support@ur.io>" },
			"ur_" + testUpdateNew + "_amd64.deb", []string{"dpkg", "-i"}},
		{"an .rpm through dnf", []string{"rpm", "dnf"}, func(runner *testUpdateRunner) { runner.rpmOwner = "ur\tURnetwork" },
			"ur-" + testUpdateNew + ".x86_64.rpm", []string{"dnf", "install", "-y"}},
		{"an .rpm with no dnf", []string{"rpm"}, func(runner *testUpdateRunner) { runner.rpmOwner = "ur\tURnetwork" },
			"ur-" + testUpdateNew + ".x86_64.rpm", []string{"rpm", "-U"}},
		{"a .pkg.tar.zst through pacman", []string{"pacman"}, func(runner *testUpdateRunner) { runner.pacmanOwner = "ur\tURnetwork <support@ur.io>" },
			"ur-" + testUpdateNew + "-x86_64.pkg.tar.zst", []string{"pacman", "-U", "--noconfirm"}},
	}
	for _, testCase := range cases {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installPackage(testUpdateOld)
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		for _, tool := range testCase.tools {
			world.runner.tools[tool] = true
		}
		testCase.set(world.runner)
		binary, _ := os.ReadFile(world.settings.PackageBinPath)
		copied := filepath.Join(world.settings.PackageCacheDirectory, testCase.file)
		want := append(testCase.want, copied)
		code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
		if code != urExitOk || !strings.Contains(stdout, "    sudo "+urUpdateQuote(want)+"\n") {
			t.Errorf("%s: %d %q %q", testCase.name, code, stdout, stderr)
			continue
		}
		if len(world.runner.managed) != 1 || !slices.Equal(world.runner.managed[0], want) {
			t.Errorf("%s: the managers ran %v", testCase.name, world.runner.managed)
		}
		world.runner.checkNamed(t, stdout)
		if _, err := os.Stat(copied); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the copy in root's folder stays: %v", testCase.name, err)
		}
		if after, _ := os.ReadFile(world.settings.PackageBinPath); string(after) != string(binary) {
			t.Errorf("%s: ur wrote the package's own file", testCase.name)
		}
		for _, step := range world.runner.sudoSteps() {
			if strings.Contains(step, filepath.Dir(world.settings.PackageBinPath)) {
				t.Errorf("%s: sudo touched the package's folder: %s", testCase.name, step)
			}
		}

		// --rollback names the manager's way back and changes nothing
		steps := len(world.runner.sudoSteps())
		code, stdout, _ = world.update(&testTty{lines: []string{"y"}}, "--rollback")
		if code != urExitOk || !strings.Contains(stdout, "install the previous release's package") || len(world.runner.sudoSteps()) != steps {
			t.Errorf("%s: --rollback: %d %q", testCase.name, code, stdout)
		}
	}

	// a package of another vendor owns /usr/bin/ur
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installPackage(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	world.runner.tools["dpkg"] = true
	world.runner.dpkgOwner = "ur\tSomeone Else <someone@vendor.example>"
	code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
	if code != urExitOk || !strings.Contains(stdout, "not URnetwork's") || len(world.runner.sudoSteps()) != 0 {
		t.Fatalf("another vendor's package: %d %q %q", code, stdout, stderr)
	}
}

// UPD-6's Linux half and its macOS and Windows lines: every other install is named, nothing is written and no sudo
// runs, and --check still says a newer release is out.
func TestUpdateOtherInstallsAreNamed(t *testing.T) {
	cases := []struct {
		name  string
		set   func(world *testUpdateWorld)
		want  string
		check int
	}{
		{"a snap", func(world *testUpdateWorld) { world.environment["SNAP"] = "/snap/ur/1" }, "snapd updates it: snap refresh", urUpdateExitNewer},
		{"a cloud image", func(world *testUpdateWorld) {
			os.MkdirAll(filepath.Dir(world.settings.ImageMarkerPath), 0o755)
			os.WriteFile(world.settings.ImageMarkerPath, []byte("ur-indexer 2026.12.9-1 gcp\n"), 0o644)
		}, "The apps' cloud wizard updates it", urUpdateExitNewer},
		{"Homebrew", func(world *testUpdateWorld) {
			brewed := filepath.Join(world.settings.HomebrewPrefixes[0], "bin", "ur")
			os.MkdirAll(filepath.Dir(brewed), 0o755)
			os.WriteFile(brewed, testUpdateStub(testUpdateOld, false), 0o755)
			world.host.executable = func() (string, error) { return brewed, nil }
		}, "brew upgrade ur", urUpdateExitNewer},
		{"a build from source", func(world *testUpdateWorld) { world.host.version = "" }, "A development build doesn't update itself.", urExitFailed},
		{"macOS", func(world *testUpdateWorld) { world.host.goos = "darwin" }, "install.sh again, or the next .pkg", urUpdateExitNewer},
		{"Windows", func(world *testUpdateWorld) { world.host.goos = "windows" }, "the next zip updates it", urUpdateExitNewer},
		{"nothing URnetwork's put in place", func(world *testUpdateWorld) {
			elsewhere := filepath.Join(world.root, "home", "dana", "bin", "ur")
			os.MkdirAll(filepath.Dir(elsewhere), 0o755)
			os.WriteFile(elsewhere, testUpdateStub(testUpdateOld, false), 0o755)
			world.host.executable = func() (string, error) { return elsewhere, nil }
		}, "ur update only checks", urUpdateExitNewer},
	}
	for _, testCase := range cases {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		testCase.set(world)
		before := world.snapshot()
		code, stdout, stderr := world.update(&testTty{lines: []string{"y"}})
		if code != urExitOk || !strings.Contains(stdout, testCase.want) {
			t.Errorf("%s: %d %q %q", testCase.name, code, stdout, stderr)
		}
		if !maps.Equal(before, world.snapshot()) || len(world.runner.sudoSteps()) != 0 {
			t.Errorf("%s: something changed: %v", testCase.name, world.runner.sudoSteps())
		}
		if code, _, _ := world.update(nil, "--check"); code != testCase.check {
			t.Errorf("%s: --check exits %d", testCase.name, code)
		}
	}
}

// UPD-7: a newer pair is trusted only through key statements read in order, each under the pair before it; a broken
// or withheld statement stops the update; a ur built with the newest pair refuses the sums an older one signs.
func TestUpdateKeyStatementsReadInOrder(t *testing.T) {
	setUp := func() *testUpdateWorld {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		world.urio.put("/app/ur/keys/release-keys-2.json", world.keyStatement(2))
		world.urio.put("/app/ur/keys/release-keys-3.json", world.keyStatement(3))
		world.promote(testUpdateNew, 3, testUpdateStart.Add(-time.Hour), false)
		return world
	}

	world := setUp()
	code, stdout, stderr := world.update(nil, "--check")
	if code != urUpdateExitNewer {
		t.Fatalf("sums by pair 3 through statements 2 and 3: %d %q %q", code, stdout, stderr)
	}
	keys := []string{}
	for _, path := range world.urio.requestPaths() {
		if strings.Contains(path, "/keys/") {
			keys = append(keys, filepath.Base(path))
		}
	}
	if !slices.Equal(keys, []string{"release-keys-2.json", "release-keys-3.json", "release-keys-4.json"}) {
		t.Fatalf("the statements were read as %v", keys)
	}
	if code, stdout, _ := world.update(&testTty{lines: []string{"y"}}); code != urExitOk || !strings.Contains(stdout, "ur is "+testUpdateNew+" now") {
		t.Fatalf("the update under pair 3: %d %q", code, stdout)
	}

	// statement 3 with one of its four signatures broken
	world = setUp()
	statement := &urUpdateKeyStatement{}
	if err := json.Unmarshal(world.keyStatement(3), statement); err != nil {
		t.Fatal(err)
	}
	statement.Signatures.PreviousMldsa = string(releaseTestMldsaSignature(t, world.pair(2).mldsa, []byte("other bytes")))
	broken, _ := json.Marshal(statement)
	world.urio.put("/app/ur/keys/release-keys-3.json", broken)
	code, _, stderr = world.update(nil, "--check")
	if code != urExitFailed || !strings.Contains(stderr, "the key statement release-keys-3.json: pair 2's signatures over it") {
		t.Fatalf("a broken statement: %d %q", code, stderr)
	}

	// statement 2 withheld: pair 3's sums are refused
	world = setUp()
	world.urio.remove("/app/ur/keys/release-keys-2.json")
	code, _, stderr = world.update(nil, "--check")
	if code != urExitFailed || !strings.Contains(stderr, "signed by release keys this ur can't reach from its own") {
		t.Fatalf("a withheld statement: %d %q", code, stderr)
	}

	// statements 2 and 3 out, sums still by pair 1: only the newest pair reached signs
	world = setUp()
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	if code, _, stderr := world.update(nil, "--check"); code != urExitFailed || !strings.Contains(stderr, "pair 3") {
		t.Fatalf("sums by pair 1 past pair 3: %d %q", code, stderr)
	}

	// a ur built with pair 3 refuses the sums pair 1 signs
	world = setUp()
	world.pinned = 3
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	if code, _, stderr := world.update(nil, "--check"); code != urExitFailed || !strings.Contains(stderr, "not signed by both release keys of pair 3") {
		t.Fatalf("pair 1's sums under a pair 3 build: %d %q", code, stderr)
	}
}

// UPD-10: only the person updates ur: an agent and root are refused, and --yes with no terminal goes on only where
// sudo -n needs no password; with neither, ur update checks and says, changing nothing.
func TestUpdateOnlyThePersonUpdates(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	before := world.snapshot()

	world.harness = true
	for _, args := range [][]string{{}, {"--yes"}, {"--rollback"}, {"--rollback", "--yes"}} {
		code, _, stderr := world.update(&testTty{lines: []string{"y"}}, args...)
		if code != urExitFailed || !strings.Contains(stderr, "never under a harness process") {
			t.Fatalf("an agent's %v: %d %q", args, code, stderr)
		}
	}
	if code, _, _ := world.update(nil, "--check"); code != urUpdateExitNewer {
		t.Fatalf("an agent's --check exits %d", code)
	}
	if code, stdout, _ := world.update(nil, "--dry-run"); code != urExitOk || !strings.Contains(stdout, "Nothing was done") {
		t.Fatalf("an agent's --dry-run: %d %q", code, stdout)
	}
	world.harness = false

	world.euid = 0
	if code, _, stderr := world.update(&testTty{lines: []string{"y"}}); code != urExitFailed || !strings.Contains(stderr, "Run ur update as yourself. It asks sudo for the steps that need root.") {
		t.Fatalf("as root: %d %q", code, stderr)
	}
	world.euid = 1000

	code, stdout, _ := world.update(nil)
	if code != urExitOk || !strings.Contains(stdout, "No terminal to ask on, so nothing changed") {
		t.Fatalf("no terminal, no --yes: %d %q", code, stdout)
	}
	world.runner.sudoAsksPassword = true
	if code, _, stderr := world.update(nil, "--yes"); code != urExitFailed || !strings.Contains(stderr, "goes on only where sudo -n needs no password") {
		t.Fatalf("--yes where sudo asks a password: %d %q", code, stderr)
	}
	if !maps.Equal(before, world.snapshot()) || len(world.runner.sudoSteps()) != 0 {
		t.Fatalf("a refusal changed something: %v", world.runner.sudoSteps())
	}

	world.runner.sudoAsksPassword = false
	code, stdout, stderr := world.update(nil, "--yes")
	if code != urExitOk || !strings.Contains(stdout, "ur is "+testUpdateNew+" now") {
		t.Fatalf("--yes where sudo -n passes: %d %q %q", code, stdout, stderr)
	}
	for _, step := range world.runner.sudoSteps() {
		if !strings.HasPrefix(step, "sudo -n ") {
			t.Fatalf("with no terminal sudo ran %q", step)
		}
	}
	world.runner.checkNamed(t, stdout)
}

// UPD-13: what is read before verifying stops at its fixed cap, an archive at its listed size; the part kept is removed,
// and against an honest stand-in the next update goes on.
func TestUpdateDownloadsStopAtTheirCaps(t *testing.T) {
	base := "/app/ur/" + testUpdateNew + "/"
	for _, testCase := range []struct {
		path string
		want string
	}{
		{"/app/ur/latest.json", "latest.json passed its limit of 64 KiB"},
		{base + "SHA256SUMS", "SHA256SUMS passed its limit of 1 MiB"},
		{base + "SHA256SUMS.sig", "SHA256SUMS.sig passed its limit of 16 KiB"},
		{base + "SHA256SUMS.mldsa", "SHA256SUMS.mldsa passed its limit of 16 KiB"},
		{"/app/ur/keys/release-keys-2.json", "release-keys-2.json passed its limit of 64 KiB"},
	} {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		world.urio.sendWithoutEnd(testCase.path)
		code, _, stderr := world.update(nil, "--check")
		if code != urExitFailed || !strings.Contains(stderr, testCase.want) || strings.Count(stderr, "refused: ") != 1 {
			t.Errorf("%s without end: %d %q", testCase.path, code, stderr)
		}
	}

	archive := testUpdateArchiveName(testUpdateNew)
	path := "/releases/download/v" + testUpdateNew + "/" + archive
	for _, testCase := range []struct {
		name  string
		serve func(world *testUpdateWorld, release *testUpdateRelease)
		want  string
	}{
		{"bytes past its listed size", func(world *testUpdateWorld, release *testUpdateRelease) {
			world.github.put(path, append(slices.Clone(release.files[archive]), "and more"...))
		}, "passed its listed size"},
		{"without end", func(world *testUpdateWorld, release *testUpdateRelease) {
			world.github.sendWithoutEnd(path)
		}, "passed its listed size"},
		{"short", func(world *testUpdateWorld, release *testUpdateRelease) {
			world.github.put(path, release.files[archive][:len(release.files[archive])-10])
		}, "does not match its signed sum"},
	} {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		release := world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		testCase.serve(world, release)
		before := world.snapshot()
		code, _, stderr := world.update(&testTty{lines: []string{"y"}})
		if code != urExitFailed || !strings.Contains(stderr, testCase.want) {
			t.Errorf("an archive %s: %d %q", testCase.name, code, stderr)
		}
		if _, err := os.Stat(filepath.Join(world.cache, archive)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("an archive %s: the part kept stays: %v", testCase.name, err)
		}
		if !maps.Equal(before, world.snapshot()) || len(world.runner.sudoSteps()) != 0 {
			t.Errorf("an archive %s: something changed", testCase.name)
		}
		// an honest stand-in: the update goes on
		world.github.put(path, release.files[archive])
		if code, stdout, stderr := world.update(&testTty{lines: []string{"y"}}); code != urExitOk {
			t.Errorf("after an archive %s: %d %q %q", testCase.name, code, stdout, stderr)
		}
	}
}

// UPD-13: a download writes no byte past its listed size, though it reads one more to learn that there is one.
func TestUpdateWritesNoBytePastTheListedSize(t *testing.T) {
	const size = 70000
	for _, test := range []struct {
		what string
		sent int
		over bool
	}{{"shorter", size - 1, false}, {"whole", size, false}, {"one byte more", size + 1, true}, {"far more", 40 * size, true}} {
		body, kept := bytes.NewReader(make([]byte, test.sent)), &bytes.Buffer{}
		over, err := urUpdateCopy(kept, body, size)
		if err != nil || over != test.over || kept.Len() != min(test.sent, size) {
			t.Errorf("%s: over %t, %d bytes written, %v", test.what, over, kept.Len(), err)
		}
		if read := test.sent - body.Len(); size+1 < read {
			t.Errorf("%s: %d bytes read", test.what, read)
		}
	}
}

// §45.11: a check is a GET of a public file with User-Agent ur and no cookie, query, account, token or version; a
// download names only its file.
func TestUpdateCheckNamesNoOne(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	if code, _, _ := world.update(&testTty{lines: []string{"y"}}); code != urExitOk {
		t.Fatalf("the update exits %d", code)
	}
	for _, server := range []*testUpdateServer{world.urio, world.github} {
		server.stateLock.Lock()
		requests := slices.Clone(server.requests)
		server.stateLock.Unlock()
		for _, request := range requests {
			if request.Method != "GET" || request.URL.RawQuery != "" || request.Header.Get("User-Agent") != "ur" {
				t.Errorf("a request names more than its file: %v", testUpdateRequestLines(requests))
			}
			for name := range request.Header {
				if name != "User-Agent" && name != "Accept-Encoding" {
					t.Errorf("a request carries %s", name)
				}
			}
			if strings.Contains(request.URL.Path, testUpdateOld) {
				t.Errorf("a request names the running version: %s", request.URL.Path)
			}
		}
	}
}

// --self-test passes only where this build's pins parse.
func TestUpdateSelfTestChecksThePins(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	if code, stdout, _ := world.update(nil, "--self-test"); code != urExitOk || !strings.Contains(stdout, "self-test passed") {
		t.Fatalf("with pins: %d %q", code, stdout)
	}
	world.host.releaseKeys = urUpdateBuiltInKeys
	if code, _, stderr := world.update(nil, "--self-test"); code != urExitFailed || !strings.Contains(stderr, "pins no RSA release key") {
		t.Fatalf("a source build's: %d %q", code, stderr)
	}
}

// The process names that read as a harness, with a daemon's answer and without, update.caller's closed answer for a caller
// the daemon cannot name, and no answer from a daemon whose run store is shut, which leaves it to the names (UPD-8).
func TestUpdateCallerRule(t *testing.T) {
	settings := defaultUrUpdateSettings()
	ancestry := func(names ...string) []*sidecar.ProcessInfo {
		processes := []*sidecar.ProcessInfo{}
		for i, name := range names {
			processes = append(processes, &sidecar.ProcessInfo{Identity: sidecar.ProcessIdentity{Pid: 100 + i}, Name: name})
		}
		return processes
	}
	for _, testCase := range []struct {
		names []string
		under bool
	}{
		{[]string{"ur", "zsh", "Terminal", "launchd"}, false},
		{[]string{"ur", "bash", "claude", "zsh"}, true},
		{[]string{"ur", "sh", "codex-aarch64-apple-darwin"}, true},
		{[]string{"ur", "node", "zsh"}, true},
		{[]string{"claude", "zsh"}, false},
	} {
		if under := urUpdateHarnessNamed(ancestry(testCase.names...), settings.HarnessProcessNames); under != testCase.under {
			t.Errorf("%v: under a harness %v", testCase.names, under)
		}
	}
	// a daemon that knows of no run says nothing for a harness ur is not set up in, or on another instance (UPD-10)
	for _, testCase := range []struct {
		names    []string
		answered bool
		under    bool
	}{
		{[]string{"ur", "bash", "claude", "zsh"}, true, true},
		{[]string{"ur", "sh", "codex-aarch64-apple-darwin"}, true, true},
		{[]string{"ur", "bash", "node", "sshd"}, true, false},
		{[]string{"ur", "bash", "node", "sshd"}, false, true},
		{[]string{"ur", "zsh", "Terminal", "launchd"}, true, false},
	} {
		if under := urUpdateHarnessNamed(ancestry(testCase.names...), urUpdateHarnessNames(settings, testCase.answered)); under != testCase.under {
			t.Errorf("%v, with a daemon's answer %t: under a harness %t", testCase.names, testCase.answered, under)
		}
	}
	methods := urUpdateCallerMethods(&urDaemonNetwork{})
	if len(methods) != 1 || methods[0].Name != urDaemonMethodUpdateCaller {
		t.Fatalf("the methods: %v", methods)
	}
	result, err := methods[0].Handler(context.Background(), &sidecar.DaemonCall{})
	if err != nil || !result.(*urUpdateCallerResult).HarnessAncestor {
		t.Fatalf("a caller the daemon cannot name: %v %v", result, err)
	}
	named := &sidecar.DaemonCall{Sidecar: &sidecar.Sidecar{}, Hello: &sidecar.DaemonHello{PeerPid: int64(os.Getpid())}}
	if result, err := methods[0].Handler(t.Context(), named); !errors.Is(err, sidecar.ErrSidecarStoreLocked) {
		t.Fatalf("a daemon whose run store is shut answers %v %v", result, err)
	}
}

// A daemon that knows of no harness run above the caller does not end the question: the caller's own ancestors are read
// too, by the names of the harness programs alone, and by every name where no daemon answers.
func TestUpdateCallerIsReadBesideTheDaemonsAnswer(t *testing.T) {
	settings := defaultUrUpdateSettings()
	ancestors, err := sidecar.ProcessAncestors(sidecar.SystemProcessTable(), os.Getpid(), settings.CallerAncestorDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	if len(ancestors) < 2 {
		t.Skip("this process has no parent to name")
	}
	parent := strings.TrimSuffix(strings.ToLower(ancestors[1].Name), ".exe")
	knows := &atomic.Bool{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urDaemonMethodUpdateCaller, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
			return &urUpdateCallerResult{HarnessAncestor: knows.Load()}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	none := filepath.Join(t.TempDir(), "none")
	for _, testCase := range []struct {
		name       string
		socketPath string
		knows      bool
		harnesses  []string
		runtimes   []string
		under      bool
	}{
		{name: "a run the daemon knows", socketPath: daemon.socketPath, knows: true, under: true},
		{name: "a harness the daemon knows no run of", socketPath: daemon.socketPath, harnesses: []string{parent}, under: true},
		{name: "a runtime that harnesses share", socketPath: daemon.socketPath, harnesses: []string{parent}, runtimes: []string{parent}},
		{name: "that runtime with no daemon", socketPath: none, harnesses: []string{parent}, runtimes: []string{parent}, under: true},
		{name: "no harness", socketPath: daemon.socketPath},
	} {
		knows.Store(testCase.knows)
		settings.HarnessProcessNames, settings.HarnessRuntimeNames = testCase.harnesses, testCase.runtimes
		cli, _, _ := newTestUrCli(testCase.socketPath)
		if under, err := urUpdateUnderHarness(t.Context(), cli, settings); err != nil || under != testCase.under {
			t.Errorf("%s: under a harness %t: %v", testCase.name, under, err)
		}
	}
}

// A release's binary carries its version with a + before the code (build's sed over sidecar.go), and everything else of
// the release spells it with a -: a check reads the one as the other, on this ur and on a daemon of another release.
func TestUpdateReadsTheVersionAReleaseCarries(t *testing.T) {
	version := sidecar.Version
	t.Cleanup(func() { sidecar.Version = version })
	sidecar.Version = "2026.7.6+985989570"
	host := newUrUpdateHost()
	if parsed, err := parseUrUpdateVersion(host.version); err != nil || parsed.text != "2026.7.6-985989570" {
		t.Fatalf("a release's own version is read as %q: %v", host.version, err)
	}
	cli, _, _ := newTestUrCli("")
	host.goos = "linux"
	cli.updateHost = host
	refusal := &sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: "2026.7.5+985989001"}
	if line, ok := cli.updater().skewLine(refusal); !ok || line != "the daemon runs 2026.7.5-985989001; ur is 2026.7.6-985989570: it restarts when idle" {
		t.Fatalf("a daemon of another release reads %q, %t", line, ok)
	}
}

// Release versions compare number by number, the code last.
func TestUpdateVersionsCompareNumberByNumber(t *testing.T) {
	ordered := []string{"0.4.2", "0.4.3", "2026.1.30-999", "2026.12.9", "2026.12.9-1", "2026.12.9-2", "2026.12.10-1", "2027.1.1-0"}
	for i := range ordered {
		for j := range ordered {
			a, err := parseUrUpdateVersion(ordered[i])
			if err != nil {
				t.Fatal(err)
			}
			b, _ := parseUrUpdateVersion(ordered[j])
			order := a.compare(b)
			if (i < j && 0 <= order) || (i == j && order != 0) || (j < i && order <= 0) {
				t.Errorf("%s against %s: %d", ordered[i], ordered[j], order)
			}
		}
	}
	for _, bad := range []string{"", "v2026.12.9-1", "2026.12", "2026.12.9-", "2026.12.9-1/..", "2026.12.9 -1", "99999999999999999999.1.1"} {
		if _, err := parseUrUpdateVersion(bad); err == nil {
			t.Errorf("%q parsed as a release version", bad)
		}
	}
}

// The second check refuses an archive whose entries leave its folder, or that holds no ur.
func TestUpdateArchiveCheckKeepsEntriesInside(t *testing.T) {
	archive := func(headers ...*tar.Header) string {
		buffer := &bytes.Buffer{}
		zipped := gzip.NewWriter(buffer)
		writer := tar.NewWriter(zipped)
		for _, header := range headers {
			if err := writer.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if 0 < header.Size {
				writer.Write(bytes.Repeat([]byte("x"), int(header.Size)))
			}
		}
		writer.Close()
		zipped.Close()
		path := filepath.Join(t.TempDir(), "archive.tar.gz")
		if err := os.WriteFile(path, buffer.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ur := &tar.Header{Name: "ur", Mode: 0o755, Size: 4, Typeflag: tar.TypeReg}
	for _, testCase := range []struct {
		headers []*tar.Header
		want    string
	}{
		{[]*tar.Header{ur, {Name: "git-remote-ur", Linkname: "ur", Typeflag: tar.TypeSymlink}}, ""},
		{[]*tar.Header{ur, {Name: "escape", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}}, "leading outside its folder"},
		{[]*tar.Header{ur, {Name: "escape", Linkname: "../../bin/sh", Typeflag: tar.TypeSymlink}}, "leading outside its folder"},
		{[]*tar.Header{ur, {Name: "../ur-engine", Mode: 0o755, Size: 1, Typeflag: tar.TypeReg}}, "outside its folder"},
		{[]*tar.Header{ur, {Name: "/usr/bin/ur", Mode: 0o755, Size: 1, Typeflag: tar.TypeReg}}, "outside its folder"},
		{[]*tar.Header{ur, {Name: "device", Typeflag: tar.TypeChar}}, "neither a file, a folder nor a link"},
		{[]*tar.Header{{Name: "ur-engine", Mode: 0o755, Size: 1, Typeflag: tar.TypeReg}}, "holds no ur"},
	} {
		path := archive(testCase.headers...)
		sum, err := urReleaseFileSum(path)
		if err != nil {
			t.Fatal(err)
		}
		info, _ := os.Stat(path)
		err = urUpdateCheckArchive(path, "ur-test.tar.gz", sum, info.Size(), 256)
		if (testCase.want == "" && err != nil) || (testCase.want != "" && (err == nil || !strings.Contains(err.Error(), testCase.want))) {
			t.Errorf("%s: %v", testCase.headers[len(testCase.headers)-1].Name, err)
		}
	}
}
