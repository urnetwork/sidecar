//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// §22.9's jj row (DESIGN-THIRD-PASS.md 52.3, tests JJ-5 to JJ-7; D-JJ-3), on T2: real jj as the client of a device's
// mount over git-remote-ur, its git relayed to the device's daemon, the push published to evsservice's engine in this
// process and replayed into a second device's bare repository. Each test runs once for every release this host holds
// (sidecartest.JjReleases), a release it lacks named and skipped.
//
//	JJ-5  clone, commit, push, amend, push again and fetch; the second device's git log shows each commit and its
//	      change id
//	JJ-6  a push before ur jj setup is refused with jj's two commands, and the same change lands after it
//	JJ-7  a change on main a non-admin amended and pushed again is refused, and lands on its own ref
//	also  setup refuses a git under 2.42 and a repo whose tip requires git-lfs objects, before it writes anything, and
//	      restates only what no remote holds; a clone ur makes is colocated and set up

package sidecartest_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// Runs test with each release's jj this host holds, skipped when it holds none.
func forEachJj(t *testing.T, test func(t *testing.T, jjPath string)) {
	t.Helper()
	ran := 0
	for _, release := range sidecartest.JjReleases() {
		path, why := release.Find()
		if path == "" {
			t.Logf("skipped jj %s: %s", release.Version, why)
			continue
		}
		t.Logf("jj %s at %s", release.Version, path)
		test(t, path)
		ran += 1
	}
	if ran == 0 {
		t.Skip("this host holds none of §22.9's jj releases")
	}
}

// A world with git-remote-ur whose main holds one commit an admin pushed with git: that admin, a second device, and a
// signal that evs has answered a push since the last one was taken.
func newEvsJjWorld(t *testing.T) (<-chan struct{}, *evsgit.Device, *evsgit.Device) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := evsgit.DefaultWorldSettings()
	settings.HookCommand = evsGitHookCommand(t)
	settings.RemoteHelperCommand = []string{binary, "-test.run=^TestEvsGitRemoteHelperProcess$", "--"}
	world := evsgit.NewWorld(t, settings)
	answered := make(chan struct{}, 1)
	world.SetIntercept(nil, func(request *http.Request) error {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
			select {
			case answered <- struct{}{}:
			default:
			}
		}
		return nil
	})
	admin, device := world.Device("admin", nil), world.Device("agent one", nil)
	dir := admin.Clone()
	admin.Commit(dir, "first", map[string]*string{"README.md": evsgit.Text("hello\n")})
	if out, ok := admin.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the first push: %s", out)
	}
	return answered, admin, device
}

// A plain jj clone of the device's ur:// remote, committing as someone whose email is their own.
func cloneEvsJj(t *testing.T, device *evsgit.Device, jjPath string) string {
	t.Helper()
	parent := t.TempDir()
	device.MustJj(jjPath, parent, "config", "set", "--user", "user.name", "Some One")
	device.MustJj(jjPath, parent, "config", "set", "--user", "user.email", "someone@example.invalid")
	device.MustJj(jjPath, parent, "git", "clone", device.UrRemote(), "clone")
	return filepath.Join(parent, "clone")
}

// ur jj setup's work on dir.
func setupEvsJj(t *testing.T, device *evsgit.Device, jjPath string, dir string, identity *sidecar.EvsJjIdentity) *sidecar.EvsJjSetupResult {
	t.Helper()
	jj := device.OpenJj(jjPath)
	workspace, err := jj.Workspace(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	result, err := jj.Setup(t.Context(), workspace, identity)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// Writes a file into a clone.
func writeEvsJj(t *testing.T, dir string, name string, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// One field of dir's working-copy change.
func evsJjField(device *evsgit.Device, jjPath string, dir string, template string) string {
	return strings.TrimSpace(device.MustJj(jjPath, dir, "log", "--no-graph", "-r", "@", "-T", template))
}

// Waits until reader's own copy of branch is tip, replaying what evs holds after each push it answers: a push to a
// sidecar's own ref is taken at once and published by the mount's queue.
func awaitEvsJjRef(t *testing.T, answered <-chan struct{}, reader *evsgit.Device, branch string, tip string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sidecartest.Scaled(time.Minute))
	defer cancel()
	for {
		err := reader.Replay(branch)
		held := reader.LocalRef("refs/heads/" + branch)
		if held == tip {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s is %q on another device, not %s: %v", branch, held, tip, err)
		case <-answered:
		}
	}
}

// JJ-5: see the file header.
func TestEvsJjRoundTrip(t *testing.T) {
	forEachJj(t, func(t *testing.T, jjPath string) {
		answered, admin, device := newEvsJjWorld(t)
		dir := cloneEvsJj(t, device, jjPath)
		result := setupEvsJj(t, device, jjPath, dir, device.JjIdentity())
		if result.Untested != "" {
			t.Errorf("a release of the row reads untested: %s", result.Untested)
		}
		writeEvsJj(t, dir, "plan.md", "plan\n")
		device.MustJj(jjPath, dir, "describe", "-m", "write the plan")
		changeId, first := evsJjField(device, jjPath, dir, "change_id"), evsJjField(device, jjPath, dir, "commit_id")
		device.MustJj(jjPath, dir, "git", "push", "-c", "@")
		branch := "ur/" + device.SidecarId.String() + "/" + changeId[:12]
		awaitEvsJjRef(t, answered, admin, branch, first)
		// the other device's git log, on its own bare repository
		log := admin.MustGit(admin.Mount.BareDir, "log", "-1", "--format=raw", first)
		if !strings.Contains(log, "change-id "+changeId) || !strings.Contains(log, "write the plan") || !strings.Contains(log, "committer agent one <"+device.Email()+">") {
			t.Fatalf("the other device's git log lacks the change: %s", log)
		}
		// an amend keeps the change and moves its own ref, which takes a forced push
		writeEvsJj(t, dir, "plan.md", "plan, revised\n")
		amended := evsJjField(device, jjPath, dir, "commit_id")
		if amended == first || evsJjField(device, jjPath, dir, "change_id") != changeId {
			t.Fatalf("the amend made %s of %s", amended, first)
		}
		device.MustJj(jjPath, dir, "git", "push", "-b", branch)
		awaitEvsJjRef(t, answered, admin, branch, amended)
		if log := admin.MustGit(admin.Mount.BareDir, "log", "-1", "--format=raw", amended); !strings.Contains(log, "change-id "+changeId) {
			t.Fatalf("the amended commit lost its change id: %s", log)
		}
		if err := admin.Fsck(); err != nil {
			t.Error(err)
		}
		// main moves by git, and jj fetches it
		gitDir := admin.Clone()
		second := admin.Commit(gitDir, "second", map[string]*string{"README.md": evsgit.Text("hello again\n")})
		if out, ok := admin.Push(gitDir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the admin's push: %s", out)
		}
		if err := device.Replay("main"); err != nil {
			t.Fatal(err)
		}
		device.MustJj(jjPath, dir, "git", "fetch")
		if tip := strings.TrimSpace(device.MustJj(jjPath, dir, "log", "--no-graph", "-r", "main@origin", "-T", "commit_id")); tip != second {
			t.Fatalf("jj fetched %s, not %s", tip, second)
		}
	})
}

// JJ-6: see the file header. The author stays who wrote it.
func TestEvsJjPushBeforeAndAfterSetup(t *testing.T) {
	forEachJj(t, func(t *testing.T, jjPath string) {
		answered, admin, device := newEvsJjWorld(t)
		dir := cloneEvsJj(t, device, jjPath)
		writeEvsJj(t, dir, "a.txt", "one\n")
		device.MustJj(jjPath, dir, "commit", "-m", "one")
		writeEvsJj(t, dir, "b.txt", "two\n")
		device.MustJj(jjPath, dir, "describe", "-m", "two")
		out, ok := device.JjIn(jjPath, dir, "git", "push", "-c", "@")
		if ok || !strings.Contains(out, "jj config set --repo user.name 'agent one'") || !strings.Contains(out, "jj config set --repo user.email "+device.Email()) {
			t.Fatalf("a push before setup: %v %s", ok, out)
		}
		if result := setupEvsJj(t, device, jjPath, dir, device.JjIdentity()); result.RestatedCount != 2 {
			t.Fatalf("setup restated %d changes, not 2", result.RestatedCount)
		}
		device.MustJj(jjPath, dir, "git", "push", "-c", "@")
		tip := evsJjField(device, jjPath, dir, "commit_id")
		awaitEvsJjRef(t, answered, admin, "ur/"+device.SidecarId.String()+"/"+evsJjField(device, jjPath, dir, "change_id.short()"), tip)
		if log := admin.MustGit(admin.Mount.BareDir, "log", "-2", "--format=%ae %ce", tip); strings.Count(log, "someone@example.invalid "+device.Email()) != 2 {
			t.Fatalf("the commits' authors and committers: %s", log)
		}
		// again: the same settings, nothing left to restate
		if result := setupEvsJj(t, device, jjPath, dir, device.JjIdentity()); result.RestatedCount != 0 || evsJjField(device, jjPath, dir, "commit_id") != tip {
			t.Fatalf("a second setup restated %d changes", result.RestatedCount)
		}
	})
}

// JJ-7: see the file header.
func TestEvsJjAmendedPushToMain(t *testing.T) {
	forEachJj(t, func(t *testing.T, jjPath string) {
		answered, admin, device := newEvsJjWorld(t)
		dir := cloneEvsJj(t, device, jjPath)
		setupEvsJj(t, device, jjPath, dir, device.JjIdentity())
		writeEvsJj(t, dir, "a.txt", "one\n")
		device.MustJj(jjPath, dir, "describe", "-m", "one")
		device.MustJj(jjPath, dir, "bookmark", "set", "main", "-r", "@")
		pushed, change := evsJjField(device, jjPath, dir, "commit_id"), evsJjField(device, jjPath, dir, "change_id.short()")
		device.MustJj(jjPath, dir, "git", "push", "-b", "main")
		awaitEvsJjRef(t, answered, admin, "main", pushed)
		// jj holds a pushed main immutable and starts a change on top of it, so going back to amend it takes saying so
		device.MustJj(jjPath, dir, "--ignore-immutable", "edit", "main")
		writeEvsJj(t, dir, "a.txt", "one, amended\n")
		device.MustJj(jjPath, dir, "--ignore-immutable", "describe", "-m", "one, amended")
		amended := strings.TrimSpace(device.MustJj(jjPath, dir, "log", "--no-graph", "-r", "main", "-T", "commit_id"))
		if amended == pushed || evsJjField(device, jjPath, dir, "commit_id") != amended {
			t.Fatalf("main is %s after the amend of %s", amended, pushed)
		}
		out, ok := device.JjIn(jjPath, dir, "git", "push", "-b", "main")
		if ok || !strings.Contains(out, "main") {
			t.Fatalf("a non-admin's amended push to main: %v %s", ok, out)
		}
		if err := admin.Replay("main"); err != nil {
			t.Fatal(err)
		}
		if tip := admin.LocalRef("refs/heads/main"); tip != pushed {
			t.Fatalf("main moved to %s", tip)
		}
		device.MustJj(jjPath, dir, "git", "push", "-c", change)
		awaitEvsJjRef(t, answered, admin, "ur/"+device.SidecarId.String()+"/"+change, amended)
	})
}

// A git under jj's floor is refused with the version found, before any setting is written.
func TestEvsJjSetupRefusesAnOldGit(t *testing.T) {
	jjPath := sidecartest.CurrentJj(t)
	_, _, device := newEvsJjWorld(t)
	dir := cloneEvsJj(t, device, jjPath)
	old := filepath.Join(t.TempDir(), "git")
	if err := os.WriteFile(old, []byte("#!/bin/sh\necho git version 2.34.1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	device.MustJj(jjPath, dir, "config", "set", "--user", "git.executable-path", old)
	jj := device.OpenJj(jjPath)
	workspace, err := jj.Workspace(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = jj.Setup(t.Context(), workspace, device.JjIdentity())
	if !errors.Is(err, sidecar.ErrEvsJjGitTooOld) || !strings.Contains(err.Error(), "2.34.1") || !strings.Contains(err.Error(), "2.42.0") {
		t.Fatalf("an old git: %v", err)
	}
	if out := device.MustJj(jjPath, dir, "config", "list", "--repo"); strings.Contains(out, "user.email") {
		t.Fatalf("a refused setup wrote %s", out)
	}
	if _, err := jj.Clone(t.Context(), device.UrRemote(), filepath.Join(t.TempDir(), "other"), device.JjIdentity()); !errors.Is(err, sidecar.ErrEvsJjGitTooOld) {
		t.Fatalf("a clone with an old git: %v", err)
	}
}

// A repo whose tip requires a git-lfs object is refused, naming a path, and one with a pointer no filter covers is not.
func TestEvsJjSetupRefusesGitLfs(t *testing.T) {
	jjPath := sidecartest.CurrentJj(t)
	_, admin, device := newEvsJjWorld(t)
	pointer := string(sidecar.EvsLfsPointerText(make([]byte, sha256.Size), 12))
	repo := filepath.Join(t.TempDir(), "repo")
	admin.MustGit(filepath.Dir(repo), "init", "-q", "-b", "main", repo)
	admin.MustGit(repo, "config", "user.name", "admin")
	admin.MustGit(repo, "config", "user.email", admin.Email())
	admin.Commit(repo, "a pointer no attribute covers", map[string]*string{"o.bin": evsgit.Text(pointer)})
	device.MustJj(jjPath, repo, "git", "init", "--colocate")
	setupEvsJj(t, device, jjPath, repo, device.JjIdentity())
	writeEvsJj(t, repo, ".gitattributes", "*.bin filter=lfs diff=lfs merge=lfs -text\n")
	device.MustJj(jjPath, repo, "commit", "-m", "its attribute")
	jj := device.OpenJj(jjPath)
	workspace, err := jj.Workspace(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jj.Setup(t.Context(), workspace, device.JjIdentity()); !errors.Is(err, sidecar.ErrEvsJjLfs) || !strings.Contains(err.Error(), "o.bin") {
		t.Fatalf("a repo that requires git-lfs: %v", err)
	}
}

// A clone ur makes has git beside jj, one clone's worth of settings and no change to restate, and jj takes a new file by
// itself, as it does for anybody (Q-JJ-5). Borrowing the mount's store changes nothing jj sees (Q-JJ-6).
func TestEvsJjClone(t *testing.T) {
	forEachJj(t, func(t *testing.T, jjPath string) {
		answered, admin, device := newEvsJjWorld(t)
		jj := device.OpenJj(jjPath)
		dir := filepath.Join(t.TempDir(), "clone")
		result, err := jj.Clone(t.Context(), device.UrRemote(), dir, device.JjIdentity())
		if err != nil {
			t.Fatal(err)
		}
		if result.RestatedCount != 0 {
			t.Errorf("a new clone restated %d changes", result.RestatedCount)
		}
		if out, err := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel").Output(); err != nil || filepath.Base(strings.TrimSpace(string(out))) != "clone" {
			t.Errorf("no git beside jj: %s %v", out, err)
		}
		if lending, err := device.Mount.LendStore(t.Context(), dir); err != nil || !lending.Lent {
			t.Errorf("the clone doesn't borrow: %+v, %v", lending, err)
		}
		writeEvsJj(t, dir, "notes.txt", "notes\n")
		if status := device.MustJj(jjPath, dir, "status"); !strings.Contains(status, "A notes.txt") {
			t.Errorf("jj left a new file out: %s", status)
		}
		device.MustJj(jjPath, dir, "describe", "-m", "notes")
		device.MustJj(jjPath, dir, "git", "push", "-c", "@")
		awaitEvsJjRef(t, answered, admin, "ur/"+device.SidecarId.String()+"/"+evsJjField(device, jjPath, dir, "change_id.short()"), evsJjField(device, jjPath, dir, "commit_id"))
		if out, err := exec.Command("git", "-C", dir, "fsck", "--connectivity-only").CombinedOutput(); err != nil {
			t.Errorf("the clone's history: %v, %s", err, out)
		}
	})
}
