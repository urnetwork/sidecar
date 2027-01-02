//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// EVS1-M2-33's tests: a mount created and reopened from the sealed store, its bare repository's settings and its
// clone's committer; the bare repository beside its sealed mirror, in <state>'s modes, gone with the network; a stored
// record naming no path; a ref lock held by sync blocking receive until released; a git below 2.34 refused by name.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A clock whose waits never end, so a lock's timeout never fires in a test.
type evsTestStillClock struct{}

// The test's fixed now.
func (self evsTestStillClock) Now() time.Time {
	return time.Date(2026, time.November, 8, 0, 0, 0, 0, time.UTC)
}

// Never fires.
func (self evsTestStillClock) After(timeout time.Duration) <-chan time.Time { return nil }

// Never fires.
func (self evsTestStillClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	return func() bool { return true }
}

// The system git's runner, skipping where none is installed.
func evsTestGitRunner(t *testing.T) *EvsGitRunner {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no system git")
	}
	gitPath, err = filepath.Abs(gitPath)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewEvsGitRunner(context.Background(), gitPath, t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

// Writes a program to path, in the words of sh and of Windows' cmd, which starts no file by its first line: where it is.
func writeEvsTestProgram(t *testing.T, path string, shell string, command string) string {
	t.Helper()
	text := "#!/bin/sh\n" + shell + "\n"
	if runtime.GOOS == "windows" {
		path, text = path+".cmd", "@echo off\r\n"+command+"\r\n"
	}
	if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// A mount creates its bare repository with the receive settings and hooks path, sets the clone's committer, and a new
// registry on the same store reopens it.
func TestEvsMountCreatesAndReopens(t *testing.T) {
	git := evsTestGitRunner(t)
	store := newEvsTestStore(t)
	test := newEvsTestClient(t, http.NotFoundHandler(), store)
	stateDir := t.TempDir()
	if _, err := NewEvsMounts(test.client, stateDir, git); err != nil {
		t.Fatal(err)
	}
	clone := t.TempDir()
	if _, err := git.Run(context.Background(), "", "init", "--quiet", clone); err != nil {
		t.Fatal(err)
	}
	repoId := evsTestId("mounted repo")
	info, err := test.client.Repo(repoId).Mount(context.Background(), &EvsMountArgs{Dir: clone, AgentLabel: "agent one"})
	if err != nil {
		t.Fatal(err)
	}
	if info.BareDir == "" || !strings.HasPrefix(info.BareDir, stateDir) {
		t.Fatalf("bare dir %s", info.BareDir)
	}
	config := func(dir string, key string, all bool) string {
		args := []string{"config"}
		if all {
			args = append(args, "--get-all")
		} else {
			args = append(args, "--get")
		}
		out, err := git.Run(context.Background(), dir, append(args, key)...)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return strings.TrimSpace(string(out))
	}
	if got := config(info.BareDir, "receive.procReceiveRefs", true); got != "refs/heads\nrefs/tags" {
		t.Errorf("procReceiveRefs %q", got)
	}
	if got := config(info.BareDir, "receive.advertiseAtomic", false); got != "false" {
		t.Errorf("advertiseAtomic %q", got)
	}
	if got := config(info.BareDir, "core.hooksPath", false); !strings.HasSuffix(got, ".hooks") {
		t.Errorf("hooksPath %q", got)
	}
	// 8.2.11's upkeep, and the daemon's namespace
	for key, want := range map[string]string{
		"transfer.hideRefs": "refs/ur", "gc.auto": "0", "receive.autogc": "false", "transfer.fsckObjects": "false",
		"receive.denyNonFastForwards": "false", "receive.denyDeletes": "false", "core.logAllRefUpdates": "false",
	} {
		if got := config(info.BareDir, key, false); got != want {
			t.Errorf("%s %q", key, got)
		}
	}
	if stat, err := os.Stat(filepath.Join(info.BareDir, "refs", "ur")); err != nil || !stat.IsDir() {
		t.Errorf("refs/ur/: %v", err)
	}
	if got := config(info.BareDir, "core.sharedRepository", false); got != "0600" {
		t.Errorf("sharedRepository %q", got)
	}
	// absent is sha1, git's default; only a sha256 repository names the extension
	if out, err := git.Run(context.Background(), info.BareDir, "rev-parse", "--show-object-format"); err != nil || strings.TrimSpace(string(out)) != "sha1" {
		t.Errorf("object format %q %v", out, err)
	}
	if got := config(clone, "committer.name", false); got != "agent one" {
		t.Errorf("committer.name %q", got)
	}
	if got := config(clone, "committer.email", false); got != evsTestId("client").String()+"@ur.invalid" {
		t.Errorf("committer.email %q", got)
	}
	// a second add is the same mount, its settings not doubled
	if _, err := test.client.Repo(repoId).Mount(context.Background(), &EvsMountArgs{Dir: clone, AgentLabel: "agent one"}); err != nil {
		t.Fatal(err)
	}
	if got := config(info.BareDir, "receive.procReceiveRefs", true); got != "refs/heads\nrefs/tags" {
		t.Errorf("procReceiveRefs after a second add %q", got)
	}

	reopened := newEvsTestClient(t, http.NotFoundHandler(), store)
	again, err := NewEvsMounts(reopened.client, stateDir, git)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	mount, ok := again.Get(repoId)
	if !ok || mount.BareDir != info.BareDir || mount.Dir != clone || mount.AgentLabel != "agent one" {
		t.Errorf("reopened %+v", mount)
	}
}

// A mount an earlier daemon made takes pushes through the ur of the daemon that serves it now: its hooks are written anew as
// it is reopened. Where one mount's cannot be written, both are open, the other's are, and the next Load writes the rest.
func TestEvsMountReopenedRunsThisDaemonsHooks(t *testing.T) {
	git := evsTestGitRunner(t)
	store := newEvsTestStore(t)
	test := newEvsTestClient(t, http.NotFoundHandler(), store)
	stateDir := t.TempDir()
	mounts, err := NewEvsMounts(test.client, stateDir, git)
	if err != nil {
		t.Fatal(err)
	}
	if err := mounts.SetHookCommand([]string{"/opt/earlier/ur", "git-hook"}, nil); err != nil {
		t.Fatal(err)
	}
	hooks := map[Id]string{}
	for _, name := range []string{"first mounted repo", "second mounted repo"} {
		info, err := test.client.Repo(evsTestId(name)).Mount(t.Context(), &EvsMountArgs{})
		if err != nil {
			t.Fatal(err)
		}
		hooks[evsTestId(name)] = strings.TrimSuffix(info.BareDir, evsLocalBareRepoExtension) + evsLocalHooksExtension
	}
	execs := func(repoId Id, ur string) bool {
		t.Helper()
		for _, hook := range []string{EvsGitHookPreReceive, EvsGitHookProcReceive} {
			script, err := os.ReadFile(filepath.Join(hooks[repoId], hook))
			if err != nil {
				t.Fatal(err)
			}
			if string(script) != "#!/bin/sh\nexec '"+ur+"' 'git-hook' '"+hook+"'\n" {
				return false
			}
		}
		return true
	}
	first, second := evsTestId("first mounted repo"), evsTestId("second mounted repo")
	if !execs(first, "/opt/earlier/ur") || !execs(second, "/opt/earlier/ur") {
		t.Fatal("the mounts' hooks are not the daemon's that made them")
	}

	// a directory where the first's hook is written stands for a disk that takes none
	taken := filepath.Join(hooks[first], EvsGitHookPreReceive+".tmp")
	if err := os.Mkdir(taken, 0o700); err != nil {
		t.Fatal(err)
	}
	reopened := newEvsTestClient(t, http.NotFoundHandler(), store)
	again, err := NewEvsMounts(reopened.client, stateDir, git)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.SetHookCommand([]string{"/opt/ur/bin/ur", "git-hook"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := again.Load(t.Context()); err == nil || !strings.Contains(err.Error(), first.String()) || strings.Contains(err.Error(), second.String()) {
		t.Fatalf("with one mount's hooks unwritten: %v", err)
	}
	if len(again.List()) != 2 || !execs(second, "/opt/ur/bin/ur") {
		t.Fatalf("one mount's hooks hold back the other: %d open", len(again.List()))
	}
	if err := again.SetHookCommand([]string{"/opt/ur/bin/ur", "git-hook"}, nil); err == nil || !strings.Contains(err.Error(), first.String()) {
		t.Fatalf("hooks set with one mount's unwritten: %v", err)
	}
	if err := os.Remove(taken); err != nil {
		t.Fatal(err)
	}
	if err := again.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !execs(first, "/opt/ur/bin/ur") {
		t.Fatal("the next look leaves the mount with an earlier daemon's hooks")
	}
}

// The sealed mirror layout on a desktop: a mount's bare repository and hooks sit in the network's plaintext git tree
// under <state>, beside the evs component's sealed directory that holds the repo's mirror and never inside it, with
// <state>'s 0700 and 0600 modes on what git writes later too; and leaving the network takes the plaintext with the
// sealed state.
func TestEvsMountSitsBesideItsSealedMirror(t *testing.T) {
	git := evsTestGitRunner(t)
	state := t.TempDir()
	backend, err := NewSidecarOsBackend(state)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	test := newEvsTestClient(t, http.NotFoundHandler(), store)
	mounts, err := NewEvsMounts(test.client, state, git)
	if err != nil {
		t.Fatal(err)
	}
	networkDir := filepath.Join(state, "net", testNetworkId.String())
	if mounts.GitTree() != filepath.Join(networkDir, "git") {
		t.Errorf("git tree %s", mounts.GitTree())
	}
	repoId := evsTestId("mounted repo")
	if _, err := test.client.Repo(repoId).Mount(context.Background(), &EvsMountArgs{}); err != nil {
		t.Fatal(err)
	}
	mount, ok := mounts.Get(repoId)
	if !ok {
		t.Fatal("no mount")
	}
	if mount.BareDir != filepath.Join(networkDir, "git", evsUrlId(repoId)+".git") ||
		mount.HooksDir != filepath.Join(networkDir, "git", evsUrlId(repoId)+".hooks") {
		t.Errorf("bare %s hooks %s", mount.BareDir, mount.HooksDir)
	}
	mirror, err := test.client.Mirror(repoId)
	if err != nil || mount.Mirror != mirror {
		t.Fatalf("the mount's mirror is not the client's: %v", err)
	}
	refId := evsTestId("ref")
	if err := mirror.Put(EvsMirrorStatementKey(refId, 1), bytes.NewReader([]byte("a statement"))); err != nil {
		t.Fatal(err)
	}
	statementFile := filepath.Join(networkDir, "evs", "mirror", evsUrlId(repoId), "stmt", evsUrlId(refId), "00000000000000000001")
	if _, err := os.Stat(statementFile); err != nil {
		t.Errorf("the mirror's statement: %v", err)
	}
	// the sealed directory holds no file of git's, and the registry lists its one record
	entries, err := store.List("")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name, "mirror/") && !strings.HasPrefix(entry.Name, "mounts/") {
			t.Errorf("the sealed directory holds %s", entry.Name)
		}
	}
	if records, err := store.List(evsMountDirectory); err != nil || len(records) != 1 {
		t.Errorf("mount records %d %v", len(records), err)
	}

	if runtime.GOOS != "windows" {
		blob := filepath.Join(t.TempDir(), "blob")
		if err := os.WriteFile(blob, []byte("plaintext like the working tree\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := mount.Git(context.Background(), "hash-object", "-w", blob)
		if err != nil {
			t.Fatal(err)
		}
		oid := strings.TrimSpace(string(out))
		// the user's alone: no group or other bit on anything of the tree, git's sample hooks and an object git wrote
		// after init (read-only) among it
		object := filepath.Join(mount.BareDir, "objects", oid[:2], oid[2:])
		seen := map[string]bool{}
		if err := filepath.WalkDir(filepath.Join(networkDir, "git"), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			seen[path] = true
			if info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s: mode %o", path, info.Mode().Perm())
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{mount.HooksDir, filepath.Join(mount.BareDir, "config"), object} {
			if !seen[path] {
				t.Errorf("%s is not in the tree", path)
			}
		}
	}

	if err := instance.forgetNetwork(testNetworkId); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(mount.BareDir, "HEAD"), filepath.Join(mount.BareDir, "config"), statementFile} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s outlives the network: %v", path, err)
		}
	}
}

// A mount's paths come from the layout alone: a stored record naming a bare repository elsewhere, as an older record
// or a tampered one might, does not send git there.
func TestEvsMountRecordNamesNoPath(t *testing.T) {
	git := evsTestGitRunner(t)
	store := newEvsTestStore(t)
	test := newEvsTestClient(t, http.NotFoundHandler(), store)
	state := t.TempDir()
	mounts, err := NewEvsMounts(test.client, state, git)
	if err != nil {
		t.Fatal(err)
	}
	repoId := evsTestId("mounted repo")
	elsewhere := t.TempDir()
	quoted := strconv.Quote(elsewhere)
	record := `{"dir":"","bare_dir":` + quoted + `,"hooks_dir":` + quoted + `,"agent_label":"agent one"}`
	writeStoreFile(t, store, evsMountDirectory+repoId.String(), []byte(record))
	if err := mounts.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	mount, ok := mounts.Get(repoId)
	if !ok {
		t.Fatal("no mount")
	}
	if mount.BareDir != filepath.Join(mounts.GitTree(), evsUrlId(repoId)+".git") || strings.HasPrefix(mount.BareDir, elsewhere) ||
		strings.HasPrefix(mount.HooksDir, elsewhere) || mount.AgentLabel != "agent one" {
		t.Errorf("reopened %+v", mount)
	}
}

// An apply lock held by the sync engine keeps a receive's L_r waiting: a receive whose ctx ends first never takes it,
// another ref's is free, and one after the release takes it; the publish lock is a lock of its own.
func TestEvsRefLockHeldBySyncBlocksReceive(t *testing.T) {
	locks := NewEvsRefLocks(DefaultEvsSettings(), evsTestStillClock{})
	main, other := evsTestId("main ref"), evsTestId("other ref")
	releaseSync, err := locks.LockApply(context.Background(), main)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	waiting := make(chan error, 1)
	go func() {
		_, err := locks.LockApply(ctx, main)
		waiting <- err
	}()
	cancel()
	if err := <-waiting; !errors.Is(err, context.Canceled) {
		t.Fatalf("receive took a held lock: %v", err)
	}
	if release, err := locks.LockApply(context.Background(), other); err != nil {
		t.Fatalf("another ref: %v", err)
	} else {
		release()
	}
	if release, err := locks.LockPublish(context.Background(), main); err != nil {
		t.Fatalf("the publish lock of a ref whose apply lock is held: %v", err)
	} else {
		release()
	}
	got := make(chan func(), 1)
	go func() {
		release, err := locks.LockApply(context.Background(), main)
		if err != nil {
			t.Error(err)
		}
		got <- release
	}()
	releaseSync()
	releaseReceive := <-got
	if !locks.ApplyHeld(main) {
		t.Errorf("receive does not hold the lock")
	}
	releaseReceive()
	releaseReceive()
	if locks.ApplyHeld(main) {
		t.Errorf("released twice, still held")
	}
}

// The upkeep lock: shared holders never wait on each other, gc waits for every one of them, and a shared taker waits
// while gc holds it.
func TestEvsRefLocksUpkeepIsSharedBesideGc(t *testing.T) {
	locks := NewEvsRefLocks(DefaultEvsSettings(), evsTestStillClock{})
	first, err := locks.LockUpkeepShared(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := locks.LockUpkeepShared(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	gc := make(chan func(), 1)
	go func() {
		release, err := locks.LockUpkeepExclusive(context.Background())
		if err != nil {
			t.Error(err)
		}
		gc <- release
	}()
	first()
	select {
	case <-gc:
		t.Fatal("gc took the lock while a receive held it shared")
	default:
	}
	second()
	releaseGc := <-gc
	ctx, cancel := context.WithCancel(context.Background())
	shared := make(chan error, 1)
	go func() {
		_, err := locks.LockUpkeepShared(ctx)
		shared <- err
	}()
	cancel()
	if err := <-shared; !errors.Is(err, context.Canceled) {
		t.Fatalf("a shared taker beside gc: %v", err)
	}
	releaseGc()
	if release, err := locks.LockUpkeepShared(context.Background()); err != nil {
		t.Fatal(err)
	} else {
		release()
	}
}

// A git below 2.34 is refused with a message naming both versions; one at the floor passes.
func TestEvsOldGitRefused(t *testing.T) {
	for _, c := range []struct {
		output string
		ok     bool
	}{
		{output: "git version 2.33.8", ok: false},
		{output: "git version 2.34.0", ok: true},
		{output: "git version 2.47.1.windows.2", ok: true},
		{output: "git version 1.9.5", ok: false},
	} {
		dir := t.TempDir()
		fake := writeEvsTestProgram(t, filepath.Join(dir, "git"), "echo '"+c.output+"'", "echo "+c.output)
		_, err := NewEvsGitRunner(context.Background(), fake, dir, DefaultEvsSettings(), nil)
		if c.ok != (err == nil) {
			t.Errorf("%s: %v", c.output, err)
		}
		if !c.ok && (!errors.Is(err, ErrEvsGitTooOld) || !strings.Contains(err.Error(), "2.34")) {
			t.Errorf("%s: the refusal %v", c.output, err)
		}
	}
	if _, err := NewEvsGitRunner(context.Background(), "git", t.TempDir(), DefaultEvsSettings(), nil); err == nil {
		t.Errorf("a git by a relative path")
	}
}

// A mount whose record cannot be read holds back no other as the daemon starts, and opens itself at a later try, once
// it can be; those open already keep their place.
func TestEvsMountsOpenPastOneThatDoesNot(t *testing.T) {
	git := evsTestGitRunner(t)
	store := newEvsTestStore(t)
	mounts, err := NewEvsMounts(newEvsTestClient(t, http.NotFoundHandler(), store).client, t.TempDir(), git)
	if err != nil {
		t.Fatal(err)
	}
	repoIds := []Id{evsTestId("first repo"), evsTestId("damaged repo"), evsTestId("last repo")}
	whole := func(repoId Id) {
		writeStoreFile(t, store, evsMountDirectory+repoId.String(), []byte(`{"dir":"","agent_label":"agent one"}`))
	}
	for _, repoId := range repoIds {
		whole(repoId)
	}
	for _, damaged := range repoIds {
		mounts.stateLock.Lock()
		mounts.repoIdMounts = map[Id]*EvsLocalRepo{}
		mounts.stateLock.Unlock()
		writeStoreFile(t, store, evsMountDirectory+damaged.String(), []byte(`{"dir":`))
		if err := mounts.Load(context.Background()); !errors.Is(err, ErrSidecarStoreFailed) || !strings.Contains(err.Error(), damaged.String()) {
			t.Fatalf("a damaged record: %v", err)
		}
		open := map[Id]*EvsLocalRepo{}
		for _, repoId := range repoIds {
			mount, ok := mounts.Get(repoId)
			if ok != (repoId != damaged) {
				t.Fatalf("with %s damaged, %s is open: %t", damaged, repoId, ok)
			}
			open[repoId] = mount
		}
		whole(damaged)
		if err := mounts.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, repoId := range repoIds {
			if mount, ok := mounts.Get(repoId); !ok || repoId != damaged && mount != open[repoId] {
				t.Fatalf("with every record whole again, %s is open: %t", repoId, ok)
			}
		}
	}
}

// Git copies its template into a repository it makes, sample hooks that everybody may read among it. A mount's
// repository lies in <state> and takes none of it.
func TestEvsMountTakesNothingOfGitsTemplate(t *testing.T) {
	system := evsTestGitRunner(t)
	scratch := t.TempDir()
	template := filepath.Join(scratch, "template")
	if err := os.MkdirAll(filepath.Join(template, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(template, "hooks", "pre-commit.sample"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitPath := writeEvsTestProgram(t, filepath.Join(scratch, "git"), "GIT_TEMPLATE_DIR='"+template+"' exec '"+system.Path()+"' \"$@\"",
		`set "GIT_TEMPLATE_DIR=`+template+`"`+"\r\n"+`"`+system.Path()+`" %*`)
	git, err := NewEvsGitRunner(t.Context(), gitPath, t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// this git copies the template into a repository made with no word of it
	plain := filepath.Join(scratch, "plain")
	if _, err := git.Run(t.Context(), "", "init", "--bare", "--quiet", plain); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(plain, "hooks", "pre-commit.sample")); err != nil {
		t.Fatalf("the template is not taken where nothing is said of it: %v", err)
	}
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	if _, err := NewEvsMounts(client, t.TempDir(), git); err != nil {
		t.Fatal(err)
	}
	info, err := client.Repo(evsTestId("a mount with no template")).Mount(t.Context(), &EvsMountArgs{})
	if err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(info.BareDir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(entry.Name(), ".sample") {
			t.Errorf("the mount took %s of git's template", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
