//go:build !windows

// The Git helper over a private Unix socket, including a real Git repository on the local engine network.

package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// Only the helper's write half may close when Git finishes sending. The peer waits for that end before replying.
func TestGitRemoteUrDrainsReplyAfterInput(t *testing.T) {
	// A short path below the private test root fits the Unix socket name even on macOS.
	directory, err := os.MkdirTemp("", "g-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	daemon := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMode(sidecar.DaemonModeGit, func(ctx context.Context, hello *sidecar.DaemonHello, stream io.ReadWriter) error {
			body, err := io.ReadAll(stream)
			if err != nil || string(body) != "0000" {
				t.Errorf("helper request %q, %v", body, err)
				return err
			}
			_, err = io.WriteString(stream, "0008NAK\n")
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader("capabilities\nconnect git-upload-pack\n0000")
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- cli.main(ctx, []string{"git-remote-ur", "origin", "ur://team.example/id:00000000000000000000000000000001"})
	}()
	select {
	case code := <-done:
		if code != 0 || stdout.String() != "connect\n\n\n0008NAK\n" {
			t.Fatalf("helper exit %d, reply %q, error %q", code, stdout, stderr)
		}
	case <-ctx.Done():
		t.Fatal("the daemon did not see the end of Git input")
	}
}

// Only Git's two private aliases enter the CLI. Ordinary tests and the older helper process use the test runner.
func TestMain(m *testing.M) {
	if version := os.Getenv(testUrProcessVersionVariable); version != "" {
		// this image as ur, on a private home (ur_process_test.go)
		os.Exit(runTestUrProcess(version, os.Args))
	}
	if os.Getenv(testUrProcessApiVariable) == testUrProcessApiServe {
		os.Exit(serveTestUrApi())
	}
	aliases := os.Getenv("UR_TEST_GIT_ROLE_DIR")
	name := filepath.Base(os.Args[0])
	if aliases != "" || name == urGitRemoteName || name == "ur" {
		os.Exit(canonicalGitChild(aliases, os.Args))
	}
	// a checklist's Enter must install no root helper on the computer that runs the tests
	urTunHelperPlatform = nil
	// the zone of a network that has none, so that no answer has this computer's
	time.Local = time.UTC
	os.Exit(m.Run())
}

// Preserve Git's argv. No test flags or shell wrapper stand between the remote and the CLI.
// The actual mount scripts invoke ur git-hook with the instance and receive session from the daemon.
func canonicalGitChild(aliases string, args []string) int {
	socket := os.Getenv(testUrGitSocketVariable)
	if !filepath.IsAbs(aliases) || !filepath.IsAbs(socket) || filepath.Base(socket) != "s" || len(args) != 3 {
		return 1
	}
	switch args[0] {
	case urGitRemoteName, filepath.Join(aliases, urGitRemoteName):
		url := os.Getenv("UR_TEST_CANONICAL_GIT_URL")
		if url == "" || args[2] != url || (args[1] != "origin" && args[1] != url) {
			return 1
		}
	case filepath.Join(aliases, "ur"):
		if args[1] != "git-hook" || (args[2] != sidecar.EvsGitHookPreReceive && args[2] != sidecar.EvsGitHookProcReceive) ||
			os.Getenv("UR_INSTANCE") != "test" || os.Getenv(sidecar.EvsGitSessionVariable) == "" {
			return 1
		}
	default:
		return 1
	}
	cli, _, _ := newTestUrCli(socket)
	cli.stdin, cli.stdout, cli.stderr = os.Stdin, os.Stdout, os.Stderr
	cli.getenv = os.Getenv
	return cli.main(context.Background(), args)
}

// A guarded caller can provide the aliases in a read-only directory beside the compiled test image.
// Local tests create links to that same image inside their private directory.
func canonicalGitAliases(t *testing.T, directory string, binary string) string {
	t.Helper()
	aliases := os.Getenv("UR_TEST_GIT_ALIAS_DIR")
	provisioned := aliases != ""
	if !provisioned {
		aliases = filepath.Join(directory, "bin")
		if err := os.Mkdir(aliases, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"ur", urGitRemoteName} {
			if err := os.Symlink(binary, filepath.Join(aliases, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !filepath.IsAbs(aliases) {
		t.Fatal("relative Git alias directory")
	}
	info, err := os.Lstat(aliases)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("Git aliases require a private directory, %v", err)
	}
	if provisioned {
		physical, err := filepath.EvalSymlinks(aliases)
		if err != nil || physical != aliases || info.Mode().Perm() != 0o500 {
			t.Fatalf("expected a read-only alias directory at its physical path, %v", err)
		}
		image, err := os.Lstat(binary)
		if err != nil || !image.Mode().IsRegular() || image.Mode().Perm() != 0o500 {
			t.Fatalf("expected a read-only test executable, %v", err)
		}
	}
	entries, err := os.ReadDir(aliases)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected only the Git helper and ur, %v", err)
	}
	for _, name := range []string{"ur", urGitRemoteName} {
		target, err := os.Readlink(filepath.Join(aliases, name))
		if err != nil || target != binary {
			t.Fatalf("%s does not name the running test image, %v", name, err)
		}
	}
	return aliases
}

// Keep Git homes, daemon state and socket together under the test's private temporary directory.
// Prepare these before the world so the files stay available until both its clients have stopped.
func newCanonicalDaemonGit(t *testing.T) (directory string, args *urDaemonClientsArgs, environment []string) {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("no git on this host")
	}
	if err != nil || !filepath.IsAbs(gitPath) {
		t.Fatalf("expected an absolute Git executable, %v", err)
	}
	gitPath, err = filepath.EvalSymlinks(gitPath)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	directory, err = os.MkdirTemp("", "g-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	path := func(name string) string { return filepath.Join(directory, name) }
	for _, name := range []string{"home", "state", "tmp"} {
		if err := os.Mkdir(path(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	aliases := canonicalGitAliases(t, directory, binary)
	hook, hookEnvironment := urDaemonGitHookCommand(filepath.Join(aliases, "ur"), "test")
	// The isolated receiver needs the same Git binary for unpack-objects and rev-list.
	hookEnvironment = append(hookEnvironment, "GIT_EXEC_PATH="+filepath.Dir(gitPath))
	shared := []string{
		testUrGitSocketVariable + "=" + path("s"),
		"UR_TEST_GIT_ROLE_DIR=" + aliases,
		"TMPDIR=" + path("tmp"),
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=maintenance.auto", "GIT_CONFIG_VALUE_0=false",
		"GIT_CONFIG_KEY_1=gc.auto", "GIT_CONFIG_VALUE_1=0",
	}
	args = &urDaemonClientsArgs{
		StateDirectory:  path("state"),
		GitPath:         gitPath,
		HookCommand:     hook,
		HookEnvironment: append(hookEnvironment, shared...),
		Log:             sidecar.NewNoopLogger(),
	}
	environment = append([]string{
		"PATH=" + aliases + string(os.PathListSeparator) + filepath.Dir(gitPath),
		"GIT_EXEC_PATH=" + aliases, "HOME=" + path("home"),
		"GIT_ALLOW_PROTOCOL=ur", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"LC_ALL=C",
	}, shared...)
	return directory, args, environment
}

// The first upload opens the real mount. Hold the exact generated hook files across the push and clone.
func observeCanonicalGitHooks(t *testing.T, writer *sidecar.Sidecar, repoId sidecar.Id, command []string, run func(string, ...string) string) func() {
	t.Helper()
	client, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	mounts, err := client.Mounts()
	if err != nil {
		t.Fatal(err)
	}
	mount, ok := mounts.Get(repoId)
	if !ok {
		t.Fatal("initial upload did not register the mount")
	}
	if len(command) != 2 || filepath.Base(command[0]) != "ur" || command[1] != "git-hook" {
		t.Fatal("unexpected daemon hook command")
	}
	held := map[string]*os.File{}
	for _, hook := range []string{sidecar.EvsGitHookPreReceive, sidecar.EvsGitHookProcReceive} {
		path := filepath.Join(mount.HooksDir, hook)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o700 {
			t.Fatalf("unexpected hook %s, %v", hook, err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		held[hook] = file
	}
	check := func() {
		t.Helper()
		if got := run(mount.BareDir, "config", "--get", "core.hooksPath"); got != mount.HooksDir {
			t.Fatalf("unexpected hooks path %q", got)
		}
		for hook, file := range held {
			original, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			current, err := os.Lstat(file.Name())
			if err != nil || !current.Mode().IsRegular() || current.Mode().Perm() != 0o700 || !os.SameFile(original, current) {
				t.Fatalf("changed hook %s, %v", hook, err)
			}
			want := "#!/bin/sh\nexec '" + strings.ReplaceAll(command[0], "'", "'\\''") + "' 'git-hook' '" + hook + "'\n"
			body := make([]byte, len(want))
			_, err = file.ReadAt(body, 0)
			if err != nil || original.Size() != int64(len(want)) || string(body) != want {
				t.Fatalf("unexpected %s body, %v", hook, err)
			}
		}
	}
	check()
	return check
}

// The stock daemon has no network labels. Publish main via its canonical hosted id, verify the signed Git mode on an
// independent reader with no local Git tier, then fetch the same commit via git-remote-ur and the daemon's upload-pack.
func TestDaemonGitCanonicalIdServesVerifiedMain(t *testing.T) {
	directory, clients, environment := newCanonicalDaemonGit(t)
	world := newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.Gkm.LateDeliverJitter = time.Nanosecond
		return settings
	})
	engines := enginenet.NewEngines(t, world.net, testUrHostedEnginesSettings())
	network := world.networks[0]
	networkId := network.NetworkId()
	engines.OpenNetwork(networkId)
	readerInstance, err := world.net.StartInstance("reader", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readerInstance.Close)
	reader, err := readerInstance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), reader.Identity(), network.Owner().MemberId, 0)
	if err := engines.Sync(world.ctx, networkId); err != nil {
		t.Fatal(err)
	}
	if startUrConfigFollower(reader, sidecar.NewNoopLogger()) == nil {
		t.Fatal("the reader's config follower did not start")
	}
	world.standing(reader, network)
	testDaemonReaderKeyUp(t, world, reader)

	previous := urDaemonClients
	t.Cleanup(func() { urDaemonClients = previous })
	urDaemonClients = clients
	writer := world.host(network, nil)
	world.standing(writer, network)
	if err := engines.Sync(world.ctx, networkId); err != nil {
		t.Fatal(err)
	}
	gkm, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: gkm, Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := testDaemonGitReader(t, world, engines, writer, reader, repoId)
	startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, writer); err != nil {
			t.Fatal(err)
		}
		if err := daemon.RegisterMode(sidecar.DaemonModeGit, sidecar.NewDaemonGitMode(daemon, urDaemonGitService)); err != nil {
			t.Fatal(err)
		}
		if err := daemon.RegisterMode(sidecar.DaemonModeGitHook, urDaemonGitHookMode(daemon)); err != nil {
			t.Fatal(err)
		}
	})
	// Use only the test's helper, home and socket. Git must not inherit the caller's configuration or credentials.
	run := func(dir string, args ...string) string {
		t.Helper()
		command := exec.CommandContext(world.ctx, clients.GitPath, args...)
		command.Dir = dir
		command.Env = environment
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v, %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	url := "ur://" + networkId.String() + "/id:" + repoId.String()
	environment = append(environment, "UR_TEST_CANONICAL_GIT_URL="+url)
	// The helper runs git config --file from TMPDIR. Use a private checkout there so Git's
	// repository discovery stays inside the fixture even under a deny-by-default sandbox.
	source := filepath.Join(directory, "tmp")
	run(source, "init", "-q", "--object-format=sha1")
	content := "canonical network and repo\n"
	if err := os.WriteFile(filepath.Join(source, "README"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	run(source, "add", "README")
	run(source, "-c", "user.name=writer", "-c", "user.email="+writer.Identity().ClientId.String()+"@ur.invalid", "commit", "-qm", "publish main")
	want := run(source, "rev-parse", "HEAD")
	if got := run(source, "ls-remote", url); got != "" {
		t.Fatalf("a new repo advertised refs %q", got)
	}
	checkAgent := func(dir string) {
		t.Helper()
		want := "lfs-agent --repo=" + strings.TrimPrefix(url, "ur://")
		if got := run(dir, "config", "--local", "--get", "lfs.customtransfer.ur.args"); got != want {
			t.Fatalf("Git LFS agent arguments %q, want %q", got, want)
		}
		if got := run(dir, "config", "--local", "--get", "lfs.skipdownloaderrors"); got != "true" {
			t.Fatalf("incomplete Git LFS configuration, skipdownloaderrors %q", got)
		}
	}
	checkAgent(source)
	checkHooks := observeCanonicalGitHooks(t, writer, repoId, clients.HookCommand, run)
	run(source, "push", "-q", url, "HEAD:refs/heads/main")
	checkHooks()
	repoIds := []sidecar.Id{repoId}
	if modes := client.HeldMainRefModes(repoIds); len(modes) != 0 {
		t.Fatalf("an unread main supplied modes %v", modes)
	}
	var verified bytes.Buffer
	info, err := client.Repo(repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: "README", Fresh: true}, &verified)
	if err != nil || info == nil || info.HeadVersion != 1 || verified.String() != content {
		t.Fatalf("reader's first main %q, %+v, %v", verified.String(), info, err)
	}
	if modes := client.HeldMainRefModes(repoIds); len(modes) != 1 || modes[repoId] != protocol.EvsRefMode_EVS_REF_GIT {
		t.Fatalf("the signed main did not identify a Git repo, %v", modes)
	}
	parent := t.TempDir()
	clone := filepath.Join(parent, "clone")
	run(parent, "clone", "-q", url, clone)
	checkHooks()
	checkAgent(clone)
	if got := run(clone, "rev-parse", "HEAD"); got != want {
		t.Fatalf("cloned commit %q, want %q", got, want)
	}
	if got, err := os.ReadFile(filepath.Join(clone, "README")); err != nil || !bytes.Equal(got, verified.Bytes()) {
		t.Fatalf("cloned README %q, %v", got, err)
	}
}
