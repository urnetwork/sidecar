//go:build !windows

// The Git helper over a private Unix socket, including a real Git repository on the local engine network.

package main

import (
	"bytes"
	"context"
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

// The stock daemon has no network labels. Publish main via its canonical hosted id, verify the signed Git mode on an
// independent reader with no local Git tier, then fetch the same commit via git-remote-ur and the daemon's upload-pack.
func TestDaemonGitCanonicalIdServesVerifiedMain(t *testing.T) {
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

	git := newTestUrGit(t, world.ctx)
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
	startTestUrDaemon(t, git.directory, func(daemon *sidecar.Daemon) {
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
		command := exec.CommandContext(world.ctx, "git", args...)
		command.Dir = dir
		command.Env = append(git.environment, "GIT_ALLOW_PROTOCOL=ur", "GIT_TERMINAL_PROMPT=0")
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v, %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	url := "ur://" + networkId.String() + "/id:" + repoId.String()
	source := t.TempDir()
	run(source, "init", "-q", "--object-format=sha1")
	content := "canonical network and repo\n"
	if err := os.WriteFile(filepath.Join(source, "README"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	run(source, "add", "README")
	run(source, "-c", "user.name=writer", "-c", "user.email="+writer.Identity().ClientId.String()+"@ur.invalid", "commit", "-qm", "publish main")
	want := run(source, "rev-parse", "HEAD")
	run(source, "push", "-q", url, "HEAD:refs/heads/main")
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
	if got := run(clone, "rev-parse", "HEAD"); got != want {
		t.Fatalf("cloned commit %q, want %q", got, want)
	}
	if got, err := os.ReadFile(filepath.Join(clone, "README")); err != nil || !bytes.Equal(got, verified.Bytes()) {
		t.Fatalf("cloned README %q, %v", got, err)
	}
}
