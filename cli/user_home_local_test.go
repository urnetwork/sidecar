//go:build linux && sidecar_e2e

package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// HOME-1's native Git scope. The single device enrolls against in-process engines, then reopens an
// acknowledged, queued commit from the device's disk with those services unavailable. Run in a private
// network namespace with only loopback up. The Community island holder is a separate prerequisite.
func TestE2eUserHome1LocalGit(t *testing.T) {
	requireHome1Loopback(t)

	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	git := newTestUrGit(t, ctx)
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	engines := enginenet.NewEngines(t, world, nil)
	device, keys, _ := bootstrapTestDaemonOwner(t, ctx, world, engines)
	networkId := device.Identity().NetworkId
	follower := startUrConfigFollower(device, sidecar.NewNoopLogger())
	if follower == nil {
		t.Fatal("the device's config follower did not start")
	}
	if _, err := follower.WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	state := follower.VerifiedState()
	if sidecarIds := state.SidecarIds(); len(state.MemberIds()) != 1 || len(sidecarIds) != 1 || sidecarIds[0] != device.Identity().SidecarId {
		t.Fatalf("the enrolled network has %d members and devices %v, want one member and this device", len(state.MemberIds()), sidecarIds)
	}
	// the device makes the member's vault by itself as it stands, which moves the network's log on
	member := &testMemberVaultWorld{t: t, ctx: ctx, net: world, engines: engines, networkId: networkId, memberId: state.MemberIds()[0], pace: 5, limit: 2 * time.Minute}
	member.awaitVault(device)
	repoId, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{
		Sidecar: device, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(git.directory, "s")
	daemon, err := sidecar.NewDaemon(ctx, &sidecar.DaemonSettings{
		Instance: "test", StateDirectory: git.directory, SocketPath: socketPath,
		Local: sidecar.DefaultSidecarSettings().LocalSettings, Ingest: sidecartest.IngestFrom(os.Getpid()), Version: sidecar.Version,
		Labels: &testUrGitLabels{networkId: networkId}, LabelRoot: "sidecartest.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(daemon.Close)
	if err := daemon.AddSidecar(networkId, device); err != nil {
		t.Fatal(err)
	}
	if err := daemon.RegisterMode(sidecar.DaemonModeGit, sidecar.NewDaemonGitMode(daemon, urDaemonGitService)); err != nil {
		t.Fatal(err)
	}
	if err := daemon.RegisterMode(sidecar.DaemonModeGitHook, urDaemonGitHookMode(daemon)); err != nil {
		t.Fatal(err)
	}
	for _, method := range urGitMethods(&urDaemonNetwork{daemon: daemon}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		daemon.Run()
	}()
	t.Cleanup(func() {
		daemon.Close()
		<-done
	})

	worktree := filepath.Join(t.TempDir(), "writer")
	remote := "ur://" + testUrGitNetworkLabel + "/id:" + repoId.String()
	git.must("", "clone", "-q", remote, worktree)
	git.must(worktree, "config", "user.name", "Sam")
	git.must(worktree, "config", "user.email", "sam@example.test")
	git.must(worktree, "config", "committer.name", device.Identity().SidecarId.String())
	git.must(worktree, "config", "committer.email", device.Identity().ClientId.String()+"@ur.invalid")
	const name = "notes.txt"
	const notes = "Sam's field notes stay on this laptop.\n"
	if err := os.WriteFile(filepath.Join(worktree, name), []byte(notes), 0o600); err != nil {
		t.Fatal(err)
	}
	git.must(worktree, "add", name)
	git.must(worktree, "commit", "-q", "-m", "Save field notes")
	branch := sidecar.EvsOwnedRefName(device.Identity().SidecarId, "field-notes")
	git.must(worktree, "push", "-q", "origin", "HEAD:refs/heads/"+string(branch))

	evs, err := urDaemonEvsClient(device)
	if err != nil {
		t.Fatal(err)
	}
	refId, err := evs.Repo(repoId).RefIdOf(ctx, branch)
	if err != nil {
		t.Fatal(err)
	}
	mounts, err := evs.Mounts()
	if err != nil {
		t.Fatal(err)
	}
	mount, ok := mounts.Get(repoId)
	if !ok {
		t.Fatal("the acknowledged push has no local mount")
	}
	journals, err := mount.Receiver().JournalStatus()
	if err != nil {
		t.Fatal(err)
	}
	if len(journals) != 1 || journals[0].RefId != refId || journals[0].Queued != 1 {
		t.Fatalf("the device's journal did not retain one acknowledged push for %s: %+v", refId, journals)
	}
	commit := strings.TrimSpace(git.must(worktree, "rev-parse", "HEAD"))

	// The namespace prevents external egress. Cut the fixture's in-process services separately.
	if err := engines.DisconnectStorageServices(ctx); err != nil {
		t.Fatal(err)
	}

	// A new worktree reads the mount's bare store without visiting the original checkout or resolving ur://.
	reader := filepath.Join(t.TempDir(), "reader")
	git.must("", "clone", "-q", "--no-local", "--branch", string(branch), mount.BareDir, reader)
	if got := strings.TrimSpace(git.must(reader, "rev-parse", "HEAD")); got != commit {
		t.Fatalf("the offline checkout opened commit %s, want %s", got, commit)
	}
	if got := git.must(reader, "show", "HEAD:"+name); got != notes {
		t.Fatalf("the offline checkout reopened %q, want %q", got, notes)
	}
	// The bundled Git reads loose objects. Use it on the writer's checkout, where stock Git made the commit.
	cli, stdout, stderr := newTestUrCli(socketPath)
	cli.cwd = func() (string, error) { return worktree, nil }
	if code := cli.main(ctx, []string{"ur", "git", "show", "HEAD:" + name}); code != urExitOk || stdout.String() != notes {
		t.Fatalf("the offline native read exited %d with %q, stderr %q", code, stdout.String(), stderr.String())
	}
	heads, err := engines.RefHeads(ctx, repoId)
	if err != nil || len(heads) != 0 {
		t.Fatalf("the fixture EVS store has %d committed heads for the locally queued repo: %v", len(heads), err)
	}
	t.Log("stock Git reopened the exact acknowledged commit and file in a fresh checkout, and ur git read the saved file in the writer checkout, with EVS and GKM cut and zero fixture EVS heads")
}

// Requires a namespace whose one interface that is up is its loopback. A kernel with tunnel support lists its fallback
// tunnel devices in every new namespace, down, and those carry nothing.
func requireHome1Loopback(t *testing.T) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	up := []net.Interface{}
	for _, one := range interfaces {
		if one.Flags&net.FlagUp != 0 {
			up = append(up, one)
		}
	}
	if len(up) != 1 || up[0].Flags&net.FlagLoopback == 0 {
		t.Skipf("run HOME-1 in a private network namespace with only loopback up: %v", up)
	}
	t.Logf("of the kernel's %d interfaces only the loopback %s is up", len(interfaces), up[0].Name)
}
