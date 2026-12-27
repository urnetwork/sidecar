// ur evs rekey in ur daemon as it composes a network (daemon_clients.go; DESIGN.md 10.16, owner decision 64): with nothing
// installed here, the command given to a running daemon writes a repo's file again under the generation made after a
// reader left, and --status shows the finished job.

package cli

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

func TestUrEvsRekeyWritesARepoAgainAfterAReaderLeft(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, true)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	readTestReposByGrantsAlone(t, world, engines, writer, reader)
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	waitDaemonSearchReaderFormat2(t, world, evs)
	const path = "plans.txt"
	const text = "written while the other member could read it\n"
	first, err := evs.Repo(repoId).Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Content: strings.NewReader(text), Size: int64(len(text))})
	if err != nil {
		t.Fatal(err)
	}
	testDaemonGitReader(t, world, engines, writer, reader, repoId)
	before, err := keys.CurrentRepoKey(world.ctx, repoId)
	if err != nil {
		t.Fatal(err)
	}
	// the reader's grant is taken back
	if _, err := engines.PostStatement(world.ctx, writer, bridge.SignedType_SIGNED_REPO_REVOKE, func(header *bridge.StatementHeader) proto.Message {
		return &protocol.RepoRevoke{Header: header, RepoId: repoId.Bytes(), Subject: reader.Identity().SidecarId.Bytes()}
	}); err != nil {
		t.Fatal(err)
	}

	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(pair.networkId, writer); err != nil {
			t.Fatal(err)
		}
		if err := registerUrDaemonMethods(daemon, "test", &urDaemonNetwork{daemon: daemon}, osKeyStoreKeyFile,
			func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
		defer cancel()
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(ctx, append([]string{"ur", "evs", "rekey", repoId.String()}, args...)); code != urExitOk {
			t.Fatalf("ur evs rekey %v: exit %d: %s", args, code, stderr.String())
		}
		return stdout.String()
	}
	if shown := run("--status"); !strings.Contains(shown, "no rekey job") {
		t.Fatalf("the status before any job: %q", shown)
	}
	run()
	jobs, err := urDaemonRekey(writer)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := urDaemonRekey(writer); err != nil || again != jobs {
		t.Fatalf("the network has a second set of rekey jobs: %v", err)
	}
	finished := func() *sidecar.GkmRekeyProgress {
		t.Helper()
		for {
			progress, known, err := jobs.Progress(repoId)
			if err != nil || !known {
				t.Fatalf("the job's progress: %t %v", known, err)
			}
			if progress.State != sidecar.GkmRekeyStateRunning {
				return progress
			}
			select {
			case <-world.ctx.Done():
				t.Fatalf("the job did not end: %+v", progress)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	progress := finished()
	if progress.State != sidecar.GkmRekeyStateDone || progress.RewrittenCount != 1 || progress.Generation <= before.Generation() {
		t.Fatalf("the job over a file of generation %d: %+v", before.Generation(), progress)
	}
	if shown := run("--status"); !strings.Contains(shown, fmt.Sprintf("rekey to generation %d, done", progress.Generation)) ||
		!strings.Contains(shown, "1 file(s) rewritten in 1 push(es)") {
		t.Fatalf("the finished job's status: %q", shown)
	}
	if after, err := keys.CurrentRepoKey(world.ctx, repoId); err != nil || after.Generation() != progress.Generation {
		t.Fatalf("the repo's key after the job: %v, want generation %d", err, progress.Generation)
	}
	// the same content, in a newer version of the writer's
	var content bytes.Buffer
	if _, err := evs.Repo(repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, &content); err != nil || content.String() != text {
		t.Fatalf("the file after the job: %q %v", content.String(), err)
	}
	history, err := evs.Repo(repoId).History(world.ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true})
	if err != nil || len(history.Versions) != 2 || history.Versions[0].Version <= first.PathVersion ||
		history.Versions[0].SignerSidecarId != writer.Identity().SidecarId {
		t.Fatalf("the file's versions after the job: %+v %v", history, err)
	}
	// a second run finds the file current and writes nothing
	run()
	if progress := finished(); progress.State != sidecar.GkmRekeyStateDone || progress.RewrittenCount != 0 || progress.CurrentCount != 1 {
		t.Fatalf("the second job: %+v", progress)
	}
}

// The jobs end with their network: once its Sidecar closed, none starts.
func TestUrEvsRekeyEndsWithItsNetwork(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	jobs, err := urDaemonRekey(running)
	if err != nil {
		t.Fatal(err)
	}
	testUrClientsOf(running).close()
	if _, err := jobs.Start(&sidecar.GkmRekeyRequest{RepoId: sidecar.NewId()}); err == nil {
		t.Fatal("a job started on closed clients")
	}
}
