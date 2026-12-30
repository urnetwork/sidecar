// ur evs rekey over the daemon's own composition: the jobs run on the network's EvsClient, keep their place in its
// store, and stop with the network's clients.

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The daemon's Sidecar writes a file and rekeys its repo through the hook ur evs rekey calls: the job ends at the
// repo's generation, its record is what --status reads, and no job starts once the network's clients closed.
func TestDaemonRunsRekeyJobs(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	engines := enginenet.NewEngines(t, world.net, testUrHostedEnginesSettings())
	network := world.networks[0]
	networkId := network.NetworkId()
	engines.OpenNetwork(networkId)
	running := world.host(network, nil)
	world.standing(running, network)
	if err := engines.Sync(world.ctx, networkId); err != nil {
		t.Fatal(err)
	}
	// the vault that the daemon makes moves the log past what gkm was told of, while the test's own repo is formed
	awaitTestUrOwnVault(t, world.ctx, world.net, engines, running)
	gkm, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: gkm, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatalf("the repo: %v", err)
	}
	evs, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	const body = "kept under the first generation\n"
	if _, err := evs.Repo(repoId).Write(world.ctx, &sidecar.EvsWriteArgs{
		Path: "notes.txt", Content: strings.NewReader(body), Size: int64(len(body)),
	}); err != nil {
		t.Fatalf("the file: %v", err)
	}
	if urDaemonRekey == nil {
		t.Fatal("ur daemon composes no rekey jobs")
	}
	rekey, err := urDaemonRekey(running)
	if err != nil {
		t.Fatal(err)
	}
	if _, known, err := rekey.Progress(repoId); err != nil || known {
		t.Fatalf("a repo no job ran on has one: %t %v", known, err)
	}
	progress, err := rekey.Run(world.ctx, &sidecar.GkmRekeyRequest{RepoId: repoId})
	if err != nil {
		t.Fatalf("the job: %v", err)
	}
	if progress.State != sidecar.GkmRekeyStateDone || progress.Generation != 1 || progress.RewrittenCount+progress.CurrentCount != 1 {
		t.Fatalf("the job's end: %+v", progress)
	}
	again, err := urDaemonRekey(running)
	if err != nil || again != rekey {
		t.Fatalf("a second ask built other jobs: %v", err)
	}
	if kept, known, err := again.Progress(repoId); err != nil || !known || kept.State != sidecar.GkmRekeyStateDone || kept.Generation != 1 {
		t.Fatalf("the job's record: %+v %t %v", kept, known, err)
	}

	testUrClientsOf(running).close()
	if _, err := rekey.Start(&sidecar.GkmRekeyRequest{RepoId: repoId}); !errors.Is(err, context.Canceled) {
		t.Errorf("a job started after the network's clients closed: %v", err)
	}
}
