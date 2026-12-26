// git-remote-ur naming a hosted network by its canonical id (QD-1758, §11.11): the URL evs_repos gives for a network
// with no label is ur://<network-id>/<repo>, and the daemon's git mode takes the id where it takes a label or alias.
// The world is daemon_clients_evs_test.go's: the daemon's Sidecar on the follower world, its repo created through evs
// and gkm, and git run through git-remote-ur and the daemon's git mode.

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// git clones a repo through ur://<network-id>/id:<repo_id> and pushes a commit through that remote; a clone through
// the network's label reads the commit back, so both names reach one network's repo; and a clone naming the id of a
// network this daemon does not host fails with the refusal an unknown name gets.
func TestDaemonServesAGitSessionByNetworkId(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	git := newTestUrGit(t, world.ctx)
	engines := enginenet.NewEngines(t, world.net, nil)
	network := world.networks[0]
	networkId := network.NetworkId()
	engines.OpenNetwork(networkId)
	running := world.host(network, nil)
	world.standing(running, network)
	if err := engines.Sync(world.ctx, networkId); err != nil {
		t.Fatal(err)
	}
	awaitTestUrOwnVault(t, world.ctx, world.net, engines, running)
	gkm, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: gkm, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatalf("the repo: %v", err)
	}
	git.daemon(networkId, running)

	byId := "ur://" + networkId.String() + "/id:" + repoId.String()
	clone := filepath.Join(t.TempDir(), "clone")
	git.must("", "clone", "-q", byId, clone)
	git.must(clone, "config", "user.name", "first device")
	git.must(clone, "config", "user.email", running.Identity().ClientId.String()+"@ur.invalid")
	if err := os.WriteFile(filepath.Join(clone, "README"), []byte("named by the network id\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git.must(clone, "add", "README")
	git.must(clone, "commit", "-q", "-m", "through the network id")
	commit := strings.TrimSpace(git.must(clone, "rev-parse", "HEAD"))
	if remote := strings.TrimSpace(git.must(clone, "remote", "get-url", "origin")); remote != byId {
		t.Fatalf("the clone's remote %s, want %s", remote, byId)
	}
	git.must(clone, "push", "-q", "origin", "HEAD:refs/heads/main")

	byLabel := filepath.Join(t.TempDir(), "by-label")
	git.must("", "clone", "-q", "ur://"+testUrGitNetworkLabel+"/id:"+repoId.String(), byLabel)
	if head := strings.TrimSpace(git.must(byLabel, "rev-parse", "HEAD")); head != commit {
		t.Fatalf("the clone by label's HEAD %s, the commit pushed by id %s", head, commit)
	}
	readme, err := os.ReadFile(filepath.Join(byLabel, "README"))
	if err != nil || string(readme) != "named by the network id\n" {
		t.Fatalf("the clone by label's README: %q %v", readme, err)
	}

	unhostedNetworkId := sidecar.NewId()
	output, ok := git.run("", "clone", "-q", "ur://"+unhostedNetworkId.String()+"/id:"+repoId.String(), filepath.Join(t.TempDir(), "unhosted"))
	if ok || !strings.Contains(output, "ur: no network of this client goes by that name") {
		t.Fatalf("a clone naming an unhosted network's id: exited 0 %t, output %q", ok, output)
	}
}
