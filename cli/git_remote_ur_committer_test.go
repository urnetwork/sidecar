//go:build !windows

// The committer git-remote-ur writes into a clone (§11.11's "set by" row): the first push from a plain git clone of a
// ur:// url passes the mount's committer rule, and no other repository's config changes.

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A person with their own name in their global config clones with stock git, commits and pushes, and sets nothing else:
// the push lands, the commit's author is theirs and its committer this sidecar, and their global config is untouched.
func TestCloneThroughUrPushesItsFirstCommit(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	git := newTestUrGit(t, world.ctx)
	person := filepath.Join(t.TempDir(), "gitconfig")
	personal := "[user]\n\tname = A Person\n\temail = person@example.invalid\n"
	if err := os.WriteFile(person, []byte(personal), 0o600); err != nil {
		t.Fatal(err)
	}
	git.environment = append(git.environment, "GIT_CONFIG_GLOBAL="+person)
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

	url := "ur://" + testUrGitNetworkLabel + "/id:" + repoId.String()
	clone := filepath.Join(t.TempDir(), "clone")
	git.must("", "clone", "-q", url, clone)
	if err := os.WriteFile(filepath.Join(clone, "README"), []byte("the first push\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git.must(clone, "add", "README")
	// the person as the committer, as a clone with no committer set has it, is refused
	git.must(clone, "-c", "committer.name=A Person", "-c", "committer.email=person@example.invalid", "commit", "-q", "-m", "first")
	if output, ok := git.run(clone, "push", "-q", "origin", "HEAD:refs/heads/main"); ok || !strings.Contains(output, "its committer is A Person") {
		t.Fatalf("a push by another committer: exited 0 %t, %s", ok, output)
	}
	git.must(clone, "commit", "-q", "--amend", "--no-edit")
	if output, ok := git.run(clone, "push", "-q", "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the first push of a plain clone: %s", output)
	}
	identity := running.Identity()
	want := "A Person <person@example.invalid>|" + identity.SidecarId.String() + " <" + sidecar.SidecarCommitterEmail(identity.ClientId) + ">"
	if got := strings.TrimSpace(git.must(clone, "log", "-1", "--format=%an <%ae>|%cn <%ce>")); got != want {
		t.Errorf("the commit is by %q, not %q", got, want)
	}
	if held, err := os.ReadFile(person); err != nil || string(held) != personal {
		t.Errorf("the person's global config now holds %q: %v", held, err)
	}
}

// The helper writes the committer into a new clone alone, and there only what the clone does not set: a repository with
// commits of its own, one with another remote and one that fetches a url it has no remote for keep their config, and
// the daemon is not asked for them.
func TestGitRemoteUrSetsTheCommitterOfANewCloneAlone(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	home := t.TempDir()
	repoId := sidecar.NewId()
	url := "ur://team.example/id:" + repoId.String()
	fake := &testUrJjDaemon{identity: &urJjIdentityReply{NetworkId: sidecar.NewId(), ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), Agent: "agent one"}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	silent := startTestUrDaemon(t, shortTestDirectory(t), nil)
	email := sidecar.SidecarCommitterEmail(fake.identity.ClientId)
	commit := []string{"-c", "user.name=a", "-c", "user.email=a@example.invalid", "commit", "-q", "--allow-empty", "-m", "own"}
	for _, test := range []struct {
		name string
		// each a git command run in the repository before the helper
		setup  [][]string
		remote string
		socket string
		// committer.name and committer.email after, "" for not set
		committerName  string
		committerEmail string
		asked          int
	}{
		{name: "a new clone", setup: [][]string{{"remote", "add", "origin", url}}, remote: "origin", committerName: "agent one", committerEmail: email, asked: 1},
		{name: "a clone with an email of its own", setup: [][]string{{"remote", "add", "origin", url}, {"config", "committer.email", "own@example.invalid"}},
			remote: "origin", committerName: "agent one", committerEmail: "own@example.invalid", asked: 1},
		{name: "a clone with a committer of its own",
			setup:  [][]string{{"remote", "add", "origin", url}, {"config", "committer.name", "own"}, {"config", "committer.email", "own@example.invalid"}},
			remote: "origin", committerName: "own", committerEmail: "own@example.invalid"},
		{name: "a repository with a commit", setup: [][]string{{"remote", "add", "origin", url}, commit}, remote: "origin"},
		{name: "a repository with another remote", setup: [][]string{{"remote", "add", "origin", "https://example.invalid/a.git"}, {"remote", "add", "ur", url}}, remote: "ur"},
		{name: "a url with no remote", remote: url},
		{name: "a url beside another remote", setup: [][]string{{"remote", "add", "origin", "https://example.invalid/a.git"}}, remote: url},
		{name: "a daemon that does not answer", setup: [][]string{{"remote", "add", "origin", url}}, remote: "origin", socket: silent.socketPath},
	} {
		dir := t.TempDir()
		git := func(args ...string) (string, error) {
			command := exec.CommandContext(t.Context(), gitPath, args...)
			command.Dir = dir
			command.Env = []string{"HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C"}
			out, err := command.CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
		for _, args := range append([][]string{{"init", "-q"}}, test.setup...) {
			if out, err := git(args...); err != nil {
				t.Fatalf("%s: git %q: %v, %s", test.name, args, err, out)
			}
		}
		fake.stateLock.Lock()
		fake.params = nil
		fake.stateLock.Unlock()
		socket := test.socket
		if socket == "" {
			socket = daemon.socketPath
		}
		cli, _, stderr := newTestUrCli(socket)
		cli.stdin = strings.NewReader("capabilities\n\n")
		cli.getenv = func(name string) string {
			if name == "GIT_DIR" {
				return filepath.Join(dir, ".git")
			}
			return ""
		}
		if code := cli.main(t.Context(), []string{"git-remote-ur", test.remote, url}); code != 0 {
			t.Errorf("%s: the helper exited %d: %s", test.name, code, stderr)
		}
		// config --get exits 1 for a name that is not set
		name, _ := git("config", "--local", "--get", "committer.name")
		held, _ := git("config", "--local", "--get", "committer.email")
		if name != test.committerName || held != test.committerEmail {
			t.Errorf("%s: the committer is %q <%s>, not %q <%s>: %s", test.name, name, held, test.committerName, test.committerEmail, stderr)
		}
		fake.stateLock.Lock()
		asked := fake.params
		fake.stateLock.Unlock()
		if len(asked) != test.asked {
			t.Errorf("%s: the daemon was asked %d times, not %d", test.name, len(asked), test.asked)
		}
		for _, params := range asked {
			if params.Network != "team.example" || params.RepoId != repoId.String() || params.Agent != "" {
				t.Errorf("%s: the daemon was asked for %+v", test.name, params)
			}
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Errorf("the person's home holds %v: %v", entries, err)
	}
}
