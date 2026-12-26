package cli

// ur mount add and git's credential helper over the daemon's own evs client: what they tell a person to use works, and
// neither names a local git server, since no daemon starts one.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A person's device behind a daemon that serves git and further methods, on a network of its own with one empty
// repository.
type testUrRepoDevice struct {
	t       *testing.T
	world   *testUrFollowWorld
	engines *enginenet.Engines
	git     *testUrGit
	running *sidecar.Sidecar
	repoId  sidecar.Id
	address string
}

func newTestUrRepoDevice(t *testing.T, more ...func(target urDaemonTarget) []*sidecar.DaemonMethod) *testUrRepoDevice {
	t.Helper()
	world := newTestUrFollowWorld(t, 1)
	self := &testUrRepoDevice{t: t, world: world, git: newTestUrGit(t, world.ctx), engines: enginenet.NewEngines(t, world.net, nil)}
	network := world.networks[0]
	networkId := network.NetworkId()
	self.engines.OpenNetwork(networkId)
	self.running = world.host(network, nil)
	world.standing(self.running, network)
	if err := self.engines.Sync(world.ctx, networkId); err != nil {
		t.Fatal(err)
	}
	awaitTestUrOwnVault(t, world.ctx, world.net, self.engines, self.running)
	gkm, err := urDaemonGkmClient(self.running)
	if err != nil {
		t.Fatal(err)
	}
	self.repoId, err = self.engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: self.running, Gkm: gkm, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	self.address = "ur://" + networkId.String() + "/id:" + self.repoId.String()
	self.git.daemon(networkId, self.running, more...)
	return self
}

// Runs one command of ur against the device's daemon: its stdout, its stderr and its exit code.
func (self *testUrRepoDevice) ur(stdin string, args ...string) (string, string, int) {
	self.t.Helper()
	cli, stdout, stderr := newTestUrCli(filepath.Join(self.git.directory, "s"))
	cli.stdin = strings.NewReader(stdin)
	code := cli.main(self.world.ctx, append([]string{"ur"}, args...))
	return stdout.String(), stderr.String(), code
}

// The mounts of the device's evs client.
func (self *testUrRepoDevice) mounts() *sidecar.EvsMounts {
	self.t.Helper()
	client, err := urDaemonEvsClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	mounts, err := client.Mounts()
	if err != nil {
		self.t.Fatal(err)
	}
	return mounts
}

// ur mount add names the ur:// address and the bare repository's path, git clones and pushes by the one and reads by the
// other, and a push to the path is refused as the line says. No ssh host key is printed, and git-credential gives git
// no secret for a loopback port where nothing of ur's answers.
func TestUrMountAddNamesWhatWorks(t *testing.T) {
	device := newTestUrRepoDevice(t, urMountMethods)
	directory := filepath.Join(t.TempDir(), "work")
	stdout, stderr, code := device.ur("", "mount", "add", directory, "--repo="+device.repoId.String())
	if code != urExitOk {
		t.Fatalf("ur mount add: %d %s%s", code, stdout, stderr)
	}
	mount, ok := device.mounts().Get(device.repoId)
	if !ok {
		t.Fatal("the repo is not mounted")
	}
	if !strings.Contains(stdout, device.address) || !strings.Contains(stdout, mount.BareDir) {
		t.Fatalf("ur mount add names neither way: %s", stdout)
	}
	if strings.Contains(stdout, "host key") || strings.Contains(stdout, "ssh-") {
		t.Fatalf("ur mount add names an ssh key of no server: %s", stdout)
	}

	device.git.must("", "clone", "-q", device.address, directory)
	device.git.must(directory, "config", "user.name", "first device")
	device.git.must(directory, "config", "user.email", device.running.Identity().ClientId.String()+"@ur.invalid")
	if err := os.WriteFile(filepath.Join(directory, "README"), []byte("by its address\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	device.git.must(directory, "add", "README")
	device.git.must(directory, "commit", "-q", "-m", "by its address")
	device.git.must(directory, "push", "-q", "origin", "HEAD:refs/heads/main")
	read := filepath.Join(t.TempDir(), "read")
	device.git.must("", "clone", "-q", mount.BareDir, read)
	if content, err := os.ReadFile(filepath.Join(read, "README")); err != nil || string(content) != "by its address\n" {
		t.Fatalf("the clone of the path: %q %v", content, err)
	}
	if output, pushed := device.git.run(read, "push", "origin", "HEAD:refs/heads/other"); pushed {
		t.Fatalf("a push to the path went through: %s", output)
	}

	secret := mount.HttpPassword()
	if secret == "" {
		t.Fatal("the mount holds no secret to keep")
	}
	for _, host := range []string{"127.0.0.1:17000", "localhost", "[::1]:17000"} {
		stdout, stderr, code := device.ur("protocol=http\nhost="+host+"\npath="+device.repoId.String()+".git\n\n", "git-credential", "get")
		if code != urExitOk || stdout != "" || strings.Contains(stderr, secret) || !strings.Contains(stderr, device.address) {
			t.Errorf("git-credential for %s: %d %q %q", host, code, stdout, stderr)
		}
	}
	if stdout, stderr, code := device.ur("protocol=https\nhost=git.example\npath=a/b\n\n", "git-credential", "get"); code != urExitOk || stdout+stderr != "" {
		t.Errorf("git-credential for another host: %d %q %q", code, stdout, stderr)
	}
}

// ur mount add in a folder that already holds a git repository sets its git-lfs up to move files through the daemon,
// naming this program and the repository, with nothing set on the mounts by the test.
func TestUrMountAddSetsUpGitLfs(t *testing.T) {
	device := newTestUrRepoDevice(t, urMountMethods)
	directory := t.TempDir()
	device.git.must(directory, "init", "-q", "--object-format=sha1")
	if stdout, stderr, code := device.ur("", "mount", "add", directory, "--repo="+device.repoId.String()); code != urExitOk {
		t.Fatalf("ur mount add: %d %s%s", code, stdout, stderr)
	}
	program, err := urLfsAgentPath()
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"lfs.standalonetransferagent": sidecar.EvsLfsAgentName,
		"lfs.customtransfer.ur.path":  program,
		"lfs.customtransfer.ur.args":  "lfs-agent --repo=id:" + device.repoId.String(),
	} {
		if got := strings.TrimSpace(device.git.must(directory, "config", "--local", "--get", key)); got != want {
			t.Errorf("%s: %q, not %q", key, got, want)
		}
	}
}
