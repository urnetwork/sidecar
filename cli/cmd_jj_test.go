//go:build !windows

package cli

// ur jj setup and ur mount add --jj (DESIGN-THIRD-PASS.md 52.3): the network a repo's ur:// remote names and the label
// asked for reach evs.jj.identity, jj's own repo config takes the answer, --json prints it whole, and automatic
// tracking goes off in an agents' enclave alone. What setup refuses and what it restates are the root's
// (sidecartest's evs_jj_test.go), as is a push through ur://.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A daemon answering one identity, and what it was asked.
type testUrJjDaemon struct {
	identity  *urJjIdentityReply
	stateLock sync.Mutex
	params    []*urJjIdentityParams
	mounts    []*urMountAddParams
	mountErr  error
}

func (self *testUrJjDaemon) register(daemon *sidecar.Daemon) {
	for _, method := range []*sidecar.DaemonMethod{
		{Name: sidecar.DaemonMethodJjIdentity, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urJjIdentityParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.params = append(self.params, params)
			return self.identity, nil
		}},
		{Name: urMethodMountAdd, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urMountAddParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.mounts = append(self.mounts, params)
			return &urMountAddReply{RepoId: params.RepoId, BareDir: "/state/repo.git"}, self.mountErr
		}},
	} {
		if err := daemon.RegisterMethod(method); err != nil {
			panic(err)
		}
	}
}

// A ur whose person has the current jj, with its home and jj's config in the test's own directory, and its daemon.
func newTestUrJj(t *testing.T) (string, *testUrJjDaemon, func() (*urCli, *strings.Builder)) {
	t.Helper()
	jjPath := sidecartest.CurrentJj(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	fake := &testUrJjDaemon{identity: &urJjIdentityReply{NetworkId: sidecar.NewId(), ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), Agent: "agent one"}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	return jjPath, fake, func() (*urCli, *strings.Builder) {
		cli, _, _ := newTestUrCli(daemon.socketPath)
		out := &strings.Builder{}
		cli.stdout, cli.stderr = out, out
		cli.lookJj = func() (string, error) { return jjPath, nil }
		return cli, out
	}
}

// Runs jj in dir, its output.
func testUrJjRun(t *testing.T, jjPath string, dir string, args ...string) string {
	t.Helper()
	command := exec.Command(jjPath, append([]string{"--no-pager", "--color=never"}, args...)...)
	command.Dir = dir
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("jj %v: %s", args, out)
	}
	return string(out)
}

func TestUrJjSetup(t *testing.T) {
	jjPath, fake, newCli := newTestUrJj(t)
	repo := filepath.Join(t.TempDir(), "repo")
	testUrJjRun(t, jjPath, filepath.Dir(repo), "git", "init", "--colocate", repo)
	cli, out := newCli()
	if code := testUrRun(cli, "jj", "setup", repo); code == urExitOk || !strings.Contains(out.String(), "no ur:// remote") || len(fake.params) != 0 {
		t.Fatalf("a repo with no ur:// remote: exit %d, %s", code, out)
	}
	repoId := sidecar.NewId()
	testUrJjRun(t, jjPath, repo, "git", "remote", "add", "github", "https://git.example/a/b.git")
	testUrJjRun(t, jjPath, repo, "git", "remote", "add", "origin", "ur://acme/id:"+repoId.String())
	cli, out = newCli()
	cli.cwd = func() (string, error) { return repo, nil }
	if code := testUrRun(cli, "jj", "setup", "--agent=planner", "--json"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(fake.params) != 1 || *fake.params[0] != (urJjIdentityParams{Network: "acme", RepoId: repoId.String(), Agent: "planner"}) {
		t.Fatalf("the daemon was asked %+v", fake.params[0])
	}
	report := map[string]any{}
	if err := json.Unmarshal([]byte(out.String()), &report); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	for _, name := range []string{"dir", "jj_version", "git_version", "settings", "restated_count", "network_id", "client_id", "sidecar_id", "agent"} {
		if _, ok := report[name]; !ok {
			t.Errorf("--json leaves out %s: %s", name, out)
		}
	}
	config := testUrJjRun(t, jjPath, repo, "config", "list", "--repo")
	for _, want := range []string{`user.name = "agent one"`, `user.email = "` + sidecar.SidecarCommitterEmail(fake.identity.ClientId) + `"`, "ur/" + fake.identity.SidecarId.String() + "/", "change_id.short()"} {
		if !strings.Contains(config, want) {
			t.Errorf("jj's repo config lacks %s: %s", want, config)
		}
	}
	if strings.Contains(config, "auto-track") {
		t.Errorf("setup writes which files jj takes: %s", config)
	}

	// an agents' enclave gets the same (Q-JJ-5)
	cli, out = newCli()
	cli.container = true
	if code := testUrRun(cli, "jj", "setup", repo); code != urExitOk || !strings.Contains(out.String(), "jj git push -c @") || !strings.Contains(out.String(), "look at jj status before a push") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if config := testUrJjRun(t, jjPath, repo, "config", "list", "--repo"); strings.Contains(config, "auto-track") {
		t.Errorf("setup writes which files an enclave's jj takes: %s", config)
	}
}

// Two ur:// remotes of different networks name none, unless one is origin; --network settles it.
func TestUrJjRemote(t *testing.T) {
	a, b := "ur://acme/id:"+sidecar.NewId().String(), "ur://home/id:"+sidecar.NewId().String()
	for _, check := range []struct {
		remotes map[string]string
		network string
		err     bool
	}{
		{remotes: map[string]string{}},
		{remotes: map[string]string{"origin": "https://git.example/a.git"}},
		{remotes: map[string]string{"origin": "https://git.example/a.git", "ur": a}, network: "acme"},
		{remotes: map[string]string{"origin": b, "ur": a}, network: "home"},
		{remotes: map[string]string{"one": b, "two": a}, err: true},
	} {
		remote, err := urJjRemote(check.remotes)
		if (err != nil) != check.err || (remote == nil) != (check.network == "") || remote != nil && remote.Network != check.network {
			t.Errorf("%v: %v, %v", check.remotes, remote, err)
		}
	}
}

func TestUrJjWithoutJj(t *testing.T) {
	cli, _, stderr := newTestUrCli("")
	cli.lookJj = func() (string, error) { return "", exec.ErrNotFound }
	if code := testUrRun(cli, "jj", "setup", t.TempDir()); code == urExitOk || !strings.Contains(stderr.String(), "install jj") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// --jj makes a new clone only, and asks for the mount before it runs jj: a refused mount leaves no directory.
func TestUrMountAddJjRefusals(t *testing.T) {
	_, fake, newCli := newTestUrJj(t)
	full := t.TempDir()
	if err := os.WriteFile(filepath.Join(full, "a.txt"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repoId := sidecar.NewId().String()
	cli, out := newCli()
	if code := testUrRun(cli, "mount", "add", full, "--repo="+repoId, "--jj"); code == urExitOk || !strings.Contains(out.String(), "ur jj setup") || len(fake.mounts) != 0 {
		t.Fatalf("a directory with files: exit %d, %s", code, out)
	}
	fake.mountErr = sidecar.ErrEvsJjLfs
	dir := filepath.Join(t.TempDir(), "clone")
	cli, out = newCli()
	if code := testUrRun(cli, "mount", "add", dir, "--repo="+repoId, "--jj"); code == urExitOk || !strings.Contains(out.String(), "git-lfs") {
		t.Fatalf("a repo that requires git-lfs: exit %d, %s", code, out)
	}
	if len(fake.mounts) != 1 || !fake.mounts[0].Jj || fake.mounts[0].Dir != dir {
		t.Errorf("the daemon was asked %+v", fake.mounts)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("a refused mount left a directory: %v", err)
	}
}

// The identity a standing network answers: its enrolled ids, and the label asked for, else the sidecar's id.
func TestUrJjIdentity(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	identity := running.Identity()
	for asked, want := range map[string]string{"planner": "planner", "": identity.SidecarId.String()} {
		reply, err := urJjIdentityOf(running, &urJjIdentityParams{Agent: asked, RepoId: sidecar.NewId().String()})
		if err != nil {
			t.Fatal(err)
		}
		if *reply != (urJjIdentityReply{NetworkId: *running.NetworkId(), ClientId: identity.ClientId, SidecarId: identity.SidecarId, Agent: want}) {
			t.Errorf("the identity is %+v", reply)
		}
	}
}
