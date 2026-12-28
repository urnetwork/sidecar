package cli

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon target that keeps which network each call of ur evs, ur mount and ur lfs-agent named, after a word for the
// call. It hosts no evs client, so a command ends at the first call that wants one.
type testUrNamedEvsTarget struct {
	testUrNamedTarget
}

var errTestUrNamedEvs = errors.New("no evs in this test")

func (self *testUrNamedEvsTarget) evsClientOf(network string) (*sidecar.EvsClient, error) {
	self.named("client", network)
	return nil, errTestUrNamedEvs
}

func (self *testUrNamedEvsTarget) awaitStanding(ctx context.Context, network string, timeout time.Duration) error {
	self.named("standing", network)
	return nil
}

func (self *testUrNamedEvsTarget) prefixRulesSidecar(network string) (*sidecar.Sidecar, error) {
	self.named("rules", network)
	return nil, nil
}

func (self *testUrNamedEvsTarget) presenceCheck(ctx context.Context, running *sidecar.Sidecar) sidecar.SidecarPresenceCheck {
	return nil
}

func (self *testUrNamedEvsTarget) repoNames(network string) (map[sidecar.Id]string, error) {
	self.named("names", network)
	return nil, nil
}

func (self *testUrNamedEvsTarget) setRepoName(ctx context.Context, network string, repoId sidecar.Id, name string) error {
	self.named("name", network)
	return nil
}

func (self *testUrNamedEvsTarget) fileRepoLock(ctx context.Context, network string, repoId sidecar.Id, lock bool) error {
	self.named("lock", network)
	return nil
}

func (self *testUrNamedEvsTarget) startRekey(network string, request *sidecar.GkmRekeyRequest) (*sidecar.GkmRekeyProgress, error) {
	self.named("rekey", network)
	return &sidecar.GkmRekeyProgress{}, nil
}

func (self *testUrNamedEvsTarget) rekeyProgress(network string, repoId sidecar.Id) (*sidecar.GkmRekeyProgress, bool, error) {
	self.named("rekey status", network)
	return nil, false, nil
}

func (self *testUrNamedEvsTarget) reseedRepo(ctx context.Context, network string, repoId sidecar.Id, args *sidecar.EvsReseedArgs) (*sidecar.EvsReseedResult, error) {
	self.named("reseed", network)
	return &sidecar.EvsReseedResult{}, nil
}

func (self *testUrNamedEvsTarget) reseedPlaceRepo(ctx context.Context, network string, repoId sidecar.Id) (*sidecar.EvsReseedPlaced, error) {
	self.named("place", network)
	return &sidecar.EvsReseedPlaced{}, nil
}

func (self *testUrNamedEvsTarget) reseedNetwork(ctx context.Context, network string, incidentId sidecar.Id, sign bool) (*sidecar.SidecarNetworkReseedResult, error) {
	self.named("reseed network", network)
	return &sidecar.SidecarNetworkReseedResult{
		StorageRecoverDeviceResult: &sidecar.StorageRecoverDeviceResult{Log: &sidecar.ConfigReseedAnswer{Written: true}},
		Resumed:                    &bridge.AuthPin{Version: 42},
	}, nil
}

func (self *testUrNamedEvsTarget) evsErasePreview(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasePreviewReply, error) {
	self.named("erase preview", params.Network)
	return &urEvsErasePreviewReply{Path: params.Path}, nil
}

func (self *testUrNamedEvsTarget) evsErase(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasure, error) {
	self.named("erase", params.Network)
	return &urEvsErasure{State: sidecar.SidecarErasureDone}, nil
}

func (self *testUrNamedEvsTarget) evsErasures(ctx context.Context, params *urEvsEraseParams) (*urEvsErasuresReply, error) {
	self.named("erasures", params.Network)
	return &urEvsErasuresReply{}, nil
}

// Every form of ur evs, and ur mount, takes --network, and each of its calls names that network to the daemon; without
// the option each names none, which a daemon that hosts one network answers and one that hosts several refuses
// (TestEveryEvsActIsRefusedUnnamedAmongSeveral).
func TestEvsCommandsNameTheNetworkOfTheirOption(t *testing.T) {
	target := &testUrNamedEvsTarget{}
	cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	id, incident := sidecar.NewId().String(), sidecar.NewId().String()
	rules := testUrAclPolicyFile(t, `{"rules":[]}`)
	for _, network := range []string{"alpha", ""} {
		for _, one := range []struct {
			line string
			// what the person types, a yes when nil
			typed []string
			want  []string
			// whether the command ends at a call that wants an evs client
			ends bool
		}{
			{line: "evs lock " + id, want: []string{"lock"}},
			{line: "evs unlock " + id, want: []string{"lock"}},
			{line: "evs rekey " + id + " docs", want: []string{"rekey"}},
			{line: "evs rekey " + id + " --status", want: []string{"rekey status"}},
			{line: "evs ls " + id + " docs", want: []string{"client"}, ends: true},
			{line: "evs log " + id + " docs/a.md", want: []string{"client"}, ends: true},
			{line: "evs delete " + id, want: []string{"client"}, ends: true},
			{line: "evs restore " + id, want: []string{"client"}, ends: true},
			{line: "evs import " + id + " backup", want: []string{"client"}, ends: true},
			{line: "evs export " + id + " backup", want: []string{"client"}, ends: true},
			{line: "evs retry " + id, want: []string{"client"}, ends: true},
			{line: "evs status " + id, want: []string{"client"}, ends: true},
			{line: "evs versioning " + id + " off docs/a.md", want: []string{"client"}, ends: true},
			{line: "evs repair " + id, want: []string{"client"}, ends: true},
			{line: "evs lfs " + id + " window 30", want: []string{"client"}, ends: true},
			{line: "evs index " + id + " on", want: []string{"client"}, ends: true},
			{line: "evs index " + id + " status", want: []string{"client"}, ends: true},
			{line: "evs name", want: []string{"names"}},
			{line: "evs name " + id + " notes", want: []string{"name"}},
			{line: "evs erase " + id + " docs/a.md", typed: []string{"docs/a.md", sidecar.EvsFileEraseConfirmWord}, want: []string{"erase preview", "erase"}},
			{line: "evs erasures " + id, want: []string{"erasures"}},
			{line: "evs rules " + id + " show", want: []string{"rules", "client"}, ends: true},
			{line: "evs rules " + id + " allow " + id + " docs", want: []string{"rules", "client"}, ends: true},
			{line: "evs rules " + id + " set " + rules, want: []string{"rules", "client"}, ends: true},
			{line: "evs rules " + id + " lift", want: []string{"rules", "client"}, ends: true},
			{line: "evs rules " + id + " reset main", want: []string{"rules", "client"}, ends: true},
			{line: "evs reseed " + id + " --place", want: []string{"place", "reseed"}},
			{line: "mount add /home/dana/notes", want: []string{"standing", "client"}, ends: true},
			{line: "mount add /home/dana/notes --repo=" + id, want: []string{"client"}, ends: true},
			// it finds the directory's repo first, which its question names (DESIGN.md 11.11)
			{line: "mount share /home/dana/notes " + id, want: []string{"standing", "client"}, ends: true},
		} {
			typed := one.typed
			if typed == nil {
				typed = []string{"yes"}
			}
			tty := &testTty{lines: slices.Clone(typed)}
			cli.openTty = func() (urTty, error) { return tty, nil }
			args := append([]string{"ur"}, strings.Split(one.line, " ")...)
			if network != "" {
				args = append(args, "--network="+network)
			}
			stdout.Reset()
			stderr.Reset()
			code := cli.main(t.Context(), args)
			calls := target.take()
			if ended := code == urExitFailed && strings.Contains(stderr.String(), errTestUrNamedEvs.Error()); ended != one.ends || !ended && code != urExitOk {
				t.Errorf("%s: exit %d: %s%s", strings.Join(args, " "), code, stdout, stderr)
			}
			want := []string{}
			for _, call := range one.want {
				want = append(want, call+" "+network)
			}
			if !slices.Equal(calls, want) {
				t.Errorf("%s reached %q, want %q", strings.Join(args, " "), calls, want)
			}
		}
	}

	// a whole network's re-seed: --network names it, and stands bare for the only one hosted
	for _, one := range []struct {
		options []string
		network string
	}{
		{options: []string{"--network=alpha"}, network: "alpha"},
		{options: []string{"--network", "alpha"}, network: "alpha"},
		{options: []string{"--network"}},
	} {
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		stderr.Reset()
		args := append(append([]string{"ur", "evs", "reseed"}, one.options...), "--incident="+incident)
		code := cli.main(t.Context(), args)
		if calls := target.take(); code != urExitOk || !slices.Equal(calls, []string{"reseed network " + one.network}) {
			t.Errorf("%s: exit %d, reached %q: %s", strings.Join(args, " "), code, calls, stderr)
		}
	}

	// a mount's new repo is made in the network named too
	create := slices.IndexFunc(urMountMethods(target), func(method *sidecar.DaemonMethod) bool { return method.Name == urMethodMountCreate })
	params, err := json.Marshal(&urMountRepoParams{Network: "alpha", Dir: filepath.Join(t.TempDir(), "notes")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := urMountMethods(target)[create].Handler(t.Context(), &sidecar.DaemonCall{Params: params, Confirmed: true}); !errors.Is(err, errTestUrNamedEvs) {
		t.Errorf("a new repo: %v", err)
	}
	if calls := target.take(); !slices.Equal(calls, []string{"client alpha"}) {
		t.Errorf("a new repo reached %q", calls)
	}
}

// git-lfs's agent acts on the network --network names, else the one its --repo names, as git-remote-ur and a mount write
// it, else the only one hosted.
func TestUrLfsAgentNamesItsNetwork(t *testing.T) {
	target := &testUrNamedEvsTarget{}
	cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	gitDir, id := t.TempDir(), sidecar.NewId().String()
	cli.getenv = func(name string) string {
		if name == "GIT_DIR" {
			return gitDir
		}
		return ""
	}
	for _, one := range []struct {
		args    []string
		network string
	}{
		{args: []string{"--repo=id:" + id}},
		{args: []string{"--repo=alpha/id:" + id}, network: "alpha"},
		{args: []string{"--repo=id:" + id, "--network=beta"}, network: "beta"},
		{args: []string{"--repo=alpha/id:" + id, "--network=beta"}, network: "beta"},
	} {
		cli.stdin = strings.NewReader(`{"event":"init","operation":"upload"}` + "\n" +
			`{"event":"upload","oid":"` + strings.Repeat("ab", 32) + `","size":1,"path":"/x"}` + "\n" + `{"event":"terminate"}` + "\n")
		stdout.Reset()
		stderr.Reset()
		code := cli.main(t.Context(), append([]string{"ur", "lfs-agent"}, one.args...))
		if calls := target.take(); code != urExitOk || !slices.Equal(calls, []string{"client " + one.network}) {
			t.Errorf("%q: exit %d, reached %q: %s%s", one.args, code, calls, stdout, stderr)
		}
	}
}

// The daemon's own target over two networks: every call of ur evs, ur mount and ur lfs-agent is refused, when it names
// none, with the networks to choose from, and so is one that names a network the daemon does not host. git's credential
// helper names none, and is asked of every network's mounts.
func TestEveryEvsActIsRefusedUnnamedAmongSeveral(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil).daemon
	target := &urDaemonNetwork{daemon: daemon}
	hosted := []string{}
	for range 2 {
		networkId := sidecar.NewId()
		// it holds nothing a daemon's close could close
		defer daemon.RemoveSidecar(networkId)
		if err := daemon.AddSidecar(networkId, &sidecar.Sidecar{}); err != nil {
			t.Fatal(err)
		}
		hosted = append(hosted, networkId.String())
	}
	ctx, id := t.Context(), sidecar.NewId()
	for name, act := range map[string]func(network string) error{
		"client":     func(network string) error { _, err := target.evsClientOf(network); return err },
		"statements": func(network string) error { _, err := target.confirmedStatements(ctx, network); return err },
		"git http":   func(network string) error { _, err := target.serveGitHttp(network, nil); return err },
		"git ssh":    func(network string) error { _, err := target.serveGitSsh(network, nil); return err },
		"rules":      func(network string) error { _, err := target.prefixRulesSidecar(network); return err },
		"names":      func(network string) error { _, err := target.repoNames(network); return err },
		"name":       func(network string) error { return target.setRepoName(ctx, network, id, "notes") },
		"lock":       func(network string) error { return target.fileRepoLock(ctx, network, id, true) },
		"rekey": func(network string) error {
			_, err := target.startRekey(network, &sidecar.GkmRekeyRequest{RepoId: id})
			return err
		},
		"rekey status": func(network string) error {
			_, _, err := target.rekeyProgress(network, id)
			return err
		},
		"reseed": func(network string) error {
			_, err := target.reseedRepo(ctx, network, id, &sidecar.EvsReseedArgs{})
			return err
		},
		"place":          func(network string) error { _, err := target.reseedPlaceRepo(ctx, network, id); return err },
		"reseed network": func(network string) error { _, err := target.reseedNetwork(ctx, network, id, false); return err },
		"erase preview": func(network string) error {
			_, err := target.evsErasePreview(ctx, &urEvsEraseParams{Network: network, RepoId: id.String()}, 0)
			return err
		},
		"erase": func(network string) error {
			_, err := target.evsErase(ctx, &urEvsEraseParams{Network: network, RepoId: id.String()}, 0)
			return err
		},
		"erasures": func(network string) error {
			_, err := target.evsErasures(ctx, &urEvsEraseParams{Network: network, RepoId: id.String()})
			return err
		},
	} {
		for network, reason := range map[string]string{"": "ambiguous", sidecar.NewId().String(): "unknown"} {
			var refusal *sidecar.DaemonNetworkError
			if err := act(network); !errors.As(err, &refusal) || refusal.Reason != reason || len(refusal.Networks) != len(hosted) {
				t.Errorf("%s of network %q among %q: %v, want it refused as %s", name, network, hosted, err, reason)
			}
		}
	}

	build, asked := urDaemonEvsClient, 0
	defer func() { urDaemonEvsClient = build }()
	urDaemonEvsClient = func(running *sidecar.Sidecar) (*sidecar.EvsClient, error) {
		asked += 1
		return nil, errTestUrNamedEvs
	}
	if _, err := target.gitHttpCredential(ctx, &urGitCredentialParams{Protocol: "http", Host: "127.0.0.1:17000"}); !errors.Is(err, errTestUrNamedEvs) || asked != len(hosted) {
		t.Errorf("git's credential, asked of %d networks: %v", asked, err)
	}
}
