package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A daemon answering the mount methods for one directory's repo, keeping what each call asked.
type testUrMount struct {
	// the repo the directory is mounted for, and the one a create answers
	mounted string
	made    string
	// the mount's failure, nil for none
	addErr error
	// where git's ssh serves it, nil for a daemon that says nothing of it
	ssh *urMountSshReply

	created []urMountRepoParams
	added   []urMountAddParams
	shared  []urMountShareParams
}

func (self *testUrMount) start(t *testing.T) *urCli {
	t.Helper()
	methods := []*sidecar.DaemonMethod{
		{Name: urMethodMountFind, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &urMountRepoReply{RepoId: self.mounted}, nil
		}},
		{Name: urMethodMountCreate, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := urMountRepoParams{}
			if err := decodeUrParams(call, &params); err != nil {
				return nil, err
			}
			self.created = append(self.created, params)
			return &urMountRepoReply{RepoId: self.made}, nil
		}},
		{Name: urMethodMountAdd, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := urMountAddParams{}
			if err := decodeUrParams(call, &params); err != nil {
				return nil, err
			}
			self.added = append(self.added, params)
			if self.addErr != nil {
				return nil, self.addErr
			}
			return &urMountAddReply{RepoId: params.RepoId, BareDir: "/state/" + params.RepoId, Http: &urMountHttpReply{Url: "http://127.0.0.1:17000/repo.git"}, Ssh: self.ssh}, nil
		}},
		{Name: urMethodMountShare, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := urMountShareParams{}
			if err := decodeUrParams(call, &params); err != nil {
				return nil, err
			}
			self.shared = append(self.shared, params)
			return &urMountShareReply{RepoId: self.mounted, Http: &urMountHttpReply{Url: "http://127.0.0.1:17000/repo.git", LanExposed: true, Pin: "sha256//pin"}, Ssh: self.ssh}, nil
		}},
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	return cli
}

// ur mount add with no --repo makes a repo for a directory no mount names, after the person's yes alone, and mounts it.
// A directory that has one keeps it, and --repo asks nothing.
func TestUrMountAddResolvesOrCreatesTheRepo(t *testing.T) {
	made, mounted, named := sidecar.NewId().String(), sidecar.NewId().String(), sidecar.NewId().String()
	dir := "/home/dana/notes"
	for _, c := range []struct {
		name      string
		mounted   string
		arguments []string
		answer    string
		created   []urMountRepoParams
		repoId    string
		network   string
	}{
		{name: "a new repo", answer: "yes", created: []urMountRepoParams{{Dir: dir}}, repoId: made},
		{name: "a new private repo", arguments: []string{"--private"}, answer: "yes", created: []urMountRepoParams{{Dir: dir, Private: true}}, repoId: made},
		{name: "the person says no", answer: "n"},
		{name: "the directory's own repo", mounted: mounted, repoId: mounted},
		{name: "a repo by its id", arguments: []string{"--repo=" + named}, repoId: named},
		{name: "in a network named", arguments: []string{"--network=work"}, answer: "yes", created: []urMountRepoParams{{Network: "work", Dir: dir}}, repoId: made, network: "work"},
	} {
		mount := &testUrMount{mounted: c.mounted, made: made}
		exit, screen, output := runTestUrStorageJoin(t, mount.start(t), c.answer, append([]string{"mount", "add", dir}, c.arguments...)...)
		if exit != urExitOk || !slices.Equal(mount.created, c.created) {
			t.Fatalf("%s: exit %d, created %+v: %s", c.name, exit, mount.created, output)
		}
		if asked := strings.Contains(screen, dir) && strings.Contains(screen, `"notes"`); asked != (c.answer != "") {
			t.Fatalf("%s: the screen shows %q", c.name, screen)
		}
		if c.repoId == "" {
			if len(mount.added) != 0 || !strings.Contains(output, "nothing changed") {
				t.Fatalf("%s: mounted %+v: %s", c.name, mount.added, output)
			}
		} else if len(mount.added) != 1 || mount.added[0].RepoId != c.repoId || mount.added[0].Dir != dir || mount.added[0].Network != c.network || !strings.Contains(output, "repo "+c.repoId+" is mounted for "+dir) {
			t.Fatalf("%s: mounted %+v: %s", c.name, mount.added, output)
		}
	}
}

// What asks for a private repo and names one already made is refused, and a mount that fails after its repo was made
// says how to go on with that repo.
func TestUrMountAddRefusals(t *testing.T) {
	repoId := sidecar.NewId().String()
	for _, c := range []struct {
		name      string
		mount     *testUrMount
		arguments []string
		words     string
	}{
		{name: "private and by id", mount: &testUrMount{}, arguments: []string{"--private", "--repo=" + repoId}, words: "--private goes with a new repo"},
		{name: "private and mounted", mount: &testUrMount{mounted: repoId}, arguments: []string{"--private"}, words: "mounted for repo " + repoId + " already"},
		{name: "made and not mounted", mount: &testUrMount{made: repoId, addErr: errors.New("no space")}, words: "--repo=" + repoId},
	} {
		exit, _, output := runTestUrStorageJoin(t, c.mount.start(t), "yes", append([]string{"mount", "add", "/home/dana/notes"}, c.arguments...)...)
		if exit == urExitOk || !strings.Contains(output, c.words) {
			t.Fatalf("%s: exit %d: %s", c.name, exit, output)
		}
	}
}

// ur mount share asks the person who may do what with which folder's repo, files on their yes alone, and says where
// another computer reaches it and what pins that computer's connection. What names no member's id asks nothing.
func TestUrMountShareAsksThenShares(t *testing.T) {
	dir, member := "/home/dana/shared", sidecar.NewId().String()
	for _, c := range []struct {
		name      string
		arguments []string
		answer    string
		asked     string
		shared    []urMountShareParams
		exit      int
	}{
		{name: "to read", arguments: []string{member}, answer: "yes", asked: "Let " + member + " read the repo mounted for " + dir, shared: []urMountShareParams{{Dir: dir, MemberId: member}}},
		{name: "to write", arguments: []string{member, "--write"}, answer: "yes", asked: "Let " + member + " read and write the repo", shared: []urMountShareParams{{Dir: dir, MemberId: member, Write: true}}},
		{name: "in a network named", arguments: []string{member, "--network=work"}, answer: "yes", asked: "Let " + member + " read the repo", shared: []urMountShareParams{{Network: "work", Dir: dir, MemberId: member}}},
		{name: "the person says no", arguments: []string{member}, answer: "n", asked: "Let " + member},
		{name: "no id", arguments: []string{"erin"}, exit: urExitFailed},
	} {
		mount := &testUrMount{mounted: "the-repo"}
		exit, screen, output := runTestUrStorageJoin(t, mount.start(t), c.answer, append([]string{"mount", "share", dir}, c.arguments...)...)
		if exit != c.exit || !slices.Equal(mount.shared, c.shared) || !strings.Contains(screen, c.asked) || (c.asked == "") != (screen == "") {
			t.Fatalf("%s: exit %d, shared %+v, the screen %q: %s", c.name, exit, mount.shared, screen, output)
		}
		if served := strings.Contains(output, "http://127.0.0.1:17000/repo.git") && strings.Contains(output, "pin is sha256//pin"); served != (len(c.shared) != 0) {
			t.Fatalf("%s: %s", c.name, output)
		}
	}
}

// A daemon with no git http of its own, and one whose listener is closed, hand no host a mount's secret.
func TestUrGitCredentialAnswersOnlyTheDaemonsListener(t *testing.T) {
	var _ urGitHttpTarget = (*urDaemonNetwork)(nil)
	if (&urDaemonNetwork{}).gitHttpAnswers("127.0.0.1:17000") {
		t.Fatal("a daemon that serves no git http answers for a host")
	}
}

// A daemon's network whose log stands only once a call has waited for it, as a device's does right after its sign-in.
type testUrStandingMount struct {
	urDaemonTarget
	waited  time.Duration
	refused error
}

func (self *testUrStandingMount) awaitStanding(ctx context.Context, network string, timeout time.Duration) error {
	self.waited = timeout
	return nil
}

func (self *testUrStandingMount) evsClientOf(network string) (*sidecar.EvsClient, error) {
	if self.waited == 0 {
		return nil, errUrEvsNotFollowing
	}
	return nil, self.refused
}

// The first call of ur mount add waits for the network's log to stand before it asks for the files client, so the
// command works right after ur login.
func TestUrMountAddWaitsForTheLogToStand(t *testing.T) {
	target := &testUrStandingMount{refused: errors.New("asked once it stood")}
	methods := urMountMethods(target)
	index := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == urMethodMountFind })
	if index < 0 {
		t.Fatal("no method finds a directory's repo")
	}
	if _, err := methods[index].Handler(t.Context(), &sidecar.DaemonCall{}); !errors.Is(err, target.refused) {
		t.Fatalf("the first call asked before the log stood: %v", err)
	}
	if target.waited != defaultUrMountSettings().StandTimeout {
		t.Fatalf("waited %s", target.waited)
	}
}

// The daemon's commands file what a person confirmed through the hosted network's own acts: its evs client holds no
// poster, so without this `ur mount add` and `ur evs delete` would refuse every repo.
func TestUrConfirmedCommandsHaveAStatementPoster(t *testing.T) {
	var _ urStatementTarget = (*urDaemonNetwork)(nil)
	if poster, err := urConfirmedStatements(&testUrStandingMount{}, ""); poster != nil || err != nil {
		t.Fatalf("a target with no acts: %t, %v", poster != nil, err)
	}
	if _, err := urConfirmedStatements(&urDaemonNetwork{}, ""); err == nil {
		t.Fatal("a daemon that hosts no network answered a poster")
	}
}

// A target whose files client holds no poster, as the daemon's, and whose confirmed commands file through the person's.
type testUrStatementTarget struct {
	urDaemonTarget
	client *sidecar.EvsClient
	filed  []bridge.SignedType
	stop   error
}

func (self *testUrStatementTarget) evsClientOf(network string) (*sidecar.EvsClient, error) {
	return self.client, nil
}

func (self *testUrStatementTarget) confirmedStatements(network string) (sidecar.EvsFileStatementFunction, error) {
	return func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		self.filed = append(self.filed, signedType)
		return self.stop
	}, nil
}

// A store that no call may reach.
type testUrNoStore struct{}

func (testUrNoStore) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, errors.New("no store in this test")
}

// Each command a person confirms hands its yes to what it does: a repo made for a mount, one deleted and one restored.
func TestUrConfirmedCommandsFileThroughThePersonsPoster(t *testing.T) {
	client, err := sidecar.NewEvsClient(&sidecar.EvsClientArgs{
		NetworkId:    sidecar.NewId(),
		EvsUrl:       "https://evs.example",
		Transport:    testUrNoStore{},
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) { return "token", nil },
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
			return nil, errors.New("no signer in this test")
		},
		Identity: func() *sidecar.SidecarIdentity { return &sidecar.SidecarIdentity{} },
		Gkm:      &testUrGkmClient{},
		Store:    sidecartest.NewFakeStore().Root(),
		Log:      sidecar.NewNoopLogger(),
		Settings: sidecar.DefaultEvsSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	target := &testUrStatementTarget{client: client, stop: errors.New("the person's poster was asked")}
	run := func(methods []*sidecar.DaemonMethod, name string, params any) error {
		t.Helper()
		index := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == name })
		if index < 0 {
			t.Fatalf("no method %s", name)
		}
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		_, err = methods[index].Handler(t.Context(), &sidecar.DaemonCall{Params: encoded, Confirmed: true})
		return err
	}
	if err := run(urMountMethods(target), urMethodMountCreate, &urMountRepoParams{Dir: filepath.Join(t.TempDir(), "notes")}); !errors.Is(err, target.stop) {
		t.Errorf("a repo made for a mount: %v", err)
	}
	repo := &urEvsRepoParams{RepoId: sidecar.NewId().String()}
	if err := run(urEvsRepoMethods(target), urMethodEvsDelete, repo); !errors.Is(err, target.stop) {
		t.Errorf("a repo deleted: %v", err)
	}
	if want := []bridge.SignedType{bridge.SignedType_SIGNED_REPO_CREATE, bridge.SignedType_SIGNED_REPO_DELETE}; !slices.Equal(target.filed, want) {
		t.Errorf("the person's poster was asked for %v, want %v", target.filed, want)
	}
	// a restore looks for the deletion to undo in the config, which this client has none of, only once it has a poster
	if err := run(urEvsRepoMethods(target), urMethodEvsRestore, repo); !errors.Is(err, sidecar.ErrEvsNoConfig) {
		t.Errorf("a repo restored: %v", err)
	}
}

// ur mount says where git's ssh serves a repo, for whom and under which host key, or why nothing is served: a closed
// port shows no host key.
func TestUrMountSaysWhereGitsSshServes(t *testing.T) {
	var _ urGitSshTarget = (*urDaemonNetwork)(nil)
	const hostKey = "ssh-ed25519 AAAAsynthetic"
	for _, c := range []struct {
		name  string
		ssh   *urMountSshReply
		words []string
	}{
		{name: "beyond this computer", ssh: &urMountSshReply{Port: "17001", Path: "/repo.git", LanExposed: true, HostKey: hostKey},
			words: []string{"ssh://ur@<this computer's address>:17001/repo.git", "devices whose registered SSH key may use the repo", "host key is " + hostKey}},
		{name: "on loopback", ssh: &urMountSshReply{Port: "17001", Path: "/repo.git", HostKey: hostKey},
			words: []string{"ssh://ur@127.0.0.1:17001/repo.git", "on this computer alone"}},
		{name: "no device has a key", ssh: &urMountSshReply{NoKey: true},
			words: []string{"over ssh nothing is served yet", "registered its SSH key"}},
		{name: "a port taken", ssh: &urMountSshReply{Problem: "the port is taken"}, words: []string{"git's ssh is not ready: the port is taken"}},
	} {
		repoId := sidecar.NewId().String()
		for _, arguments := range [][]string{{"add", "/home/dana/shared", "--repo=" + repoId}, {"share", "/home/dana/shared", repoId}} {
			mount := &testUrMount{mounted: repoId, ssh: c.ssh}
			exit, _, output := runTestUrStorageJoin(t, mount.start(t), "yes", append([]string{"mount"}, arguments...)...)
			if exit != urExitOk {
				t.Fatalf("%s, %s: exit %d: %s", c.name, arguments[0], exit, output)
			}
			for _, words := range c.words {
				if !strings.Contains(output, words) {
					t.Errorf("%s, %s: no %q in %s", c.name, arguments[0], words, output)
				}
			}
			if strings.Contains(output, "host key") != (c.ssh.HostKey != "") {
				t.Errorf("%s, %s: a host key for a closed port: %s", c.name, arguments[0], output)
			}
		}
	}
}
