package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon answering the mount methods for one directory's repo, keeping what each call asked.
type testUrMount struct {
	// the repo the directory is mounted for, and the one a create answers
	mounted string
	made    string
	// the mount's failure, nil for none
	addErr error

	created []urMountRepoParams
	added   []urMountAddParams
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
			return &urMountAddReply{RepoId: params.RepoId, BareDir: "/state/" + params.RepoId}, nil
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
	}{
		{name: "a new repo", answer: "yes", created: []urMountRepoParams{{Dir: dir}}, repoId: made},
		{name: "a new private repo", arguments: []string{"--private"}, answer: "yes", created: []urMountRepoParams{{Dir: dir, Private: true}}, repoId: made},
		{name: "the person says no", answer: "n"},
		{name: "the directory's own repo", mounted: mounted, repoId: mounted},
		{name: "a repo by its id", arguments: []string{"--repo=" + named}, repoId: named},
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
		} else if len(mount.added) != 1 || mount.added[0].RepoId != c.repoId || mount.added[0].Dir != dir || !strings.Contains(output, "repo "+c.repoId+" is mounted for "+dir) {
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

// A daemon's network whose log stands only once a call has waited for it, as a device's does right after its sign-in.
type testUrStandingMount struct {
	urDaemonTarget
	waited  time.Duration
	refused error
}

func (self *testUrStandingMount) awaitStanding(ctx context.Context, timeout time.Duration) {
	self.waited = timeout
}

func (self *testUrStandingMount) evsClient() (*sidecar.EvsClient, error) {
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
	if poster, err := urConfirmedStatements(&testUrStandingMount{}); poster != nil || err != nil {
		t.Fatalf("a target with no acts: %t, %v", poster != nil, err)
	}
	if _, err := urConfirmedStatements(&urDaemonNetwork{}); err == nil {
		t.Fatal("a daemon that hosts no network answered a poster")
	}
}
