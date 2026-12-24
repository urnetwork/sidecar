//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// One of a person's devices behind its own daemon, as ur and the desktop apps reach it.
type testUrGitDevice struct {
	t       *testing.T
	ctx     context.Context
	running *sidecar.Sidecar
	client  *sidecar.DaemonClient
}

// Starts device's daemon with the git methods ur daemon registers. The network's log is a fixture's, so what the device
// files goes through engines, a new repository's creation alone.
func newTestUrGitDevice(t *testing.T, world *testUrFollowWorld, engines *enginenet.Engines, running *sidecar.Sidecar) *testUrGitDevice {
	t.Helper()
	networkId, directory := world.networks[0].NetworkId(), shortTestDirectory(t)
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance: "test", StateDirectory: directory, SocketPath: filepath.Join(directory, "s"), Local: sidecar.DefaultSidecarSettings().LocalSettings,
		Version: sidecar.Version, Labels: &testUrGitLabels{networkId: networkId}, LabelRoot: "sidecartest.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(networkId, running); err != nil {
		t.Fatal(err)
	}
	target := &urDaemonNetwork{daemon: daemon}
	for _, method := range append(urGitMethods(target), urGitHostMethods(target)...) {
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
	restore, err := sidecar.SetHarnessVaultTestStatementPoster(running, func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		create, ok := body.(*protocol.RepoCreate)
		if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok {
			return errors.New("the fixture files a repository's creation alone")
		}
		create = proto.CloneOf(create)
		_, err := engines.PostStatement(ctx, running, kind, func(header *bridge.StatementHeader) proto.Message {
			create.Header = header
			return create
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
	client, err := sidecar.DialDaemon(world.ctx, filepath.Join(directory, "s"), &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return &testUrGitDevice{t: t, ctx: world.ctx, running: running, client: client}
}

// Asks for a repository of that name, as ur repo create does.
func (self *testUrGitDevice) create(name string) *sidecar.DaemonGitRepositoriesReply {
	self.t.Helper()
	reply := &sidecar.DaemonGitRepositoriesReply{}
	params := &sidecar.DaemonGitRepositoriesCreateParams{Network: testUrGitNetworkLabel, Name: name}
	if err := self.client.Call(self.ctx, sidecar.DaemonMethodGitRepositoriesCreate, params, true, reply); err != nil {
		self.t.Fatal(err)
	}
	return reply
}

// The repositories the device lists.
func (self *testUrGitDevice) list() []*sidecar.GitRepositoryView {
	self.t.Helper()
	reply := &sidecar.DaemonGitRepositoriesReply{}
	if err := self.client.Call(self.ctx, sidecar.DaemonMethodGitRepositoriesList, &sidecar.DaemonGitRepositoriesParams{Network: testUrGitNetworkLabel}, false, reply); err != nil {
		self.t.Fatal(err)
	}
	if reply.Refusal != nil {
		self.t.Fatalf("the list: %+v", reply.Refusal)
	}
	return reply.View.Repositories
}

// Runs the bundled git in dir, as ur git does: what it printed.
func (self *testUrGitDevice) git(dir string, args ...string) string {
	self.t.Helper()
	reply := &sidecar.DaemonGitRunResult{}
	if err := self.client.Call(self.ctx, sidecar.DaemonMethodGitRun, &sidecar.DaemonGitRunParams{Args: args, Dir: dir, Network: testUrGitNetworkLabel}, false, reply); err != nil {
		self.t.Fatal(err)
	}
	if reply.ExitCode != 0 {
		self.t.Fatalf("git %s: %d %s%s", strings.Join(args, " "), reply.ExitCode, reply.Stdout, reply.Stderr)
	}
	return reply.Stdout + reply.Stderr
}

// Writes a file, commits it and pushes it.
func (self *testUrGitDevice) publish(dir string, content string, message string) {
	self.t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte(content), 0o600); err != nil {
		self.t.Fatal(err)
	}
	self.git(dir, "add", "note.txt")
	self.git(dir, "commit", "-m", message)
	self.git(dir, "push", "origin", "main")
}

// The whole way a person goes: they make a repository on one device, clone it, commit and push, find it by its name on
// their second device and clone it there. A folder they start with ur git init is the same.
func TestDaemonPersonMakesARepositoryAndClonesItOnTheirOtherDevice(t *testing.T) {
	world, engines, pairs := newDaemonHostedReaderWorld(t, 1, false)
	first, second := newTestUrGitDevice(t, world, engines, pairs[0].writer), newTestUrGitDevice(t, world, engines, pairs[0].reader)
	// brings the second device to the first one's state, and the keys of repoIds with it
	follow := func(repoIds ...sidecar.Id) {
		t.Helper()
		config := second.running.ConfigFollower().Client()
		if err := config.CatchUp(world.ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := config.WaitFor(world.ctx, first.running.ConfigFollower().Client().Pin().GetVersion()); err != nil {
			t.Fatal(err)
		}
		for _, repoId := range repoIds {
			testDaemonGkmRepoReader(t, world, first.running, second.running, repoId)
		}
	}
	// the repo the person's git setup is in, which holds the names
	setupRepo := func() sidecar.Id {
		t.Helper()
		acl, err := first.running.ConfigFollower().VerifiedState().Acl()
		if err != nil {
			t.Fatal(err)
		}
		found := []sidecar.Id{}
		for _, repoId := range acl.RepoIds() {
			if acl.Repo(repoId).GetKind() == protocol.RepoKind_REPO_KIND_SECRET {
				found = append(found, repoId)
			}
		}
		if len(found) != 1 {
			t.Fatalf("%d secret repos", len(found))
		}
		return found[0]
	}

	made := first.create("Field notes")
	if made.Refusal != nil || made.Repository.Folder != "Field-notes" || made.Repository.Address == "" {
		t.Fatalf("%+v, %+v", made.Refusal, made.Repository)
	}
	if again := first.create("field notes"); again.Refusal == nil || again.Refusal.Code != sidecar.GitRepositoryCodeTaken || again.Repository.RepoId != made.Repository.RepoId {
		t.Fatalf("%+v, %+v", again.Refusal, again.Repository)
	}
	here := t.TempDir()
	first.git(here, "clone", made.Repository.Address, made.Repository.Folder)
	first.publish(filepath.Join(here, made.Repository.Folder), "Seen at the pond.\n", "Add the first note")

	follow(setupRepo(), made.Repository.RepoId)
	listed := second.list()
	if len(listed) != 1 || listed[0].Name != "Field notes" || listed[0].Access != "write" || listed[0].RepoId != made.Repository.RepoId {
		t.Fatalf("the second device lists %+v", listed)
	}
	there := t.TempDir()
	second.git(there, "clone", listed[0].Address, listed[0].Folder)
	work := filepath.Join(there, listed[0].Folder)
	if content, err := os.ReadFile(filepath.Join(work, "note.txt")); err != nil || string(content) != "Seen at the pond.\n" {
		t.Fatalf("the second device's clone holds %q, %v", content, err)
	}
	if log := second.git(work, "log", "--format=%s"); strings.TrimSpace(log) != "Add the first note" {
		t.Errorf("its history: %q", log)
	}
	second.publish(work, "Seen again.\n", "Add the second note")
	first.git(filepath.Join(here, made.Repository.Folder), "pull")
	if content, err := os.ReadFile(filepath.Join(here, made.Repository.Folder, "note.txt")); err != nil || string(content) != "Seen again.\n" {
		t.Errorf("the first device pulled %q, %v", content, err)
	}

	// a folder they began by themselves
	plans := filepath.Join(here, "plans")
	if err := os.Mkdir(plans, 0o700); err != nil {
		t.Fatal(err)
	}
	first.git(plans, "init", "ur://"+testUrGitNetworkLabel)
	first.publish(plans, "Plant the oak.\n", "Add the plan")
	if names := first.list(); len(names) != 2 || names[1].Name != "plans" {
		t.Errorf("the first device lists %+v", names)
	}
}
