//go:build unix && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// evs as it is without a network.
type testEvsAway struct{}

func (testEvsAway) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network")
}

// A client as it is after a restart: it has what an earlier one left in store, and nothing that was in memory.
func testRestartedEvs(t *testing.T, world *evsTestWorld, store SidecarStore) *EvsClient {
	t.Helper()
	test := newEvsTestClient(t, world, store)
	test.client.args.Gkm = world.gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: world.signer.sidecarId, ClientId: evsTestId("world client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	test.client.pins = NewEvsPinStore(store, test.client.settings)
	return test.client
}

// Takes the network away from a client, and gives it back.
func testAwayEvs(client *EvsClient) (back func()) {
	held := client.http.transport
	client.http.transport = testEvsAway{}
	return func() { client.http.transport = held }
}

// A clone pinned a repository's head before anything had read it. evs sends a later read no statement of a head that is pinned
// already, so the repository's mode stayed unknown until its next push, and git was refused in the only Git repository that
// the person has. Whichever call pins the head, the first read after it knows the mode, and a branch still says nothing of main.
func TestTheModeIsKnownWhicheverCallPinnedTheHead(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []protocol.EvsRefMode{protocol.EvsRefMode_EVS_REF_GIT, protocol.EvsRefMode_EVS_REF_FILE} {
		world := newEvsTestWorld(t)
		world.mode = mode
		reader := world.reader(t, world.signer.sidecarId)
		repoIds := []Id{world.repoId}
		for version := 1; version <= 2; version += 1 {
			world.push(&evsTestChange{path: "example.txt", content: []byte{byte('0' + version)}})
			if err := evsTestWalkRaise(ctx, reader.client, world.repoId, world.refId); err != nil {
				t.Fatal(err)
			}
			if modes := reader.client.HeldMainRefModes(repoIds); version == 1 && len(modes) != 0 {
				t.Errorf("%s: a walk alone, which knows no name of a ref, gives %v", mode, modes)
			}
			if _, _, err := evsTestRead(t, reader, world, "example.txt"); err != nil {
				t.Fatal(err)
			}
			if modes := reader.client.HeldMainRefModes(repoIds); modes[world.repoId] != mode {
				t.Errorf("%s: version %d, pinned by a walk and then read, gives %v", mode, version, modes)
			}
		}
	}
	world := newEvsTestWorld(t)
	branch := world.otherRef([]byte("other"))
	branch.push(&evsTestChange{path: "example.txt", content: []byte("branch")})
	reader := world.reader(t, world.signer.sidecarId)
	if err := evsTestWalkRaise(ctx, reader.client, world.repoId, branch.refId); err != nil {
		t.Fatal(err)
	}
	if modes := reader.client.HeldMainRefModes([]Id{world.repoId}); len(modes) != 0 {
		t.Errorf("a branch alone gives %v", modes)
	}
}

// After each start of the daemon a Git repository's mode was unknown until its next push, since only its pin was on the disk.
// It is there with the pin now, whoever wrote the head, and a start knows it before any read and without a network.
func TestTheModeOutlivesARestart(t *testing.T) {
	ctx := context.Background()
	const git, file = protocol.EvsRefMode_EVS_REF_GIT, protocol.EvsRefMode_EVS_REF_FILE
	for _, one := range []struct {
		name string
		mode protocol.EvsRefMode
		// What the client did before the restart, whose pushes of others are made already.
		before func(client *EvsClient, world *evsTestWorld) error
	}{
		{name: "somebody else's push, read", mode: git, before: func(client *EvsClient, world *evsTestWorld) error {
			_, err := client.Repo(world.repoId).List(ctx, &EvsReadArgs{})
			return err
		}},
		{name: "files, read", mode: file, before: func(client *EvsClient, world *evsTestWorld) error {
			_, err := client.Repo(world.repoId).List(ctx, &EvsReadArgs{})
			return err
		}},
		{name: "a clone, then a read", mode: git, before: func(client *EvsClient, world *evsTestWorld) error {
			if err := evsTestWalkRaise(ctx, client, world.repoId, world.refId); err != nil {
				return err
			}
			_, err := client.Repo(world.repoId).List(ctx, &EvsReadArgs{})
			return err
		}},
		{name: "a clone, then a question", mode: git, before: func(client *EvsClient, world *evsTestWorld) error {
			if err := evsTestWalkRaise(ctx, client, world.repoId, world.refId); err != nil {
				return err
			}
			_, err := client.MainRefMode(ctx, world.repoId)
			return err
		}},
		{name: "a clone of main by its name, and nothing more", mode: git, before: func(client *EvsClient, world *evsTestWorld) error {
			refId, err := client.Repo(world.repoId).resolveRefId(ctx, EvsMainRefName, nil)
			if err != nil {
				return err
			}
			return evsTestWalkRaise(ctx, client, world.repoId, refId)
		}},
	} {
		world, store := newEvsTestWorld(t), newEvsTestStore(t)
		world.mode = one.mode
		world.push(&evsTestChange{path: "a.txt", content: []byte("one")})
		world.push(&evsTestChange{path: "a.txt", content: []byte("two")})
		if err := one.before(testRestartedEvs(t, world, store), world); err != nil {
			t.Fatalf("%s: %v", one.name, err)
		}
		client := testRestartedEvs(t, world, store)
		testAwayEvs(client)
		if modes := client.HeldMainRefModes([]Id{world.repoId}); modes[world.repoId] != one.mode {
			t.Errorf("%s: a start without a network holds %v", one.name, modes)
		}
		if mode, err := client.MainRefMode(ctx, world.repoId); err != nil || mode != one.mode {
			t.Errorf("%s: a start without a network answers %s, %v", one.name, mode, err)
		}
	}
	// a push of its own: the pin is behind the head then, and the question reads it
	writer := newEvsTestWriter(t)
	for _, content := range []string{"one", "two"} {
		if _, err := writer.write(t, "a.txt", []byte(content)); err != nil {
			t.Fatal(err)
		}
		if mode, err := writer.test.client.MainRefMode(ctx, writer.world.repoId); err != nil || mode != file {
			t.Errorf("after its own push: %s, %v", mode, err)
		}
	}
}

// A pin from before has no mode beside it. It is asked for once, by the one statement at the pin where that proves itself, and
// from then on it is there. Without a network it is an error, never a repository of files.
func TestAPinWithoutAModeIsAskedForItOnce(t *testing.T) {
	ctx := context.Background()
	for _, one := range []struct {
		name string
		mode protocol.EvsRefMode
		// The last push is written on an older base, so its statement alone doesn't give the pin's chain.
		isBehind bool
		pages    int
	}{
		{name: "git", mode: protocol.EvsRefMode_EVS_REF_GIT, pages: 1},
		{name: "files", mode: protocol.EvsRefMode_EVS_REF_FILE, pages: 1},
		{name: "files, on an older base", mode: protocol.EvsRefMode_EVS_REF_FILE, isBehind: true, pages: 2},
	} {
		world, store := newEvsTestWorld(t), newEvsTestStore(t)
		world.mode = one.mode
		world.push(&evsTestChange{path: "a.txt", content: []byte("one")})
		world.push(&evsTestChange{path: "b.txt", content: []byte("two")})
		if one.isBehind {
			world.nextBaseVersion = 1
		}
		world.push(&evsTestChange{path: "c.txt", content: []byte("three")})
		version, chain := world.head()
		if err := NewEvsPinStore(store, DefaultEvsSettings()).Raise(&EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}); err != nil {
			t.Fatal(err)
		}
		client := testRestartedEvs(t, world, store)
		back := testAwayEvs(client)
		if modes := client.HeldMainRefModes([]Id{world.repoId}); len(modes) != 0 {
			t.Errorf("%s: a pin without a mode gives %v", one.name, modes)
		}
		if mode, err := client.MainRefMode(ctx, world.repoId); !harnessStoreAway(err) || mode != protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED {
			t.Errorf("%s: without a network %s, %v", one.name, mode, err)
		}
		back()
		for range 2 {
			if mode, err := client.MainRefMode(ctx, world.repoId); err != nil || mode != one.mode {
				t.Errorf("%s: asked, %s, %v", one.name, mode, err)
			}
		}
		if world.logPageCount != one.pages {
			t.Errorf("%s: asked by %d pages of the history, not %d", one.name, world.logPageCount, one.pages)
		}
		client = testRestartedEvs(t, world, store)
		testAwayEvs(client)
		if modes := client.HeldMainRefModes([]Id{world.repoId}); modes[world.repoId] != one.mode {
			t.Errorf("%s: the next start holds %v", one.name, modes)
		}
	}
	// one without a commit has none
	world := newEvsTestWorld(t)
	if mode, err := testRestartedEvs(t, world, newEvsTestStore(t)).MainRefMode(ctx, world.repoId); err != nil || mode != protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED {
		t.Errorf("a repository without a commit: %s, %v", mode, err)
	}
}

// The network of the Harness over a client of evs, as the daemon's is.
type testModeNetwork struct {
	*harnessEvsRepoNetwork
	client *EvsClient
}

func (self *testModeNetwork) EvsRepoRemotes(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
	remotes := map[Id]EvsRepoRemote{}
	for repoId := range kinds {
		remotes[repoId] = EvsRepoRemote{RefMode: evsRefModeName(self.client.HeldMainRefModes([]Id{repoId})[repoId])}
	}
	return remotes
}

func (self *testModeNetwork) repoMode(ctx context.Context, repoId Id) (string, error) {
	mode, err := self.client.MainRefMode(ctx, repoId)
	return evsRefModeName(mode), err
}

// A script's change right after a start went to evs as a file's version, of a repository that git writes as well, since nobody
// knew its mode. evs refused it, and the script was sent for a copy of files. The mode is asked for first, and while it can't
// be known nothing is changed and the script is told why.
func TestAChangeWaitsForTheModeOfItsRepository(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []protocol.EvsRefMode{protocol.EvsRefMode_EVS_REF_GIT, protocol.EvsRefMode_EVS_REF_FILE} {
		writer := newEvsTestWriter(t)
		world, client := writer.world, writer.test.client
		world.mode = mode
		writer.server.know("a.txt")
		world.push(&evsTestChange{path: "", children: []string{"a.txt"}}, &evsTestChange{path: "a.txt", content: []byte("one\n")})
		version, chain := world.head()
		if err := client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}); err != nil {
			t.Fatal(err)
		}
		files := newTestScriptFiles(world.repoId, writer.repo)
		files.network, files.copies = &testModeNetwork{harnessEvsRepoNetwork: files.network.(*harnessEvsRepoNetwork), client: client}, t.TempDir()
		read, err := files.read(ctx, &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: world.repoId, Path: "a.txt"}})
		if err != nil || read.Version == nil {
			t.Fatalf("%s: %+v, %v", mode, read, err)
		}
		change := &ScriptSaveParams{RepoId: world.repoId, Changes: []*ScriptChange{{Path: "a.txt", BaseVersion: read.Version.Version, BasePushId: read.Version.PushId, Content: []byte("two\n")}}}
		back := testAwayEvs(client)
		saved, err := files.save(ctx, change)
		if err != nil || saved.Refusal == nil || saved.Refusal.Kind != ScriptDenied || saved.Refusal.Text != errHarnessModeUnknown.Error() {
			t.Errorf("%s, without a network: %+v, %v", mode, saved, err)
		}
		if way, err := files.copy(ctx, &ScriptCopyParams{RepoId: world.repoId}); err != nil || way.Refusal == nil || way.Refusal.Text != errHarnessModeUnknown.Error() {
			t.Errorf("%s, git without a network: %+v, %v", mode, way, err)
		}
		if left, err := os.ReadDir(files.copies); err != nil || len(left) != 0 {
			t.Errorf("%s, without a network: %v was made, %v", mode, left, err)
		}
		back()
		saved, err = files.save(ctx, change)
		if isGit := mode == protocol.EvsRefMode_EVS_REF_GIT; err != nil || isGit != (saved.Refusal != nil && saved.Refusal.Kind == ScriptUncopied) || isGit == (len(saved.Versions) == 1) {
			t.Errorf("%s: %+v, %v", mode, saved, err)
		}
		if way, err := files.copy(ctx, &ScriptCopyParams{RepoId: world.repoId}); err != nil || way.Refusal != nil || way.Clone == way.History || way.Clone != (mode == protocol.EvsRefMode_EVS_REF_GIT) {
			t.Errorf("%s, git: %+v, %v", mode, way, err)
		}
	}
}
