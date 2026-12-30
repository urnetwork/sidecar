//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// WASM-17 (CO-200, CO-201; DESIGN-COMPUTE.md §58.5, §58.6): a run's own sidecar, asked past every check of the bridge,
// reads the storage space that its file was let into and no other: not another space of the person's, their mail, their
// vault, the network's config or a Team's directory, whose key it can't get either. In its own space, whose key it holds
// (owner decision 1306), its storage client holds it to the folder that the person allowed.
func TestDaemonGoAppIsApartByItsKeysInTheNetwork(t *testing.T) {
	testGoAppIsApartByItsKeys(t, newTestGoAppHostedWorld)
}

// The same where the network's storage and log are on the very device that runs it, which let the device itself do all.
func TestDaemonGoAppIsApartByItsKeysInItsDevicesStorage(t *testing.T) {
	testGoAppIsApartByItsKeys(t, newTestGoAppIslandWorld)
}

func testGoAppIsApartByItsKeys(t *testing.T, newWorld func(t *testing.T) *testGoAppJoinWorld) {
	const path, text = "apart.txt", "not for a Go app"
	world := newWorld(t)
	world.buildAndRun(buildTestGoAppFile(t, strings.ReplaceAll(testGoAppJoinProgram, "WORD", "said")))
	world.answer("notes", sidecar.GoAppAccessReadWrite)
	world.awaitLog("watching", 1)
	world.answered("hello", "said hello")

	// the answer's error, whatever it is
	try := func(what string, act func() error) error {
		t.Helper()
		var err error
		world.during(what, func() error {
			err = act()
			return nil
		})
		return err
	}
	state := world.running.ConfigFollower().Client().VerifiedState()
	memberId, err := sidecar.IdFromBytes(state.SidecarRow(world.running.Identity().SidecarId).GetMemberId())
	if err != nil {
		t.Fatal(err)
	}
	configId, err := sidecar.IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	repoIds := map[string]sidecar.Id{"the network's config": configId}
	creates := map[string]*sidecar.EvsCreateRepoArgs{
		"another space of the person's": {Kind: protocol.RepoKind_REPO_KIND_GENERAL},
		"their mail":                    {Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: &memberId},
		"a Team's directory":            {Kind: protocol.RepoKind_REPO_KIND_DIRECTORY},
		"the network's config":          {Kind: protocol.RepoKind_REPO_KIND_CONFIG, ResumeRepoId: &configId},
	}
	if world.running.StorageStatus().HolderThis {
		// a Team's storage is ours, so a log that a device of the network holds takes no directory
		// (ConfigSequencer.appendStatement)
		delete(creates, "a Team's directory")
	}
	for what, args := range creates {
		world.during("making "+what, func() error {
			// each is the person's own act, as a command that they confirmed
			args.Confirmed, args.FileStatement = true, world.running.ConfirmedStatements(nil)
			created, err := world.evs.CreateRepo(world.ctx, args)
			if err == nil {
				repoIds[what] = created.RepoId()
			}
			return err
		})
	}
	acl, err := world.running.ConfigFollower().Client().VerifiedState().Acl()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range acl.Rows().GetRepos() {
		if row.GetKind() == protocol.RepoKind_REPO_KIND_VAULT {
			if repoIds["their vault"], err = sidecar.IdFromBytes(row.GetRepoId()); err != nil {
				t.Fatal(err)
			}
		}
	}
	// and the vault, which the network has from its start
	if len(repoIds) != len(creates)+1 {
		t.Fatalf("the network has %v", repoIds)
	}
	beside := testGoAppJoinName + "/other/" + path
	for what, repoId := range repoIds {
		world.during("the person's file in "+what, func() error { return testGoAppPersonWrites(world, repoId, path, text) })
	}
	world.during("the person's file beside the folder", func() error { return testGoAppPersonWrites(world, world.repoId, beside, text) })

	apps, err := world.running.GoApps()
	if err != nil {
		t.Fatal(err)
	}
	var run *sidecar.GoAppTestSidecar
	world.during("the run's sidecar", func() (err error) {
		run, err = sidecar.GoAppTestSidecarOf(world.ctx, apps, world.key)
		return err
	})
	// what goes, so that each refusal below is one
	read := func() {
		t.Helper()
		in := testGoAppJoinName + "/notes/in"
		for what, act := range map[string]func(ctx context.Context, repoId sidecar.Id, path string) (string, error){"its client": run.Read, "its client held to the folder": run.ReadHeld} {
			var content string
			if err := try("its own note", func() (err error) {
				content, err = act(world.ctx, world.repoId, in)
				return err
			}); err != nil || content != "hello" {
				t.Errorf("%s reads its own note as %q, %v", what, content, err)
			}
		}
		if err := try("its own key", func() error { return run.OpenKey(world.ctx, world.repoId) }); err != nil {
			t.Errorf("it can't open the key of its own space: %v", err)
		}
		if holds, err := run.HoldsKey(world.repoId); err != nil || !holds {
			t.Errorf("the log has nobody give it the key of its own space: %v", err)
		}
	}
	read()

	for what, repoId := range repoIds {
		var content string
		if err := try("reading "+what, func() (err error) {
			content, err = run.Read(world.ctx, repoId, path)
			return err
		}); err == nil || content != "" {
			t.Errorf("it reads %s: %q, %v", what, content, err)
		} else {
			t.Logf("reading %s: %v", what, err)
		}
		if err := try("listing "+what, func() error { return run.List(world.ctx, repoId) }); err == nil {
			t.Errorf("it lists %s", what)
		}
		if err := try("the key of "+what, func() error { return run.OpenKey(world.ctx, repoId) }); err == nil {
			t.Errorf("it opens the key of %s", what)
		} else {
			t.Logf("the key of %s: %v", what, err)
		}
		if holds, err := run.HoldsKey(repoId); err != nil || holds {
			t.Errorf("the log has devices give it the key of %s: %v, %v", what, holds, err)
		}
	}

	// in its own space
	outside := func(err error) bool {
		refusal := &sidecar.GoAppError{}
		return errors.As(err, &refusal) && refusal.Code == sidecar.GoAppCodeRefused
	}
	var content string
	if err := try("the file beside the folder", func() (err error) {
		content, err = run.ReadHeld(world.ctx, world.repoId, beside)
		return err
	}); !outside(err) || content != "" {
		t.Errorf("it reads beside its folder: %q, %v", content, err)
	}
	if err := try("a write beside the folder", func() error { return run.WriteHeld(world.ctx, world.repoId, beside, "changed") }); !outside(err) {
		t.Errorf("it writes beside its folder: %v", err)
	}
	held := &strings.Builder{}
	world.during("the person's file as it was", func() error {
		_, err := world.evs.Repo(world.repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: beside, Fresh: true}, held)
		return err
	})
	if held.String() != text {
		t.Errorf("the file beside the folder is %q", held.String())
	}
	// nothing of this ended the run or what it may do
	read()
}

// Has the person's device write a file, and read it back.
func testGoAppPersonWrites(world *testGoAppJoinWorld, repoId sidecar.Id, path string, text string) error {
	if _, err := world.evs.Repo(repoId).Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Content: strings.NewReader(text), Size: int64(len(text))}); err != nil {
		return err
	}
	held := &strings.Builder{}
	if _, err := world.evs.Repo(repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, held); err != nil {
		return err
	}
	if held.String() != text {
		return errors.New("the person reads " + held.String())
	}
	return nil
}
