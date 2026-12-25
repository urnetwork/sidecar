//go:build !ios_extension && !sidecar_http && !js

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/storageengines"
)

// A person alone on Community signs their one device out (owner decision 1187), over the shipped engines and a real
// disk: the plain sign-out is refused and changes nothing, an agent's yes is none, and the person's yes to the loss
// ends the network's own log with the device's sign-out and takes the store, its keys and its record. A start after it
// has no network.
func TestSigningOutTheOnlyDeviceDeletesItsStoreOnlyWhenTold(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	directory := filepath.Join(t.TempDir(), "state")
	backend, err := sidecar.NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := net.StartInstance("only device", &sidecartest.TestInstanceArgs{
		Backend: backend,
		Settings: func() *sidecar.SidecarSettings {
			settings := sidecar.DefaultSidecarSettings()
			settings.Connect.StorageEngines = storageengines.New(nil)
			return settings
		},
		Start: func(running *sidecar.Sidecar) error {
			startUrConfigFollower(running, sidecar.NewNoopLogger())
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)

	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	// five times as fast as a person's clock, for the waits between a component's tries. The store's limits run on it too,
	// so at fifty times the ten seconds that one disk request may take were a fifth of one
	timeCtx, stopTime := context.WithCancel(ctx)
	timeDone := make(chan struct{})
	go func() {
		defer close(timeDone)
		for timeCtx.Err() == nil {
			net.Clock().Advance(100 * time.Millisecond)
			select {
			case <-timeCtx.Done():
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	defer func() {
		stopTime()
		<-timeDone
	}()
	if _, err := running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatalf("the network's own log: %v (%+v, %+v)", err, running.ConfigFollower().Status(), running.StorageStatus())
	}
	// ur's own file client: a member's copy would follow the network a second time, beside the daemon's follower
	clients, err := urNetworkClientsOf(running)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := clients.evsClient()
	if err != nil {
		t.Fatal(err)
	}
	// the person's own yes, which a repository takes: ur repo create over the daemon's socket
	var repoId sidecar.Id
	daemon := startTestUrMethodsDaemon(t, shortTestDirectory(t), &testUrDaemonTarget{},
		&sidecar.DaemonMethod{Name: sidecar.DaemonMethodGitRepositoriesCreate, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			created, err := evs.CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Confirmed: call.Confirmed})
			if err != nil {
				return nil, err
			}
			repoId = created.RepoId()
			return &sidecar.DaemonGitRepositoriesReply{Repository: &sidecar.GitRepositoryView{RepoId: repoId, Name: "notes"}}, nil
		}})
	ur, _, stderr := newTestUrCli(daemon.socketPath)
	if code := ur.main(ctx, []string{"ur", "repo", "create", "notes"}); code != urExitOk {
		t.Fatalf("the first repository: exit %d: %s", code, stderr)
	}
	content := []byte("the only copy")
	repo := evs.Repo(repoId)
	if _, err := repo.Write(ctx, &sidecar.EvsWriteArgs{Path: "note.txt", Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}

	store := filepath.Join(directory, "store", networkId.String())
	keys := filepath.Join(directory, "net", networkId.String())
	assertStands := func(want bool) {
		t.Helper()
		for _, path := range []string{store, keys} {
			if _, err := os.Stat(path); (err == nil) != want {
				t.Fatalf("%s there %t, want %t: %v", path, err == nil, want, err)
			}
		}
	}
	assertStands(true)
	held, err := running.LogoutStorage(ctx)
	if err != nil || held.State != sidecar.SidecarLogoutStorageOwn || held.FolderCount == 0 || held.StoreByteCount <= 0 {
		t.Fatalf("what a sign-out would lose: %+v, %v", held, err)
	}
	if err := running.Logout(ctx); !errors.Is(err, sidecar.ErrSidecarLogoutStorageOwn) {
		t.Fatalf("a plain sign-out: %v", err)
	}
	if err := running.LogoutWith(ctx, &sidecar.SidecarLogoutArgs{DeleteStorage: true, Origin: sidecar.SidecarActConfirmed, HarnessAncestor: true}); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("an agent's yes: %v", err)
	}
	assertStands(true)
	read := &bytes.Buffer{}
	if _, err := repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: "note.txt", Fresh: true}, read); err != nil || !bytes.Equal(read.Bytes(), content) {
		t.Fatalf("after the refusals the file reads %q, %v", read.Bytes(), err)
	}

	if err := running.LogoutWith(ctx, &sidecar.SidecarLogoutArgs{DeleteStorage: true, Origin: sidecar.SidecarActConfirmed}); err != nil {
		t.Fatal(err)
	}
	assertStands(false)
	if running.Identity() != nil {
		t.Fatal("the device is still in the network")
	}
	if err := instance.Restart(); err != nil {
		t.Fatal(err)
	}
	if instance.Sidecar(networkId) != nil {
		t.Fatal("the next start is in the network again")
	}
	assertStands(false)
}
