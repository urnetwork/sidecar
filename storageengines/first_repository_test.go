package storageengines

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A person alone on Community with one device, which holds the network's storage itself: it starts the network, and the
// first repository it makes is stored and reads back. Nothing is asked twice, and no gate is woken by hand: the store has
// to take what its own device filed a moment ago. The least the free plan owes a person, so every set of the core runs it.
func TestAFreeNetworkOfOneDeviceStoresItsFirstRepositoryAndReadsItBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	directory := t.TempDir()
	state, err := sidecar.NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance, err := net.StartInstance("only device", &sidecartest.TestInstanceArgs{
		Backend: state,
		Settings: func() *sidecar.SidecarSettings {
			settings := sidecar.DefaultSidecarSettings()
			sidecar.ApplyAppHostStorageSettings(settings.Storage)
			disk, err := sidecar.NewStorageOsFs(directory)
			if err != nil {
				t.Error(err)
			}
			settings.Connect.StorageFs = disk
			settings.Connect.StorageEngines = New(settings.Storage)
			return settings
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}

	// five times as fast as a person's clock, for the waits between a component's tries: a device put away for minutes is
	// another test's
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
	until := func(what string, is func() bool) {
		t.Helper()
		for !is() {
			select {
			case <-ctx.Done():
				t.Fatalf("waited until %s: %+v, %+v", what, running.StorageStatus(), running.ConfigFollower().Status())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}

	// the store opens a moment after the sign-in
	var replica *sidecar.MemberReplica
	until("the store is open", func() bool {
		replica, err = running.OpenFullPageMemberReplica(ctx)
		if err != nil && !errors.Is(err, sidecar.ErrStorageStoreUnreachable) {
			t.Fatal(err)
		}
		return err == nil
	})
	until("nobody has started the network", func() bool {
		_, open := running.NetworkStartStore()
		return open && running.NetworkStart() == sidecar.SidecarNetworkStartAbsent
	})
	noClient := func(context.Context) (*sidecar.SidecarAuthClientResult, error) {
		return nil, errors.New("a store's holder starts the network on the client it has")
	}
	if err := running.StartNetwork(ctx, sidecar.SidecarActConfirmed, noClient); err != nil {
		t.Fatalf("the network's start: %v", err)
	}
	if _, err := running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatalf("the network's start: %v (%+v, %+v)", err, running.ConfigFollower().Status(), running.StorageStatus())
	}

	var evs *sidecar.EvsClient
	until("the device has its file client", func() bool {
		evs = replica.Evs()
		return evs != nil
	})
	created, err := evs.CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatalf("the first repository: %v", err)
	}
	content := []byte("the first thing this person keeps")
	repo := evs.Repo(created.RepoId())
	if _, err := repo.Write(ctx, &sidecar.EvsWriteArgs{Path: "note.txt", Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatalf("the first file: %v", err)
	}
	read := &bytes.Buffer{}
	if _, err := repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: "note.txt", Fresh: true}, read); err != nil || !bytes.Equal(read.Bytes(), content) {
		t.Fatalf("the first file reads %q, %v", read.Bytes(), err)
	}
}
