//go:build !js

package storageengines

import (
	"bytes"
	"context"
	"errors"
	"strings"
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
	world := newTestFreeNetwork(t, 0)
	world.writeFirstFile("the first thing this person keeps")
	world.requireFirstFile("the first thing this person keeps")
}

// The same person with a phone alone, whose app holds the storage and runs only while it is in front: the first repository
// is stored there. Put away, the app stops; back in front it reads what it stored and takes a second file.
func TestAFreeNetworkOnAPhoneAloneStoresItsFirstRepositoryAndGoesOnAfterAPause(t *testing.T) {
	world := newTestFreeNetworkOn(t, 0, sidecar.SidecarForegroundSettings{ForegroundOnly: true, PauseGrace: time.Second})
	world.writeFirstFile("the first thing this phone keeps")
	world.requireFirstFile("the first thing this phone keeps")

	world.until("the app runs in front", func() bool { return world.running.Status().State == sidecar.SidecarStateOnline })
	world.running.SetForeground(false)
	world.until("the app stopped", func() bool { return world.running.Status().State == sidecar.SidecarStateOffline })
	world.running.SetForeground(true)
	world.until("the app runs again", func() bool { return world.running.Status().State == sidecar.SidecarStateOnline })
	world.until("the device has its file client again", func() bool {
		world.evs = world.replica.Evs()
		return world.evs != nil
	})
	world.repo = world.evs.Repo(world.repo.RepoId())
	world.requireFirstFile("the first thing this phone keeps")
	text := "written after the pause"
	if _, err := world.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: "later.txt", Content: strings.NewReader(text), Size: int64(len(text))}); err != nil {
		t.Fatalf("a file after the pause: %v", err)
	}
}

// A free network of one device, which holds its storage, started and with its file client open.
type testFreeNetwork struct {
	t         *testing.T
	ctx       context.Context
	net       *sidecartest.Net
	networkId sidecar.Id
	running   *sidecar.Sidecar
	replica   *sidecar.MemberReplica
	evs       *sidecar.EvsClient
	repo      *sidecar.EvsRepo
}

// Waits until is says so, or fails with what the device says of its storage and its log.
func (self *testFreeNetwork) until(what string, is func() bool) {
	self.t.Helper()
	for !is() {
		select {
		case <-self.ctx.Done():
			self.t.Fatalf("waited until %s: %+v, %+v", what, self.running.StorageStatus(), self.running.ConfigFollower().Status())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Makes the first repository and writes its one file.
func (self *testFreeNetwork) writeFirstFile(text string) {
	self.t.Helper()
	created, err := self.evs.CreateRepo(self.ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		self.t.Fatalf("the first repository: %v", err)
	}
	self.repo = self.evs.Repo(created.RepoId())
	if _, err := self.repo.Write(self.ctx, &sidecar.EvsWriteArgs{Path: "note.txt", Content: strings.NewReader(text), Size: int64(len(text))}); err != nil {
		self.t.Fatalf("the first file: %v", err)
	}
}

// Reads the first file from the store, past any copy the device keeps.
func (self *testFreeNetwork) requireFirstFile(text string) {
	self.t.Helper()
	read := &bytes.Buffer{}
	if _, err := self.repo.ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: "note.txt", Fresh: true}, read); err != nil || read.String() != text {
		self.t.Fatalf("the first file reads %q, %v", read.String(), err)
	}
}

// The network, its device asking for its plan each planRefresh, the default for 0.
func newTestFreeNetwork(t *testing.T, planRefresh time.Duration) *testFreeNetwork {
	t.Helper()
	return newTestFreeNetworkOn(t, planRefresh, sidecar.SidecarForegroundSettings{})
}

// The same on a host whose app runs by foreground's rule.
func newTestFreeNetworkOn(t *testing.T, planRefresh time.Duration, foreground sidecar.SidecarForegroundSettings) *testFreeNetwork {
	t.Helper()
	directory := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	state, err := sidecar.NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance, err := net.StartInstance("only device", &sidecartest.TestInstanceArgs{
		Backend: state, Foreground: foreground,
		Settings: func() *sidecar.SidecarSettings {
			settings := sidecar.DefaultSidecarSettings()
			sidecar.ApplyAppHostStorageSettings(settings.Storage)
			if 0 < planRefresh {
				settings.Storage.Device.LimitsRefreshInterval = planRefresh
			}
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
	// five times as fast as a person's clock, for the waits between a component's tries: a device put away for minutes is
	// another test's. It goes on after the test's own context until the device closed, whose store deletes first what falls
	// due within 70 s of its clock (DESIGN.md 11.13, the purge's row)
	timeCtx, stopTime := context.WithCancel(context.WithoutCancel(ctx))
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
	t.Cleanup(func() {
		stopTime()
		<-timeDone
	})
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	world := &testFreeNetwork{t: t, ctx: ctx, net: net, networkId: networkId, running: running}

	// the store opens a moment after the sign-in
	var replica *sidecar.MemberReplica
	world.until("the store is open", func() bool {
		replica, err = running.OpenFullPageMemberReplica(ctx)
		if err != nil && !errors.Is(err, sidecar.ErrStorageStoreUnreachable) {
			t.Fatal(err)
		}
		return err == nil
	})
	world.until("nobody has started the network", func() bool {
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

	world.replica = replica
	world.until("the device has its file client", func() bool {
		world.evs = replica.Evs()
		return world.evs != nil
	})
	return world
}
