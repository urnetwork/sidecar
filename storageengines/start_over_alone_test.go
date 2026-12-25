//go:build !js

package storageengines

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
)

// The network's start by its only device, once it says that nobody started one.
func (self *testIsland) startNetwork() {
	self.t.Helper()
	self.until("nobody started the network", func() bool {
		_, open := self.running.NetworkStartStore()
		return open && self.running.NetworkStart() == sidecar.SidecarNetworkStartAbsent
	})
	noClient := func(context.Context) (*sidecar.SidecarAuthClientResult, error) {
		return nil, errors.New("a store's holder starts the network on the client it has")
	}
	if err := self.running.StartNetwork(self.ctx, sidecar.SidecarActConfirmed, noClient); err != nil {
		self.t.Fatalf("the network's start: %v", err)
	}
	if _, err := self.running.ConfigFollower().WaitStanding(self.ctx); err != nil {
		self.t.Fatalf("the network's start: %v (%+v)", err, self.running.ConfigFollower().Status())
	}
}

// A new folder with one note.
func (self *testIsland) writeNote(content string) sidecar.Id {
	self.t.Helper()
	created, err := self.evs().CreateRepo(self.ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		self.t.Fatal(err)
	}
	args := &sidecar.EvsWriteArgs{Path: "note.txt", Content: bytes.NewReader([]byte(content)), Size: int64(len(content))}
	if _, err := self.evs().Repo(created.RepoId()).Write(self.ctx, args); err != nil {
		self.t.Fatal(err)
	}
	return created.RepoId()
}

func (self *testIsland) requireNote(when string, repoId sidecar.Id, content string) {
	self.t.Helper()
	var held bytes.Buffer
	if _, err := self.evs().Repo(repoId).ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: "note.txt", Fresh: true}, &held); err != nil || held.String() != content {
		self.t.Fatalf("%s the note reads %q, %v", when, held.String(), err)
	}
}

// A person's only device lost its keys and starts over (owner decision 1245). The new device starts the network in a storage
// of its own and says so, and files are written and read there, over a restart too. The old device's storage stays beside it
// with what is in it, until the person deletes it, which takes nothing of the new one.
func TestADeviceAloneThatStartsOverHasAStorageOfItsOwn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId, ownerId := sidecar.NewId(), sidecar.NewId()
	api.SetPersonalOwner(networkId, ownerId)
	defer passTestTime(ctx, net)()

	phone := newTestIslandOn(t, ctx, net, networkId, "phone", nil)
	phone.startNetwork()
	phone.requireNote("before the loss", phone.writeNote("the old device's"), "the old device's")
	oldId := phone.running.Identity().SidecarId
	if err := phone.instance.RestartWithoutKeys(); err != nil {
		t.Fatal(err)
	}
	running := phone.instance.Sidecar(networkId)
	signIn := sidecar.SidecarSignIn{MemberId: ownerId, ClientId: sidecar.NewId()}
	if _, err := running.StartOverAsNewDevice(ctx, signIn, sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatalf("the start over: %v", err)
	}
	if err := running.Enroll(ctx, &sidecar.SidecarEnrollCredential{AuthKey: api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})}); err != nil {
		t.Fatalf("the new device signs in: %v", err)
	}
	if err := sidecartest.AwaitSidecarState(ctx, running, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	phone.open()
	newId := running.Identity().SidecarId
	if newId == oldId {
		t.Fatal("the old device came back by itself")
	}
	phone.startNetwork()
	if start := running.StorageStart(); start != sidecar.SidecarStorageStartOwn {
		t.Errorf("the page says of the new device's storage: %q", start)
	}
	repoId := phone.writeNote("the new device's")

	old := filepath.Join(phone.directory, "store", networkId.String())
	for _, when := range []string{"after the start over", "after a restart"} {
		phone.requireNote(when, repoId, "the new device's")
		kept := phone.running.KeptStorage()
		if len(kept) != 1 || kept[0].OldSidecarId != oldId || kept[0].Reason != sidecar.SidecarKeptStorageStartOver || kept[0].ByteCount <= 0 {
			t.Fatalf("%s the page lists %+v", when, kept)
		}
		contents, err := phone.running.KeptStorageContents(ctx, kept[0].Key)
		if err != nil || contents.State != sidecar.SidecarLogoutStorageOwn || contents.FolderCount == 0 {
			t.Fatalf("%s the old storage has %+v, %v", when, contents, err)
		}
		if when == "after a restart" {
			break
		}
		if err := phone.instance.Restart(); err != nil {
			t.Fatal(err)
		}
		phone.open()
	}
	if identity := phone.running.Identity(); identity == nil || identity.SidecarId != newId {
		t.Fatalf("after a restart the device is %+v", identity)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("the old storage before its delete: %v", err)
	}
	if err := phone.running.DeleteKeptStorageByKey(ctx, phone.running.KeptStorage()[0].Key, sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatalf("the old storage's delete: %v", err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old storage stands: %v", err)
	}
	if kept := phone.running.KeptStorage(); len(kept) != 0 {
		t.Errorf("the page still lists %+v", kept)
	}
	phone.requireNote("after the delete", repoId, "the new device's")
}
