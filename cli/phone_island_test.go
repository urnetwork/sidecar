//go:build !ios_extension && !sidecar_http && !js

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/storageengines"
)

// A phone on Community, alone in its network: its settings are an app host's, its store the shipped engines over a
// folder of its own, and evs and gkm of the hosted service are not there at all.
type testPhoneIsland struct {
	t         *testing.T
	ctx       context.Context
	net       *sidecartest.Net
	api       *sidecartest.FakeApi
	networkId sidecar.Id
	directory string
	instance  *sidecartest.TestInstance
	// what a test changes in the app's settings
	change []func(settings *sidecar.SidecarSettings)
}

func newTestPhoneIsland(t *testing.T, start func(running *sidecar.Sidecar) error, change ...func(settings *sidecar.SidecarSettings)) *testPhoneIsland {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	phone := &testPhoneIsland{t: t, ctx: ctx, net: net, api: api, networkId: sidecar.NewId(), directory: t.TempDir(), change: change}
	api.SetPersonalOwner(phone.networkId, sidecar.NewId())
	phone.instance, err = net.StartInstance("phone", &sidecartest.TestInstanceArgs{
		Foreground: sidecar.SidecarForegroundSettings{ForegroundOnly: true},
		Settings:   phone.settings,
		Start:      start,
	})
	if err != nil {
		t.Fatal(err)
	}
	// a phone's own store lets the purges that fall due soon end before it closes, for a time of its clock (§11.7), so a
	// clock that stands still would hold the close for good
	t.Cleanup(func() {
		defer passTestTime(context.Background(), net)()
		phone.instance.Close()
	})
	return phone
}

func (self *testPhoneIsland) settings() *sidecar.SidecarSettings {
	settings := sidecar.DefaultSidecarSettings()
	sidecar.ApplyAppHostStorageSettings(settings.Storage)
	disk, err := sidecar.NewStorageOsFs(self.directory)
	if err != nil {
		self.t.Error(err)
	}
	settings.Connect.StorageFs = disk
	settings.Connect.StorageEngines = storageengines.New(settings.Storage)
	for _, change := range self.change {
		change(settings)
	}
	return settings
}

// Moves clock on by step and lets what runs beside work a moment, which says nothing when it next waits on that clock.
func testPassStep(ctx context.Context, clock *sidecartest.FakeClock, step time.Duration) {
	clock.Advance(step)
	select {
	case <-ctx.Done():
	case <-time.After(20 * time.Millisecond):
	}
}

// Lets time pass five times as fast as a person's clock, for the waits between a component's tries, until the function it
// answers is called. The store's limits run on it too: any faster, and a loaded disk's requests end before their answer.
func (self *testPhoneIsland) passTime() (stop func()) {
	return passTestTime(self.ctx, self.net)
}

// testPhoneIsland.passTime for any test's net: what a call tries again after a wait moves only while time passes.
func passTestTime(ctx context.Context, net *sidecartest.Net) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			testPassStep(ctx, net.Clock(), 100*time.Millisecond)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// The clients the app opens on its network, with the network's configuration standing.
func (self *testPhoneIsland) open() (*sidecar.Sidecar, *sidecar.EvsClient) {
	self.t.Helper()
	running := self.instance.Sidecar(self.networkId)
	replica, err := running.OpenMemberReplica(self.ctx)
	if err != nil {
		self.t.Fatal(err)
	}
	stop := self.passTime()
	defer stop()
	if _, err := running.ConfigFollower().WaitStanding(self.ctx); err != nil {
		self.t.Fatalf("the phone's own network does not stand: %v (%+v, %+v)", err, running.ConfigFollower().Status(), running.StorageStatus())
	}
	return running, replica.Evs()
}

// Every file under the phone's folder that holds text.
func (self *testPhoneIsland) filesWith(text []byte) []string {
	self.t.Helper()
	found := []string{}
	if err := filepath.WalkDir(self.directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		if err == nil && bytes.Contains(content, text) {
			found = append(found, path)
		}
		return err
	}); err != nil {
		self.t.Fatal(err)
	}
	return found
}

// A person whose only device is a phone, on the free plan with no recovery words bound: the first setup, a file
// written and read back, and the file again after the app was closed and started. The repo's creation and the write pass
// no time, so nothing in them waits for a retry or a poll. Nothing of it goes to api.
func TestAPhoneAloneHoldsItsNetworksFiles(t *testing.T) {
	starting := true
	phone := newTestPhoneIsland(t, func(running *sidecar.Sidecar) error {
		if starting {
			// the bootstrap that an app's own first setup runs once the person asks for it
			startUrConfigFollower(running, sidecar.NewNoopLogger())
		}
		return nil
	})
	running, err := phone.instance.AddSidecarIn(phone.networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := phone.passTime()
	_, err = running.ConfigFollower().WaitStanding(phone.ctx)
	stop()
	if err != nil {
		t.Fatalf("the first setup: %v (%+v, %+v)", err, running.ConfigFollower().Status(), running.StorageStatus())
	}
	status := running.StorageStatus()
	if status.Mode != string(sidecar.StorageModeIsland) || !status.HolderThis || !status.HolderReachable {
		t.Fatalf("the phone does not hold its own storage: %+v", status)
	}
	starting = false
	if err := phone.instance.Restart(); err != nil {
		t.Fatal(err)
	}

	running, evs := phone.open()
	// its own storage's log is one that it compares with other devices, of which there is none yet
	if compared := running.Status(); !compared.Witnesses || !compared.WitnessedAt.IsZero() || len(compared.Unverified) != 0 {
		t.Errorf("the comparison with other devices: %t, at %s, %d unverified", compared.Witnesses, compared.WitnessedAt, len(compared.Unverified))
	}
	before := phone.net.Clock().Now()
	created, err := evs.CreateRepo(phone.ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatalf("a repo of the phone's: %v", err)
	}
	repoId := created.RepoId()
	content := []byte("written on a phone that is all the network has")
	if _, err := evs.Repo(repoId).Write(phone.ctx, &sidecar.EvsWriteArgs{Path: "note.txt", Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatalf("the write: %v", err)
	}
	if after := phone.net.Clock().Now(); !after.Equal(before) {
		t.Fatalf("time passed: %s", after.Sub(before))
	}
	read := func(evs *sidecar.EvsClient) {
		t.Helper()
		var held bytes.Buffer
		if _, err := evs.Repo(repoId).ReadHead(phone.ctx, &sidecar.EvsReadArgs{Path: "note.txt", Fresh: true}, &held); err != nil {
			t.Fatalf("the read: %v", err)
		}
		if !bytes.Equal(held.Bytes(), content) {
			t.Fatalf("read back %q", held.Bytes())
		}
	}
	read(evs)

	if err := phone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	_, evs = phone.open()
	read(evs)

	if files := phone.filesWith(content); len(files) != 0 {
		t.Fatalf("the phone's folder holds the text itself: %v", files)
	}
	held, err := (&sidecartest.FakeApiConfigReader{Api: phone.api, NetworkId: phone.networkId}).ReadConfigProjection(phone.ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if held != nil && (len(held.SignedGenesis) != 0 || len(held.Entries) != 0) {
		t.Fatalf("api holds %d entries of the phone's log", len(held.Entries))
	}
}

// The device that had a Community network's mail is gone: api says that mail is on, and this one's store holds none of
// it. A plain turning on makes nothing here, and the person's choice of this device makes the network's mail in its own
// store, so that it has a mailbox to receive into. An agent chooses nothing.
func TestADeviceTakesTheMailOverFromAGoneReceiver(t *testing.T) {
	starting := true
	phone := newTestPhoneIsland(t, func(running *sidecar.Sidecar) error {
		if starting {
			startUrConfigFollower(running, sidecar.NewNoopLogger())
		}
		return nil
	})
	running, err := phone.instance.AddSidecarIn(phone.networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := phone.passTime()
	_, err = running.ConfigFollower().WaitStanding(phone.ctx)
	stop()
	if err != nil {
		t.Fatalf("the first setup: %v", err)
	}
	starting = false
	if err := phone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	running, _ = phone.open()
	// the sockets service lists nobody on the network's names: the device that received is gone
	phone.api.ServeService("sockets", http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/socket/listeners" {
			http.Error(writer, "not served", http.StatusNotFound)
			return
		}
		json.NewEncoder(writer).Encode(&sidecar.SocketListenersResult{Listeners: []*sidecar.SocketListenersEntry{}})
	}))
	sockets, err := running.NewSocketComponent(phone.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := running.AddComponent(sockets); err != nil {
		sockets.Close()
		t.Fatal(err)
	}
	mail, err := running.StartMail()
	if err != nil {
		t.Fatal(err)
	}
	phone.api.SetMailEnabled(phone.networkId)
	stop = phone.passTime()
	defer stop()
	// asks again until the device's parts are up, which until then answer an error that waits names
	started := func(what string, waits func(err error) bool, ask func() error) error {
		t.Helper()
		for {
			err := ask()
			if !waits(err) {
				return err
			}
			select {
			case <-phone.ctx.Done():
				t.Fatalf("%s: %v", what, err)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	mailRepos := func() int {
		t.Helper()
		acl, err := running.ConfigFollower().Client().State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, repo := range acl.Rows().GetRepos() {
			if repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG || repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILBOX {
				count += 1
			}
		}
		return count
	}
	if err := started("mail", func(err error) bool { return errors.Is(err, sidecar.ErrMailUnbound) }, func() error {
		_, err := mail.Enable(phone.ctx)
		return err
	}); !errors.Is(err, sidecar.ErrMailOnReceiver) {
		t.Fatalf("a plain turning on: %v", err)
	}
	if err := started("sockets", func(err error) bool { return err != nil }, func() error {
		_, err := running.ListSocketListeners(phone.ctx, &sidecar.SocketAddress{Name: "smtp/25/mx"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mail.ChooseReceiverHere(phone.ctx, sidecar.SidecarActMcp); !errors.Is(err, sidecar.ErrMailReceiverChoice) {
		t.Fatalf("an agent's choice: %v", err)
	}
	if count := mailRepos(); count != 0 {
		t.Fatalf("%d repos of mail before the person's choice", count)
	}
	if _, err := mail.ChooseReceiverHere(phone.ctx, sidecar.SidecarActConfirmed); err != nil {
		t.Fatalf("the person's choice: %v", err)
	}
	if count := mailRepos(); count != 2 {
		t.Fatalf("%d repos of mail after it", count)
	}
	if !mail.EnabledHere() {
		t.Error("this device doesn't receive")
	}
}
