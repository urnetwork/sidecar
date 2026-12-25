//go:build !js && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// ur.io's page in a network whose mail another device turned on: it asks nothing by itself, a press asks, and a press
// that comes after mail was turned off for the network leaves it off.
func TestMailReceiveHereAsksOnlyOnAPress(t *testing.T) {
	world := newTestMailReceivingWorld(t)
	client, gate, api := world.mail.client, world.gate, world.mail.api
	client.settings.Profile = MailHostProfilePage
	client.communityParts().list = func(ctx context.Context, address string) (*SocketListeners, error) {
		return &SocketListeners{Listeners: []*SocketListenerInfo{{SidecarId: NewId(), Serving: true}}, Complete: true}, nil
	}
	if err := client.Disable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status := world.pass(); !status.NotReceiver || client.EnabledHere() || gate.approvals.filedCount() != 0 {
		t.Fatalf("before the press: %+v, %d requests", status, gate.approvals.filedCount())
	}
	receiving, err := client.Receiving(t.Context())
	if err != nil || !receiving.NetworkEnabled || !receiving.CanReceive || !receiving.Receiver.NotReceiver || receiving.Others != MailOtherReceiversSome {
		t.Fatalf("before the press: %+v, %v", receiving, err)
	}

	if err := client.ReceiveHere(t.Context()); err != nil {
		t.Fatal(err)
	}
	status := world.pass()
	if !client.EnabledHere() || status.ApprovalId == nil || gate.approvals.filedCount() != 1 {
		t.Fatalf("pressed: %+v, %d requests", status, gate.approvals.filedCount())
	}
	if want := gate.clock.Now().Add(DefaultMailReceiverSettings().UnansweredAskTimeout); !status.ApprovalEndTime.Equal(want.Truncate(time.Millisecond)) {
		t.Errorf("the request ends at %s, not %s", status.ApprovalEndTime, want)
	}

	if err := client.Disable(t.Context()); err != nil {
		t.Fatal(err)
	}
	api.stateLock.Lock()
	api.status = &MailNetworkStatus{}
	enableCount := api.enableCount
	api.stateLock.Unlock()
	if err := client.ReceiveHere(t.Context()); !errors.Is(err, ErrMailReceiveNetworkOff) || client.EnabledHere() {
		t.Errorf("a press with mail off for the network: %v", err)
	}
	if receiving, err := client.Receiving(t.Context()); err != nil || *receiving != (MailReceiving{}) {
		t.Errorf("with mail off for the network: %+v, %v", receiving, err)
	}
	api.stateLock.Lock()
	defer api.stateLock.Unlock()
	if api.enableCount != enableCount {
		t.Error("the press turned mail on for the network")
	}
}

// Receiving is not offered, and a press changes nothing, where the network's policy takes no request to receive, or on
// Community where another device holds the store or has the mail.
func TestMailReceiveHereIsRefusedWhereThisDeviceMayNot(t *testing.T) {
	for _, c := range []struct {
		name    string
		storage *SidecarStorageState
		rules   bool
		want    error
	}{
		{name: "no requests rule", want: ErrMailReceiveNotAllowed},
		{name: "another device's store", rules: true, storage: &SidecarStorageState{Mode: string(StorageModeIsland)}, want: ErrMailReceiveNotAllowed},
		{name: "mail in another store", rules: true, storage: &SidecarStorageState{Mode: string(StorageModeIsland), HolderThis: true}, want: ErrMailOnReceiver},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newTestMailReceivingWorld(t)
			client := world.mail.client
			if err := client.Disable(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !c.rules {
				world.gate.net.withAclRows(func(rows *protocol.AclRows) { rows.Requests = nil })
				world.gate.install()
			}
			client.storageStateOverride = func() *SidecarStorageState { return c.storage }
			if errors.Is(c.want, ErrMailOnReceiver) {
				// this store has none of the network's mail repos
				repos := world.mail.repos
				repos.fixture.rows.Repos = slices.DeleteFunc(repos.fixture.rows.Repos, func(repo *protocol.AclRepo) bool {
					return repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG
				})
				repos.rebuild()
			}
			if err := client.ReceiveHere(t.Context()); !errors.Is(err, c.want) || client.EnabledHere() {
				t.Errorf("a press: %v", err)
			}
			binding, _, err := client.bound()
			if err != nil {
				t.Fatal(err)
			}
			if can := client.canReceiveHere(binding); can != errors.Is(c.want, ErrMailOnReceiver) {
				t.Errorf("offered: %t", can)
			}
		})
	}
}

// The addresses of the person alone, burners counted and not named, a burned one no more.
func TestMailReceivingNamesThePersonsOwnAddresses(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	client := world.client
	own := func(name string, address string, count int) {
		t.Helper()
		receiving, err := client.Receiving(t.Context())
		if err != nil || receiving.Address != address || receiving.AddressCount != count {
			t.Fatalf("%s: %+v, %v", name, receiving, err)
		}
	}
	mailboxId, err := client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	own("no address", "", 0)
	config, err := client.syncedConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	burner, err := config.CreateBurnerRecord(t.Context(), &MailCreateBurnerArgs{Alias: "shop", MailboxRepoId: mailboxId})
	if err != nil {
		t.Fatal(err)
	}
	own("a burner", "", 1)
	if _, err := client.CreateAlias(t.Context(), &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	own("an address and a burner", testMailIngestRecipient, 2)
	if err := client.Burn(t.Context(), burner.Label); err != nil {
		t.Fatal(err)
	}
	own("the burner burned", testMailIngestRecipient, 1)
}
