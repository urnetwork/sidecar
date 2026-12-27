//go:build !sidecar_http && !js && !ios_extension

package sidecar

// Who receives a network store's block set.

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// On a network store its holder is the one receiver (D-MAIL-17), so the block set goes to it alone, though its
// designation names the store and no service. Elsewhere a designation that does not open leaves the receivers unknown.
func TestMailBlockReceiversOfANetworkStoreIsItsHolder(t *testing.T) {
	team := newTestMailIndexerTeamOf(t, protocol.TeamMailMode_TEAM_MAIL_MODE_UNSPECIFIED, func(net *testConfigNet, designated testConfigDevice) *protocol.IndexerSet {
		return net.storeIndexerSet(designated)
	})
	world := newMailClientTestWorld(t)
	config := team.net.log.State()
	acl, err := config.Acl()
	if err != nil {
		t.Fatal(err)
	}
	binding := &MailBinding{
		Config:          func() (*ConfigState, error) { return config, nil },
		IndexerServices: ConfigIndexerServicesOpener(testConfigSealKeyAt(testConfigSealKey(3))),
	}
	holderId := team.designated.sidecarId
	for _, test := range []struct {
		mode    StorageMode
		devices []Id
		err     error
	}{
		{mode: StorageModeNetwork, devices: []Id{holderId}},
		{mode: StorageModeIsland, err: ErrMailUnbound},
	} {
		func() {
			world.client.stateLock.Lock()
			defer world.client.stateLock.Unlock()
			world.client.storageStateOverride = func() *SidecarStorageState {
				return &SidecarStorageState{Mode: string(test.mode), HolderId: &holderId}
			}
		}()
		devices, err := world.client.blockReceivers(binding, acl, team.member)
		if !errors.Is(err, test.err) || !slices.Equal(devices, test.devices) {
			t.Errorf("on %s storage the block set goes to %v: %v", test.mode, devices, err)
		}
	}
}
