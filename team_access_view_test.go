//go:build !sidecar_http && !ios_extension

// The Team pages' read where the bridge's ledger and a stopped log matter (team_access.go): each device's address and
// the block's use, a ledger this device cannot open, a network with no document, and a log this device stopped at.

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Addresses come from the ledger under the config's key, and a device without the key has none to show, never a wrong
// count.
func TestTeamAccessReadsAddressesFromTheLedger(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{{SidecarId: net.peer.sidecarId.Bytes(), Name: "studio"}}})
	held := net.view()
	source := &TeamAccessSource{State: held.state, Head: held.head, RepoKeyAt: held.RepoKeyAt, Now: time.UnixMilli(testConfigStartMs)}
	view, err := NewTeamAccessView(source)
	if err != nil {
		t.Fatal(err)
	}
	access := view.Access()
	if addresses := access.Addresses; addresses == nil || addresses.Block != "100.80.0.0/16" || addresses.Services != "100.80.0.0/24" ||
		addresses.HostCount != bridgeLowerHostCount || addresses.Taken != 3 {
		t.Errorf("the block %+v", access.Addresses)
	}
	addressed := map[Id]string{}
	for _, device := range access.Devices {
		addressed[device.SidecarId] = device.Name + " " + device.Address
	}
	for _, want := range []struct {
		device testConfigDevice
		text   string
	}{{device: net.host, text: " 100.80.3.7"}, {device: net.peer, text: "studio 100.80.3.9"}, {device: net.owner, text: " "}} {
		if addressed[want.device.sidecarId] != want.text {
			t.Errorf("a device reads %q, not %q", addressed[want.device.sidecarId], want.text)
		}
	}
	if access.HasDocument {
		t.Error("a network with no document is said to have one")
	}

	source.RepoKeyAt = nil
	if view, err = NewTeamAccessView(source); err != nil {
		t.Fatal(err)
	}
	for _, device := range view.Access().Devices {
		if device.Address != "" {
			t.Errorf("an address %s without the key", device.Address)
		}
	}
}

// A log stopped for a newer release's feature, one being read again and a forked one each answer nothing of the policy,
// and the check says unknown with which.
func TestTeamAccessOfAStoppedLogIsUnknown(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	device := &Sidecar{}
	device.authorities.authority = &ConfigAuthority{client: client}
	question := &TeamAccessQuestion{Role: "built_in:member", Host: net.peer.sidecarId, Protocol: "tcp", Port: 443}
	for _, stopped := range []struct {
		stop   *ConfigForkError
		err    error
		reason string
	}{
		{stop: &ConfigForkError{UpgradeRequired: AuthFeatureListeners}, err: ErrTeamAccessUpgrade, reason: TeamAccessReasonUpgrade},
		{stop: &ConfigForkError{UpgradeRequired: AuthFeatureListeners, Rederiving: true}, err: ErrTeamAccessNotHeld, reason: TeamAccessReasonNotHeld},
		{stop: &ConfigForkError{}, err: ErrTeamAccessForked, reason: TeamAccessReasonForked},
		{err: ErrTeamAccessNotHeld, reason: TeamAccessReasonNotHeld},
	} {
		client.startFork.Store(stopped.stop)
		if access, err := device.TeamAccess(); access != nil || err != stopped.err {
			t.Errorf("%s: %+v, %v", stopped.reason, access, err)
		}
		if answer, err := device.CheckTeamAccess(question); err != nil || answer.Answer != TeamAccessUnknown || answer.Reason != stopped.reason || answer.Rule != nil {
			t.Errorf("%s: the check %+v, %v", stopped.reason, answer, err)
		}
	}
}
