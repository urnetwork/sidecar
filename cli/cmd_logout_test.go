// What `ur logout` says is lost for good before it asks (owner decisions 1167 and 1171): the keys of the person's only
// device, and a storage this device holds alone.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestLogoutSaysWhatIsLostForGood(t *testing.T) {
	this := &sidecar.DaemonDevice{SidecarId: sidecar.NewId(), This: true, State: sidecar.MemberDeviceLive}
	other := func(change func(device *sidecar.DaemonDevice)) *sidecar.DaemonDevice {
		device := &sidecar.DaemonDevice{SidecarId: sidecar.NewId(), State: sidecar.MemberDeviceLive}
		if change != nil {
			change(device)
		}
		return device
	}
	const only, held = "This is your only device in the network.", "with no other copy"
	const mayBeOnly, mayHold = "If this is your only device", "If this device holds the network's storage"
	sentences := []string{only, held, mayBeOnly, mayHold}
	for _, c := range []struct {
		when       string
		devices    []*sidecar.DaemonDevice
		devicesErr error
		storage    *sidecar.DaemonStorageReply
		want       []string
	}{
		{when: "another device lives on", devices: []*sidecar.DaemonDevice{this, other(nil)}, storage: &sidecar.DaemonStorageReply{}},
		{when: "the only device", devices: []*sidecar.DaemonDevice{this}, storage: &sidecar.DaemonStorageReply{}, want: []string{only}},
		{when: "beside devices whose keys don't last", want: []string{only}, storage: &sidecar.DaemonStorageReply{}, devices: []*sidecar.DaemonDevice{this,
			other(func(device *sidecar.DaemonDevice) { device.Ephemeral = true }),
			other(func(device *sidecar.DaemonDevice) { device.ReadOnly = true }),
			other(func(device *sidecar.DaemonDevice) { device.State = "revoked" }),
		}},
		{when: "it holds the storage", devices: []*sidecar.DaemonDevice{this, other(nil)}, want: []string{held},
			storage: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: "island", HolderThis: true, StoreBytes: 1 << 20}}},
		{when: "it holds one of several copies", devices: []*sidecar.DaemonDevice{this, other(nil)},
			storage: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: "network"}}},
		{when: "neither can be read", devicesErr: errors.New("synthetic"), want: []string{mayBeOnly, mayHold},
			storage: &sidecar.DaemonStorageReply{Refusal: &sidecar.DaemonStorageRefusal{}}},
	} {
		daemon := &testUrSocketDaemon{}
		logouts := 0
		cli, stdout, _ := startTestUrSocketCli(t,
			daemon.method(sidecar.DaemonMethodDevicesList, func(json.RawMessage) (any, error) {
				return &sidecar.DaemonDevicesListReply{Devices: c.devices}, c.devicesErr
			}),
			daemon.method(sidecar.DaemonMethodStorageStatus, func(json.RawMessage) (any, error) { return c.storage, nil }),
			daemon.method(urMethodLogout, func(json.RawMessage) (any, error) {
				logouts += 1
				return nil, nil
			}))
		tty := &testTty{lines: []string{"n"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "logout"}); code != urExitOk || logouts != 0 {
			t.Errorf("%s: a no exits %d after %d sign-outs", c.when, code, logouts)
		}
		for _, sentence := range sentences {
			if strings.Contains(stdout.String(), sentence) != slices.Contains(c.want, sentence) {
				t.Errorf("%s: %q in %q", c.when, sentence, stdout.String())
			}
		}
	}
}
