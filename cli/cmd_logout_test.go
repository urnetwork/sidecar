// What `ur logout` says is lost for good before it asks (owner decisions 1167 and 1171): the keys of the person's only
// device, and a storage this device holds alone.

package cli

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
	const only, held = "This is your only device in the network.", "Signing out deletes it for good"
	const mayBeOnly, mayHold = "If this is your only device", "The storage on this device can't be read"
	sentences := []string{only, held, mayBeOnly, mayHold}
	none := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageNone}
	own := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageOwn, StoreByteCount: 1 << 20}
	for _, c := range []struct {
		when       string
		devices    []*sidecar.DaemonDevice
		devicesErr error
		storage    *sidecar.SidecarLogoutStorage
		want       []string
	}{
		{when: "another device lives on", devices: []*sidecar.DaemonDevice{this, other(nil)}, storage: none},
		{when: "the only device", devices: []*sidecar.DaemonDevice{this}, storage: none, want: []string{only}},
		{when: "beside devices whose keys don't last", want: []string{only}, storage: none, devices: []*sidecar.DaemonDevice{this,
			other(func(device *sidecar.DaemonDevice) { device.Ephemeral = true }),
			other(func(device *sidecar.DaemonDevice) { device.ReadOnly = true }),
			other(func(device *sidecar.DaemonDevice) { device.State = "revoked" }),
		}},
		{when: "it holds the storage", devices: []*sidecar.DaemonDevice{this, other(nil)}, want: []string{held}, storage: own},
		{when: "the only device, with the storage", devices: []*sidecar.DaemonDevice{this}, want: []string{only, held}, storage: own},
		{when: "another device holds the storage", devices: []*sidecar.DaemonDevice{this, other(nil)}, storage: none},
		{when: "neither can be read", devicesErr: errors.New("synthetic"), want: []string{mayBeOnly, mayHold},
			storage: &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageUnknown}},
	} {
		daemon := &testUrSocketDaemon{}
		logouts := 0
		cli, stdout, _ := startTestUrSocketCli(t,
			daemon.method(sidecar.DaemonMethodDevicesList, func(json.RawMessage) (any, error) {
				return &sidecar.DaemonDevicesListReply{Devices: c.devices}, c.devicesErr
			}),
			daemon.method(urMethodLogoutStorage, func(json.RawMessage) (any, error) { return c.storage, nil }),
			daemon.method(urMethodLogout, func(json.RawMessage) (any, error) {
				logouts += 1
				return nil, nil
			}))
		// read before the first question, whichever that is
		before := ""
		cli.openTty = func() (urTty, error) {
			before = stdout.String()
			return &testTty{lines: []string{"n"}}, nil
		}
		if code := cli.main(context.Background(), []string{"ur", "logout"}); code != urExitOk || logouts != 0 {
			t.Errorf("%s: a no exits %d after %d sign-outs", c.when, code, logouts)
		}
		for _, sentence := range sentences {
			if strings.Contains(before, sentence) != slices.Contains(c.want, sentence) {
				t.Errorf("%s: %q in %q", c.when, sentence, before)
			}
		}
	}
}

// With --json the answer stands alone on stdout, and the person at the terminal still reads what goes with the keys.
func TestLogoutsJsonKeepsWhatIsLostOffStdout(t *testing.T) {
	daemon := &testUrSocketDaemon{}
	cli, stdout, stderr := startTestUrSocketCli(t,
		daemon.method(sidecar.DaemonMethodDevicesList, func(json.RawMessage) (any, error) {
			return &sidecar.DaemonDevicesListReply{Devices: []*sidecar.DaemonDevice{{SidecarId: sidecar.NewId(), This: true, State: sidecar.MemberDeviceLive}}}, nil
		}),
		daemon.method(urMethodLogoutStorage, func(json.RawMessage) (any, error) {
			return &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageNone}, nil
		}))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	code := cli.main(context.Background(), []string{"ur", "logout", "--json"})
	reply := &urLogoutReply{}
	if err := json.Unmarshal([]byte(stdout.String()), reply); err != nil || code != urExitOk || reply.LoggedOut {
		t.Errorf("exit %d, %v: %q", code, err, stdout.String())
	}
	if !strings.Contains(stderr.String(), "This is your only device in the network.") {
		t.Errorf("nothing said what is lost: %q", stderr.String())
	}
}

// A sign-out whose erase outlasts the call is done: ur says so and exits 0, and says that the rest goes by itself.
func TestLogoutIsDoneWhileItsEraseGoesOn(t *testing.T) {
	daemon := &testUrSocketDaemon{}
	refusal := errors.Join(sidecar.ErrSidecarErasePending, errors.New("a file is still in use"))
	cli, stdout, stderr := startTestUrSocketCli(t,
		daemon.method(urMethodLogoutStorage, func(json.RawMessage) (any, error) {
			return &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageNone}, nil
		}),
		daemon.method(urMethodLogout, func(json.RawMessage) (any, error) { return nil, refusal }))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	const goesOn = "still being erased"
	if code := cli.main(t.Context(), []string{"ur", "logout"}); code != urExitOk ||
		!strings.HasSuffix(stdout.String(), "logged out\n") || !strings.Contains(stderr.String(), goesOn) {
		t.Errorf("exit %d: %q, %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	reply := &urLogoutReply{}
	code := cli.main(t.Context(), []string{"ur", "logout", "--json"})
	if err := json.Unmarshal(stdout.Bytes(), reply); err != nil || code != urExitOk || !reply.LoggedOut || !reply.ErasePending {
		t.Errorf("--json: exit %d, %v: %q", code, err, stdout.String())
	}
	// a sign-out that didn't happen stays an error
	refusal = sidecar.ErrSidecarLogoutPending
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "logout"}); code != urExitFailed || strings.Contains(stdout.String(), "logged out") {
		t.Errorf("a refused sign-out: exit %d: %q", code, stdout.String())
	}
}
