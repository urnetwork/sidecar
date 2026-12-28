// A computer that waits to be let in, at the terminal: its safety number stands in ur status and after ur login, with
// who can let it in, until the network's log names it.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

const testUrSafetyNumber = "012345678901234567890123456789012345678901234567890123456789"

// Each way in names what its person does, the number stands in the groups the other device shows, and a device that
// doesn't wait gets no line. The reply crosses the daemon's socket as JSON, the standing with it.
func TestUrStatusTellsAWaitingDeviceItsWayIn(t *testing.T) {
	const number = "              01234 56789 01234 56789\n              01234 56789 01234 56789\n              01234 56789 01234 56789\n"
	waits := sidecar.SidecarWaitWaiting
	for name, test := range map[string]struct {
		standing *urNetworkStanding
		says     []string
		never    []string
	}{
		"another device": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterDevice},
			says:     []string{number, "on another of your devices, if that one shows the same number", "ur approve device"}, never: []string{"recovery code"},
		},
		"another device, or the code": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterDevice, Code: true},
			says:     []string{number, "ur approve device", "Your recovery code lets it in as well: ur login --recover"},
		},
		"an admin": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterAdmin},
			says:     []string{number, "An admin lets it in, if their device shows the same number"}, never: []string{"recovery code", "ur approve device"},
		},
		"an admin with the code": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterAdmin, CodeNeeded: true},
			says:     []string{"An admin lets it in", "your recovery code is needed too: ur login --recover"},
		},
		"the code alone": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterCode, Code: true},
			says:     []string{"Your recovery code lets it in: ur login --recover"}, never: []string{"as well", "another of your devices"},
		},
		"nobody": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterNobody},
			says:     []string{number, "No other device can let it in, and there's no recovery code for it"},
		},
		"not known who": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterUnknown},
			says:     []string{number}, never: []string{"another of your devices", "admin", "recovery code"},
		},
		"no number yet": {
			standing: &urNetworkStanding{State: waits, By: sidecar.SidecarAdmitterDevice},
			says:     []string{"no safety number yet, so there's nothing to compare"}, never: []string{"Its safety number:"},
		},
		"restored from an export": {
			standing: &urNetworkStanding{State: waits, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterCode, Code: true, Restored: true},
			says:     []string{"your storage is restored and waiting. ur storage restore says"}, never: []string{"ur login --recover", "safety number"},
		},
		"waits for an export": {
			standing: &urNetworkStanding{State: sidecar.SidecarWaitNoFirstDevice, AwaitsExport: true},
			says:     []string{"ur storage restore <dir>", "ur storage restore --start-new"}, never: []string{"safety number"},
		},
		"let in":          {standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted}, never: []string{"waiting:"}},
		"removed":         {standing: &urNetworkStanding{State: sidecar.SidecarWaitRevoked}, never: []string{"waiting:"}},
		"no first device": {standing: &urNetworkStanding{State: sidecar.SidecarWaitNoFirstDevice}, never: []string{"waiting:"}},
		"not known":       {never: []string{"waiting:"}},
	} {
		encoded, err := json.Marshal(&urStatusReply{Instance: "test", KeyStore: "memory", Networks: []urNetworkStatus{{NetworkId: sidecar.Id{0x11}, State: "online", Standing: test.standing}}})
		if err != nil {
			t.Fatal(err)
		}
		reply := &urStatusReply{}
		if err := json.Unmarshal(encoded, reply); err != nil {
			t.Fatal(err)
		}
		cli, out, _ := newTestUrCli("")
		printUrStatus(cli, reply)
		for _, want := range test.says {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: ur status lacks %q:\n%s", name, want, out)
			}
		}
		for _, unwanted := range test.never {
			if strings.Contains(out.String(), unwanted) {
				t.Errorf("%s: ur status says %q:\n%s", name, unwanted, out)
			}
		}
	}
}

// A device enrolled in a network whose log doesn't name it says so by itself, with the number the core makes for it,
// and stops once the log does.
func TestDaemonTellsWhereItsDeviceStands(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running, err := world.instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	hosting := &urDaemonNetwork{daemon: world.daemon(running).daemon}
	stands := func(state sidecar.SidecarWaitState) *urNetworkStatus {
		t.Helper()
		ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
		defer cancel()
		for {
			status := hosting.networkStatuses()[0]
			if status.Standing != nil && status.Standing.State == state {
				return &status
			}
			select {
			case <-ctx.Done():
				t.Fatalf("the device stands as %+v, want %q", status.Standing, state)
			case <-time.After(10 * time.Millisecond):
				// no hint wakes it here, so it reads the log again after its hour (ConfigClient's FollowInterval)
				world.net.Clock().Advance(time.Minute)
			}
		}
	}
	waiting := stands(sidecar.SidecarWaitWaiting)
	number, err := running.SafetyNumber()
	if err != nil || waiting.Standing.SafetyNumber != number {
		t.Fatalf("status shows the number %q, the device's is %q: %v", waiting.Standing.SafetyNumber, number, err)
	}
	out := &bytes.Buffer{}
	if printUrNetworkStanding(out, waiting); !strings.Contains(out.String(), strings.SplitN(sidecar.FormatSafetyNumber(number), "\n", 2)[0]) {
		t.Fatalf("ur status printed %q", out)
	}

	network.AdmitSidecar(network.Owner(), running.Identity(), network.Owner().MemberId, 0)
	admitted := stands(sidecar.SidecarWaitAdmitted)
	out.Reset()
	if printUrNetworkStanding(out, admitted); out.Len() != 0 || admitted.Standing.SafetyNumber != "" {
		t.Fatalf("a device that is in still shows %q, %+v", out, admitted.Standing)
	}
	if admitted.Standing.Role != "owner" {
		t.Fatalf("the Owner's device says their role is %q", admitted.Standing.Role)
	}
}

// The role stands in ur status where others are in the network too.
func TestUrStatusSaysThePersonsRoleInATeam(t *testing.T) {
	for says, standing := range map[string]*urNetworkStanding{
		"":                      nil,
		"  role:     auditor\n": {State: sidecar.SidecarWaitAdmitted, Role: "auditor", Shared: true},
	} {
		out := &bytes.Buffer{}
		if printUrNetworkRole(out, &urNetworkStatus{Standing: standing}); out.String() != says {
			t.Errorf("%+v shows %q", standing, out)
		}
	}
	out := &bytes.Buffer{}
	if printUrNetworkRole(out, &urNetworkStatus{Standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, Role: "owner"}}); out.Len() != 0 {
		t.Errorf("a network of one's own shows %q", out)
	}
}

// A target whose device takes a few reads of status until it knows where it stands.
type testUrStandingTarget struct {
	testUrDaemonTarget
	readLock sync.Mutex
	unknown  int
	standing *urNetworkStanding
	reads    int
}

func (self *testUrStandingTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	credential.Erase()
	return &urEnrollReply{Generation: 1, NetworkId: &sidecar.Id{0x11}}, nil
}

func (self *testUrStandingTarget) networkStatuses() []urNetworkStatus {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	self.reads += 1
	// another network's device waits too, and is not the one that logged in
	statuses := []urNetworkStatus{
		{NetworkId: sidecar.Id{0x10}, Standing: &urNetworkStanding{State: sidecar.SidecarWaitWaiting, SafetyNumber: strings.Repeat("7", 60)}},
		{NetworkId: sidecar.Id{0x11}, State: "online"},
	}
	if self.unknown < self.reads {
		statuses[1].Standing = self.standing
	}
	return statuses
}

func (self *testUrStandingTarget) localListeners() []sidecar.DaemonLocalListenerStatus { return nil }

// ur login waits until the daemon knows where the new device stands. One that waits shows its own number and nobody
// else's, one that is in says nothing, and one that isn't known in time points at ur status. None fails the login.
func TestUrLoginShowsTheNumberToCompare(t *testing.T) {
	const points = "ur status says whether this device still waits"
	for name, test := range map[string]struct {
		unknown  int
		standing *urNetworkStanding
		wait     time.Duration
		says     string
		never    []string
	}{
		"waits": {
			unknown: 3, standing: &urNetworkStanding{State: sidecar.SidecarWaitWaiting, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterDevice}, wait: urTestTimeout,
			says: "01234 56789 01234 56789", never: []string{"77777", points},
		},
		"is in":     {unknown: 1, standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted}, wait: urTestTimeout, says: "generation 1", never: []string{"waiting:", points}},
		"not known": {wait: 0, says: points, never: []string{"77777"}},
	} {
		target := &testUrStandingTarget{unknown: test.unknown, standing: test.standing}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.settings.LoginStandingTimeout = test.wait
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			return "ur-authkey-synthetic", nil, nil
		}
		cli.offerPresenceKey = nil
		if code := cli.main(context.Background(), []string{"ur", "login"}); code != urExitOk {
			t.Errorf("%s: exit %d: %s", name, code, stderr)
		}
		if !strings.Contains(stdout.String(), test.says) {
			t.Errorf("%s: ur login lacks %q: %q", name, test.says, stdout)
		}
		for _, unwanted := range test.never {
			if strings.Contains(stdout.String(), unwanted) {
				t.Errorf("%s: ur login says %q: %q", name, unwanted, stdout)
			}
		}
	}
}
