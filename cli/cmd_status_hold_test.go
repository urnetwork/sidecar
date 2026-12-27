package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// START-6: a log held at a feature this release lacks is named with the position, the feature and the update; a fork, a
// re-derivation and a log that follows on are not.
func TestStatusNamesAHeldLog(t *testing.T) {
	const held = "  config:   held at position 41: the network turned on implicit_tag_owners, which this ur does not know, so it signs and approves nothing here; run ur update\n"
	const followed = "  config:   followed, at position 40\n"
	for _, test := range []struct {
		name string
		stop *sidecar.ConfigForkError
		want string
	}{
		{name: "none", stop: nil, want: followed},
		{name: "a hold", stop: &sidecar.ConfigForkError{N: 41, UpgradeRequired: sidecar.AuthFeatureImplicitTagOwners}, want: held},
		{name: "a re-derivation", stop: &sidecar.ConfigForkError{N: 41, UpgradeRequired: sidecar.AuthFeatureImplicitTagOwners, Rederiving: true}, want: followed},
		{name: "a fork", stop: &sidecar.ConfigForkError{N: 41}, want: followed},
	} {
		network := &urNetworkStatus{Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 40}
		network.setConfigHold(test.stop)
		stdout := &bytes.Buffer{}
		printUrNetworkConfig(&urCli{stdout: stdout}, network)
		if screen := stdout.String(); !strings.HasPrefix(screen, test.want) {
			t.Errorf("%s reads %q, want %q", test.name, screen, test.want)
		}
	}
}

// A floor api raised past this release asks its person for the update under the network it came from, and a network with
// none says nothing of it (§6.4).
func TestStatusAsksForTheUpdateARaisedFloorNeeds(t *testing.T) {
	for _, due := range []bool{false, true} {
		stdout := &bytes.Buffer{}
		printUrStatus(&urCli{stdout: stdout}, &urStatusReply{Networks: []urNetworkStatus{{State: "online", SecureUpdateDue: due}}})
		screen := stdout.String()
		if asked := strings.Contains(screen, "asks for a newer ur than this one, for security; run ur update"); asked != due {
			t.Errorf("due %t reads %q", due, screen)
		}
	}
}

// What a Sidecar holds back, for setSealStops.
type testUrHeadCheckHolds struct {
	stops []*sidecar.HeadStopError
}

func (self *testUrHeadCheckHolds) HeadCheckHolds() ([]*sidecar.HeadStopError, []uint64) {
	return self.stops, nil
}

// §6.4's comparison with the network's other devices reads under the network line, through the daemon's reply: when one
// last held this device's log, what it could not check, a removal no other device holds, and each reason new content
// waits with what ends it. A device it has nothing to tell says nothing but whether one compared its log.
func TestStatusSaysWhatTheComparisonWithOtherDevicesFound(t *testing.T) {
	at := time.Date(2026, time.December, 24, 6, 30, 0, 0, time.UTC)
	show := func(status *sidecar.SidecarStatus, holds *testUrHeadCheckHolds) string {
		t.Helper()
		network := urNetworkStatus{State: "online", Config: string(sidecar.SidecarConfigFollowerStanding),
			Witness: newUrNetworkWitness(status), UnwitnessedRemovals: status.UnwitnessedRevocations}
		network.setSealStops(holds)
		encoded, err := json.Marshal(&urStatusReply{Networks: []urNetworkStatus{network}})
		if err != nil {
			t.Fatal(err)
		}
		reply := &urStatusReply{}
		if err := json.Unmarshal(encoded, reply); err != nil {
			t.Fatal(err)
		}
		stdout := &bytes.Buffer{}
		printUrStatus(&urCli{stdout: stdout}, reply)
		return stdout.String()
	}
	screen := show(&sidecar.SidecarStatus{}, &testUrHeadCheckHolds{})
	for _, unwanted := range []string{"removal:", "waiting:"} {
		if strings.Contains(screen, unwanted) {
			t.Errorf("a device with nothing to tell reads %q", screen)
		}
	}
	screen = show(&sidecar.SidecarStatus{Witnesses: true, WitnessedAt: at, Unverified: [][]byte{{1}, {2}}, UnwitnessedRevocations: []uint64{41}}, &testUrHeadCheckHolds{
		stops: []*sidecar.HeadStopError{
			{Cause: sidecar.HeadStopFork, Since: at},
			{Cause: sidecar.HeadStopWithheld, Since: at},
			{Cause: sidecar.HeadStopUnwitnessed, Since: at},
		},
	})
	for _, want := range []string{
		"  witness:  another device last held the same log at 2026-12-24T06:30:00Z; other devices named 2 entries that this one couldn't check\n",
		"  removal:  no other device has shown yet that it knows of the removal you made here (entry 41); ",
		"held back since 2026-12-24T06:30:00Z: this device was shown two versions of the network that disagree",
		"held back since 2026-12-24T06:30:00Z: another device holds entries of the network's log that this one was not given",
		"held back since 2026-12-24T06:30:00Z: no other device has confirmed what this one holds since then; open another device",
	} {
		if !strings.Contains(screen, want) {
			t.Errorf("status reads %q, want %q in it", screen, want)
		}
	}
}

// A device that refuses a recovery says where it stands, what it waits for and which device to revoke, not that it
// follows on (§7.9's precedence row).
func TestStatusNamesARefusedRecovery(t *testing.T) {
	recovered := sidecar.Id{1}
	for _, test := range []struct {
		refusal *sidecar.ConfigRecoveryAlarm
		want    []string
	}{
		{want: []string{"  config:   followed, at position 40\n"}},
		{refusal: &sidecar.ConfigRecoveryAlarm{Position: 41, SidecarId: &recovered, Refused: true},
			want: []string{"stopped before position 41", "a recovery you vetoed", "device " + recovered.String() + " is revoked as compromised", "ur approve"}},
		{refusal: &sidecar.ConfigRecoveryAlarm{Position: 41, Refused: true}, want: []string{"stopped before position 41", "what it changed is undone"}},
	} {
		network := &urNetworkStatus{Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 40}
		network.setRefusal(test.refusal)
		stdout := &bytes.Buffer{}
		printUrNetworkConfig(&urCli{stdout: stdout}, network)
		for _, want := range test.want {
			if screen := stdout.String(); !strings.Contains(screen, want) {
				t.Errorf("%+v reads %q, want %q in it", test.refusal, screen, want)
			}
		}
	}
}

// A device an Admin alone let in says under its network what its person has yet to approve, and the number to compare
// there, until they have (DESIGN §8.5).
func TestStatusNamesTheApprovalADeviceWaitsFor(t *testing.T) {
	network := &urNetworkStatus{Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 40}
	stdout := &bytes.Buffer{}
	printUrNetworkConfig(&urCli{stdout: stdout}, network)
	if screen := stdout.String(); strings.Contains(screen, "approval:") {
		t.Errorf("a device that waits for nobody reads %q", screen)
	}
	number := strings.Repeat("12345", 12)
	network.ApproveSafetyNumber = number
	stdout.Reset()
	printUrNetworkConfig(&urCli{stdout: stdout}, network)
	for _, want := range []string{"  approval: ", sidecar.ErrDeviceUnconsented.Error(), "none of their agents, mail or model settings open here", sidecar.FormatSafetyNumber(number)} {
		if screen := stdout.String(); !strings.Contains(screen, want) {
			t.Errorf("a waiting device reads %q, want %q in it", screen, want)
		}
	}
}

// A key change that no Owner's or Admin's device made for a day shows under the network's config line until one does.
func TestStatusNamesAnOverdueSocketKey(t *testing.T) {
	network := &urNetworkStatus{Config: string(sidecar.SidecarConfigFollowerStanding), ConfigPin: 40}
	stdout := &bytes.Buffer{}
	printUrNetworkConfig(&urCli{stdout: stdout}, network)
	if screen := stdout.String(); strings.Contains(screen, "key:") {
		t.Errorf("a key in time reads %q", screen)
	}
	network.SocketKeyOverdueSinceMs = 1800000000000
	stdout.Reset()
	printUrNetworkConfig(&urCli{stdout: stdout}, network)
	if screen := stdout.String(); !strings.Contains(screen, "key:") || !strings.Contains(screen, "2027-01-15T08:00:00Z") || !strings.Contains(screen, "Owner or Admin") {
		t.Errorf("an overdue key reads %q", screen)
	}
}
