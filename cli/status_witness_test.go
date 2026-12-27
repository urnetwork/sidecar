package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Under a followed network ur status says when another device last held the same log, that none has yet, or that nothing
// here compares it, which sounds like no check. A network whose log isn't followed has no such line.
func TestUrStatusSaysWhetherAnotherDeviceHoldsTheSameLog(t *testing.T) {
	witnessed := time.Date(2026, time.December, 26, 9, 30, 0, 0, time.UTC)
	followed := string(sidecar.SidecarConfigFollowerStanding)
	for _, each := range []struct {
		name   string
		config string
		status sidecar.SidecarStatus
		want   string
	}{
		{name: "witnessed", config: followed, status: sidecar.SidecarStatus{Witnesses: true, WitnessedAt: witnessed},
			want: "  witness:  another device last held the same log at 2026-12-26T09:30:00Z\n"},
		{name: "alone", config: followed, status: sidecar.SidecarStatus{Witnesses: true},
			want: "  witness:  none yet: no other device has shown that it holds the same log\n"},
		{name: "an entry unverified", config: followed, status: sidecar.SidecarStatus{Witnesses: true, WitnessedAt: witnessed, Unverified: [][]byte{{1}}},
			want: "at 2026-12-26T09:30:00Z; another device named an entry that this one couldn't check\n"},
		{name: "two", config: followed, status: sidecar.SidecarStatus{Witnesses: true, Unverified: [][]byte{{1}, {2}}},
			want: "; other devices named 2 entries that this one couldn't check\n"},
		{name: "nothing compares it", config: followed,
			want: "  witness:  none: this computer doesn't compare this network's log with its other devices\n"},
		{name: "refused", config: string(sidecar.SidecarConfigFollowerRefused), status: sidecar.SidecarStatus{Witnesses: true}},
	} {
		// the reply crosses the daemon's socket as JSON
		encoded, err := json.Marshal(&urStatusReply{Instance: "test", KeyStore: "memory", Networks: []urNetworkStatus{
			{NetworkId: sidecar.NewId(), State: "online", Config: each.config, Witness: newUrNetworkWitness(&each.status)},
		}})
		if err != nil {
			t.Fatal(err)
		}
		reply := &urStatusReply{}
		if err := json.Unmarshal(encoded, reply); err != nil {
			t.Fatal(err)
		}
		cli, out, _ := newTestUrCli("")
		printUrStatus(cli, reply)
		if shown := out.String(); !strings.Contains(shown, each.want) || strings.Contains(shown, "witness:") != (each.want != "") {
			t.Errorf("%s: ur status printed:\n%s", each.name, shown)
		}
	}
}
