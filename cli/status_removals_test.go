package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A HeadCheck state that holds removals nobody witnessed.
type testUrRemovalsHeadCheck struct {
	positions []uint64
}

func (self *testUrRemovalsHeadCheck) WitnessedAt() time.Time           { return time.Time{} }
func (self *testUrRemovalsHeadCheck) Unverified() [][]byte             { return nil }
func (self *testUrRemovalsHeadCheck) UnwitnessedRevocations() []uint64 { return self.positions }

// ur status over a daemon's own Sidecar names the removals that no other device has shown it holds, and says nothing of
// removals where there are none and where nothing compares the log.
func TestUrStatusNamesUnwitnessedRemovals(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	daemon := &urDaemonNetwork{daemon: world.daemon(running).daemon}
	shown := func() string {
		t.Helper()
		statuses := daemon.networkStatuses()
		if len(statuses) != 1 {
			t.Fatalf("%d networks", len(statuses))
		}
		out := &bytes.Buffer{}
		printUrNetworkRemovals(out, &statuses[0])
		return out.String()
	}
	if line := shown(); line != "" {
		t.Fatalf("with no comparison: %q", line)
	}
	headCheck := &testUrRemovalsHeadCheck{}
	t.Cleanup(running.InstallHeadCheckStatus(headCheck))
	if line := shown(); line != "" {
		t.Fatalf("with no removal: %q", line)
	}
	headCheck.positions = []uint64{41}
	if line := shown(); !strings.Contains(line, "the removal you made here (entry 41)") {
		t.Fatalf("one removal: %q", line)
	}
	headCheck.positions = []uint64{41, 57}
	if line := shown(); !strings.Contains(line, "2 removals you made here (from entry 41)") {
		t.Fatalf("two removals: %q", line)
	}
}

var _ sidecar.SidecarHeadCheckStatus = (*testUrRemovalsHeadCheck)(nil)
