// Whether another device holds the same log of the network as this one, under the network in ur status (DESIGN.md §6.4). A
// server that kept an entry back, or showed this device another log, is found by that comparison alone. ur daemon makes
// it on a Community network's own storage and not yet on hosted storage, where the line says that nothing does.

package cli

import (
	"fmt"
	"io"
	"time"

	"github.com/urnetwork/sidecar"
)

// What the comparison found. Nothing in it is secret.
type urNetworkWitness struct {
	// When another device last held the same log, 0 for never.
	TimeMillis int64 `json:"time_ms,omitempty"`
	// How many places in the log other devices named that this one couldn't check.
	UnverifiedCount int `json:"unverified_count,omitempty"`
}

// What status says of it, nil where nothing compares this network's log.
func newUrNetworkWitness(status *sidecar.SidecarStatus) *urNetworkWitness {
	if !status.Witnesses {
		return nil
	}
	witness := &urNetworkWitness{UnverifiedCount: len(status.Unverified)}
	if !status.WitnessedAt.IsZero() {
		witness.TimeMillis = status.WitnessedAt.UnixMilli()
	}
	return witness
}

// The line, for a network whose log is followed: for any other the config line says why nothing stands.
func printUrNetworkWitness(out io.Writer, network *urNetworkStatus) {
	if network.Config != string(sidecar.SidecarConfigFollowerStanding) {
		return
	}
	witness := network.Witness
	if witness == nil {
		fmt.Fprintln(out, "  witness:  none: this computer doesn't compare this network's log with its other devices")
		return
	}
	line := "none yet: no other device has shown that it holds the same log"
	if witness.TimeMillis != 0 {
		line = "another device last held the same log at " + time.UnixMilli(witness.TimeMillis).UTC().Format(time.RFC3339)
	}
	switch {
	case witness.UnverifiedCount == 1:
		line += "; another device named an entry that this one couldn't check"
	case 1 < witness.UnverifiedCount:
		line += fmt.Sprintf("; other devices named %d entries that this one couldn't check", witness.UnverifiedCount)
	}
	fmt.Fprintf(out, "  witness:  %s\n", line)
}
