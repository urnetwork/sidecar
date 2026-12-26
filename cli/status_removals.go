// The removals this device signed that no other device has shown it holds, under the network in ur status (DESIGN.md
// §7.10's confirm row). Nothing is printed where there are none, which is also what a computer shows that doesn't compare
// its log with other devices: no line here says that a removal was confirmed.

package cli

import (
	"fmt"
	"io"
)

func printUrNetworkRemovals(out io.Writer, network *urNetworkStatus) {
	const until = "until one has, a device that is offline or a server that holds the entry back may still go on as before"
	switch count := len(network.UnwitnessedRemovals); {
	case count == 1:
		fmt.Fprintf(out, "  removal:  no other device has shown yet that it knows of the removal you made here (entry %d); %s\n", network.UnwitnessedRemovals[0], until)
	case 1 < count:
		fmt.Fprintf(out, "  removals: no other device has shown yet that it knows of %d removals you made here (from entry %d); %s\n", count, network.UnwitnessedRemovals[0], until)
	}
}
