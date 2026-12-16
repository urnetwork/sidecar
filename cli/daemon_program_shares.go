// The member's program share server on ur daemon (DESIGN-COMPUTE §29.11; PROG-M13-16): each network's Sidecar serves
// the member's active shares on their share hosts (sidecar's program_share_serve.go), on the desktop and server legs
// the daemon runs on, never a phone's or ur.io's. It registers nothing until a vault holds an active share, and the
// Sidecar's close ends it.
package main

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// Starts running's share server; one that does not start leaves the network's shares unserved by this device, and
// the network otherwise as it was.
func startUrProgramShares(ctx context.Context, running *sidecar.Sidecar, log sidecar.Logger) {
	if _, err := running.ServeProgramShares(ctx); err != nil {
		log.Warningf("[ur]starting the program share server: %s", err)
	}
}
