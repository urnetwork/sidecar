// ur as a library (§4.10, §5.8): the person's commands, the relay a harness spawns for MCP, and the per-instance daemon
// they reach over a peer-uid socket or pipe. commands.go dispatches, and each command is its own cmd_<name>.go. cli/ur is
// the program. The desktop apps link this package too, and run its daemon in their own process, never ur (in_app.go;
// owner decisions 1226 and 1227).
package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// A context of ctx that ends at an interrupt or a terminate, so a daemon closes its Sidecar and releases its lock.
func urSignalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}

// Runs ur over this process's own args and answers its exit code. Only the program calls it.
func Main() int {
	ctx, cancel := urSignalContext(context.Background())
	defer cancel()
	return newUrCli().main(ctx, urOpenedArgs(os.Args))
}
