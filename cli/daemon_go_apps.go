// The person's Go apps on ur's daemon (DESIGN-COMPUTE.md §58.2, §58.6): each network's Sidecar gets the engine that runs
// their files and, where this ur came with the compiler, the builder. The daemon goes on when an app closes, so its Go
// apps do too, and "Keep running on" can name this computer. The methods are the root's go_app_daemon.go.

package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goappengine"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urGoAppsMethods)
}

// Gives running its engine and its builder. Without a compiler it runs what was built elsewhere.
func startUrGoApps(running *sidecar.Sidecar, stateDirectory string, log sidecar.Logger) {
	apps, err := running.GoApps()
	if err != nil {
		log.Warningf("[ur]a network runs no Go apps: %s", err)
		return
	}
	builder, err := newUrGoAppBuilder(apps.Context(), running, stateDirectory)
	if err != nil {
		log.Warningf("[ur]the Go compiler of this program doesn't open, so no Go app is built here: %s", err)
	}
	apps.SetHost(&sidecar.GoAppsHost{
		Engine:  goappengine.NewDesktopEngine(apps.Context(), &goappengine.DesktopArgs{NetworkId: running.NetworkId, StateDirectory: stateDirectory}),
		Builder: builder,
	})
}

// The methods over target, where it hosts Sidecars.
func urGoAppsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.DaemonGoAppsMethods(&sidecar.DaemonGoAppsBackends{
		AncestorRun: func(ctx context.Context, call *sidecar.DaemonCall) (*sidecar.Id, error) {
			pid := urCallPid(call)
			if pid <= 0 || network.mcpServer == nil {
				return nil, nil
			}
			return network.mcpServer.Binder().RunForPid(ctx, call.Sidecar, pid)
		},
	})
}
