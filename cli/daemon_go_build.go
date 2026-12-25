// The daemon's builder of Go apps (DESIGN-COMPUTE.md §58.3, Q-WASM-9; CO-193), for the source that a network keeps in EVS:
// in ur the compiler inside it, as for ur go build, and in an app that runs this daemon in its own process the app's own
// one, which runs inside that process (goappbuilder's desktop.go and folder.go; owner decisions 1227, 1258).

package cli

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goappbuilder"
)

// The builder for host's Go apps until ctx ends, nil where this ur or app came without the compiler. It reads the
// library's manifest and nothing else before the first build.
func newUrGoAppBuilder(ctx context.Context, host *sidecar.Sidecar, stateDirectory string) (sidecar.GoAppBuilder, error) {
	open := openUrGoToolchain
	if urInAppArgs.Load() != nil {
		// an app starts no program, so never the compiler of an installed ur
		open = func() (*goappbuilder.DesktopToolchain, error) {
			folder, err := urInAppGoAppsFolder()
			if err != nil {
				return nil, err
			}
			return goappbuilder.OpenDesktopToolchainFolder(folder, stateDirectory)
		}
	}
	toolchain, err := open()
	if errors.Is(err, errUrGoNoToolchain) || errors.Is(err, errUrGoNotInEnclave) || errors.Is(err, goappbuilder.ErrNoDesktopToolchain) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return goappbuilder.NewDesktopGoAppBuilder(ctx, &goappbuilder.DesktopGoAppBuilderArgs{
		Toolchain: toolchain, NetworkId: host.NetworkId, StateDirectory: stateDirectory, OpenModuleSession: host.OpenGoModuleSession,
	}), nil
}
