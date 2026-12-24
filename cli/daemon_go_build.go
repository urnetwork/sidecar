// The daemon's builder of Go apps (DESIGN-COMPUTE.md §58.3, Q-WASM-9; CO-193), for the source that a network keeps in EVS:
// in ur the compiler beside it, as for ur go build, and in an app that runs this daemon in its own process the app's own
// one, which runs inside that process (goappbuilder's desktop.go and folder.go; owner decisions 1227, 1258).

package cli

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goappbuilder"
)

// The folder of the toolchain that an app ships for its daemon, "" in ur and where the app names no folder: it lies beside
// the running program then. A test names its own.
var urGoAppsFolder = func() string {
	directory := urHelperDirectory()
	if directory == "" {
		return ""
	}
	return filepath.Join(directory, "go-apps")
}

// The builder for host's Go apps until ctx ends, nil where this ur or app came without the compiler. It reads the
// library's manifest and nothing else before the first build.
func newUrGoAppBuilder(ctx context.Context, host *sidecar.Sidecar, stateDirectory string) (sidecar.GoAppBuilder, error) {
	open := openUrGoToolchain
	if folder := urGoAppsFolder(); folder != "" {
		open = func() (*goappbuilder.DesktopToolchain, error) {
			return goappbuilder.OpenDesktopToolchainFolder(folder, stateDirectory)
		}
	}
	toolchain, err := open()
	if errors.Is(err, errUrGoNoToolchain) || errors.Is(err, goappbuilder.ErrNoDesktopToolchain) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return goappbuilder.NewDesktopGoAppBuilder(ctx, &goappbuilder.DesktopGoAppBuilderArgs{
		Toolchain: toolchain, NetworkId: host.NetworkId, StateDirectory: stateDirectory, OpenModuleSession: host.OpenGoModuleSession,
	}), nil
}
