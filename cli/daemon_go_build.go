// The daemon's builder of Go apps (DESIGN-COMPUTE.md §58.3, Q-WASM-9; CO-193): the compiler beside ur, as for ur go build,
// for the source that a network keeps in EVS (goappbuilder's desktop.go).

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goappbuilder"
)

// The builder for host's Go apps until ctx ends, nil where this ur came without the compiler. It reads the library's
// list of files and nothing else before the first build.
func newUrGoAppBuilder(ctx context.Context, host *sidecar.Sidecar, stateDirectory string) (sidecar.GoAppBuilder, error) {
	toolchain, err := openUrGoToolchain()
	if errors.Is(err, errUrGoNoToolchain) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return goappbuilder.NewDesktopGoAppBuilder(ctx, &goappbuilder.DesktopGoAppBuilderArgs{
		Toolchain: toolchain, NetworkId: host.NetworkId, StateDirectory: stateDirectory, OpenModuleSession: host.OpenGoModuleSession,
	}), nil
}
