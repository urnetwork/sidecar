//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Terminal-local searches run in the caller process. A daemon must never
// open the terminal's paths on a caller's behalf.
package sidecar

import (
	"context"
	"os"
	"strings"
)

// Search under the terminal's current directory. A nil result without
// an error asks the terminal to forward the argv to the selected daemon.
// A sparse clone of ur git's asks the daemon for the files it left
// unfetched, and for nothing else (rg_sparse.go).
func RgLocal(ctx context.Context, in *RgArgs, ask RgSparseAsk) (*RgResult, error) {
	if in == nil {
		return nil, ErrSearchRequest
	}
	args, _, err := rgParseOperandArgs(in.Args, defaultRgArgsSettings(), true)
	if err == nil && args != nil {
		for _, name := range args.Paths {
			if strings.HasPrefix(name, "ur://") {
				return nil, nil
			}
		}
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	settings := DefaultHarnessSettings()
	workspace := &harnessWorkspace{root: root, capByteCount: settings.WorkspaceDesktopByteCount}
	tool := &harnessRgTool{local: workspace, host: &rgSparseTerminalHost{dir: dir, ask: ask}, settings: settings, search: defaultHarnessRgSettings(), apart: true}
	return tool.searchArgs(ctx, in)
}
