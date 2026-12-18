//go:build !ios_extension && !sidecar_http && js

// The bundled local git workspace is absent in browsers.

package sidecar

import "context"

// A browser has no local repositories to copy into a writer's workspace.
func (self *harnessAgent) copyParentBranches(ctx context.Context, parent *harnessAgent) error {
	return nil
}

// No local git branches can arise on this platform.
func (self *harnessAgent) publishBranches(ctx context.Context) []harnessChildReport {
	return nil
}
