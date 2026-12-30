//go:build !ios_extension && !sidecar_http && js

package sidecar

// The page's workspace is in memory, and a script has a /tmp of its own beside it.
const harnessShellFolderWords = "/tmp is for scripts alone, and your workspace isn't in it. "

// A script on the page writes nothing to the workspace, so it takes none of its room.
func (*HarnessScriptWorkspace) Reserve(int64) error { return nil }

// Nobody follows the page's workspace.
func (*HarnessScriptWorkspace) changed() {}
