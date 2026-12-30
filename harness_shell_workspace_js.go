//go:build !ios_extension && !sidecar_http && js

package sidecar

// The page's workspace is in memory, and a script has a /tmp of its own beside it.
const harnessShellFolderWords = "/tmp is for scripts alone, and your workspace isn't in it. "

func (*HarnessScriptWorkspace) Reserve(int64) error { return nil }

func (*HarnessScriptWorkspace) changed() {}
