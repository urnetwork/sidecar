//go:build !ios_extension && !sidecar_http && js

package sidecar

// The page's workspace is in memory, and a script has a /tmp of its own beside it.
const harnessShellFolderWords = "/tmp is for scripts alone, and your workspace isn't in it. "

// Always allows it: the page counts no bytes here ahead of a write.
func (*HarnessScriptWorkspace) Reserve(int64) error { return nil }

// Notes nothing: the page counts no files.
func (*HarnessScriptWorkspace) Writing(string) (done func()) { return func() {} }

// Does nothing on a page, which has no count or names to read again after a script.
func (*HarnessScriptWorkspace) changed() {}
