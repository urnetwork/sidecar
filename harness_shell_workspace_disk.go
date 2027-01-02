//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Where a script finds its agent's workspace, for the shell's description.
const harnessShellFolderWords = "/tmp is your workspace, the folder of your other tools and of git's clones. "

// Takes room for byteCount more bytes, counting the folder anew before it says that there is none.
func (self *HarnessScriptWorkspace) Reserve(byteCount int64) error {
	if self.workspace == nil {
		return nil
	}
	if err := self.workspace.countUsage(false); err != nil {
		return err
	}
	if _, ok := self.workspace.usage.take(byteCount, self.workspace.capByteCount); ok {
		return nil
	}
	if err := self.workspace.countUsage(true); err != nil {
		return err
	}
	if _, ok := self.workspace.usage.take(byteCount, self.workspace.capByteCount); !ok {
		return ErrHarnessWorkspaceFull
	}
	return nil
}

// Notes that the script has the file name open to write, until done.
func (self *HarnessScriptWorkspace) Writing(name string) (done func()) {
	if self.workspace == nil {
		return func() {}
	}
	return self.workspace.usage.writes(name)
}

// Called once the script ended: where it changed files, the size and the names are read again before their next use.
func (self *HarnessScriptWorkspace) changed() {
	if self != nil && self.wrote.Load() {
		self.workspace.wroteBehind()
	}
}
