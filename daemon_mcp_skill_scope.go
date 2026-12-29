//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package sidecar

// The daemon's local home, state directory and instance, the scope whose seals the MCP server's skill instructions
// read.
func (self *Daemon) McpSkillScope() (home string, stateDirectory string, instance string) {
	return self.home(), self.settings.StateDirectory, self.settings.Instance
}
