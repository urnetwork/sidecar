//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

// McpSkillScope is the daemon's local home, state directory and instance for skill instructions.
func (self *Daemon) McpSkillScope() (home string, stateDirectory string, instance string) {
	return self.home(), self.settings.StateDirectory, self.settings.Instance
}
