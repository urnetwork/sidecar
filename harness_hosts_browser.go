//go:build !ios_extension && !sidecar_http && js

package sidecar

// The browser has no daemon and never advertises native capacity.
func (self *Sidecar) harnessHostsOpener(harness *Harness) func(*HarnessHostPool) *HarnessHostPool {
	return nil
}
