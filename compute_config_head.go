//go:build !ios_extension && !sidecar_http

// The cached display names and state must describe the same head
// on native devices and on the page.
package sidecar

import "bytes"

// The verified config state and the head its base names, cached on this device, for the config's names; false while
// either is not held, or the log is forked.
func (self *Sidecar) computeConfigHead() (*ConfigState, *ConfigHead, bool) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority.client == nil || authority.client.Fork() != nil {
		return nil, nil, false
	}
	client := authority.client
	state := client.State()
	if state == nil || state.Base() == nil {
		return nil, nil, false
	}
	base := state.Base()
	var head *ConfigHead
	if held := client.localHead.Load(); held != nil && base.GetConfigVersion() == held.version && bytes.Equal(base.GetConfigHeadSha256(), held.chain[:]) {
		head = held.head
	} else if client.args != nil {
		if local, ok := client.args.Heads.(interface {
			CachedConfigHead(uint64, []byte) *ConfigHead
		}); ok {
			head = local.CachedConfigHead(base.GetConfigVersion(), base.GetConfigHeadSha256())
		}
	}
	return state, head, head != nil
}
