//go:build !ios_extension && !sidecar_http

// The model exit selector and the native spend view use the same verified
// names, including the names a page can use to choose a device (§30.8).
package sidecar

import (
	"bytes"
	"context"
)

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

// The client names the config's head gives (§7.7).
func (self *Sidecar) computeConfigSidecarNames(ctx context.Context) (map[Id]string, error) {
	state, head, ok := self.computeConfigHead()
	if !ok {
		return map[Id]string{}, nil
	}
	table, err := head.Names()
	if err != nil {
		return nil, err
	}
	return ConfigNames(table, state.Rows().GetSidecars(), state.TeamScopeLabels())
}

// The names of the devices the config names, for Devices. Its list is made without them where the head is not held
// here: a name is for people, and nothing waits for one.
func (self *Sidecar) deviceNames() map[Id]string {
	names, err := self.computeConfigSidecarNames(context.Background())
	if err != nil {
		return nil
	}
	return names
}
