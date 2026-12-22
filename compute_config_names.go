//go:build !ios_extension && !sidecar_http

// The model exit selector and the native spend view use the same verified
// names, including the names a page can use to choose a device (§30.8).
package sidecar

import (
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
	head := client.heldHead(state)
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
