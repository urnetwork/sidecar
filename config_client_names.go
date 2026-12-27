//go:build !ios_extension

package sidecar

// §7.7's client names over a config client's verified state, for the device lists a person reads. The iOS extension,
// which shows no list, builds without them, and its authority then lists its devices unnamed.

import (
	"maps"
	"slices"
)

var _ SidecarClientNameAuthority = (*ConfigAuthority)(nil)

// SidecarClientNameAuthority over the head the newest state's base names.
func (self *ConfigAuthority) ClientNames() map[Id]string {
	state := self.client.State()
	if state == nil {
		return nil
	}
	return self.client.clientNames(state)
}

// The client name of each sidecar state holds that has one (§7.7), from the head its newest base names. Nil while this
// device does not hold that head, or where its table does not read: a name is for a person to read, and nothing is
// decided by it.
func (self *ConfigClient) clientNames(state *ConfigState) map[Id]string {
	head := self.heldHead(state)
	if head == nil {
		return nil
	}
	return configHeadClientNames(head, state)
}

// clientNames from head, the one state's newest base names.
func configHeadClientNames(head *ConfigHead, state *ConfigState) map[Id]string {
	table, err := head.Names()
	if err != nil {
		return nil
	}
	names, err := ConfigNames(table, slices.Collect(maps.Values(state.sidecars)), state.TeamScopeLabels())
	if err != nil {
		return nil
	}
	return names
}
