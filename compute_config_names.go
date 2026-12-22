//go:build !ios_extension && !sidecar_http

// The model exit selector and the native spend view use the same verified
// names, including the names a page can use to choose a device (§30.8).
package sidecar

import (
	"bytes"
	"context"

	"github.com/urnetwork/sidecar/protocol"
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

// The email of each member the config's resolution names, from the verified head this device holds.
func (self *Sidecar) configMemberEmails() map[Id]string {
	emails := map[Id]string{}
	state, head, ok := self.computeConfigHead()
	if !ok {
		return emails
	}
	resolve := &protocol.ConfigResolution{}
	if err := aclSaveDecode(head, ConfigHeadResolvePath, resolve); err != nil {
		return emails
	}
	for _, row := range resolve.GetMembers() {
		if memberId, err := IdFromBytes(row.GetMemberId()); err == nil && state.Member(memberId) != nil {
			emails[memberId] = row.GetEmail()
		}
	}
	return emails
}
