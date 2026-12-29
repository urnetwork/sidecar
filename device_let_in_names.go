//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Says of rows at one state what let each device in, with the names that this device's config head gives.
func (self *Sidecar) deviceLetIns() func(row *bridge.SidecarRow) *DeviceLetIn {
	state, head, _ := self.computeConfigHead()
	return state.deviceLetIns(head, self.statementTime().UnixMilli())
}

// Says of rows what let each device in, judged at this state and with the names of head, the one its newest base names; nil for none held.
func (self *ConfigState) deviceLetIns(head *ConfigHead, nowMs int64) func(row *bridge.SidecarRow) *DeviceLetIn {
	if self == nil {
		return func(row *bridge.SidecarRow) *DeviceLetIn { return nil }
	}
	emails, tagNames, keyNames := map[Id]string{}, map[Id]string{}, map[string]string{}
	if head != nil {
		// a name is for a person to read: a file that doesn't read leaves its names out
		resolve, table := &protocol.ConfigResolution{}, &protocol.ConfigAtomTable{}
		if err := aclSaveDecode(head, ConfigHeadResolvePath, resolve); err == nil {
			for _, row := range resolve.GetMembers() {
				emails[configIdOrZero(row.GetMemberId())] = row.GetEmail()
			}
		}
		if err := aclSaveDecode(head, ConfigHeadTagsPath, table); err == nil {
			for _, atom := range table.GetAtoms() {
				tagNames[configIdOrZero(atom.GetAtomId())] = atom.GetName()
			}
		}
		if named, err := head.authKeysNamed(); err == nil {
			for _, key := range named {
				if len(key.DelegationId) != 0 {
					keyNames[string(key.DelegationId)] = key.Name
				}
			}
		}
	}
	return func(row *bridge.SidecarRow) *DeviceLetIn {
		letIn := self.deviceLetIn(row, nowMs)
		if letIn == nil {
			return nil
		}
		if letIn.MemberId != nil {
			letIn.Person = emails[*letIn.MemberId]
		}
		if letIn.Way == DeviceLetInKey {
			letIn.KeyName = keyNames[string(letIn.DelegationId)]
			for _, tagId := range row.GetTagIds() {
				if name := tagNames[configIdOrZero(tagId)]; letIn.Role == "" {
					letIn.Role = name
				}
			}
		}
		return letIn
	}
}
