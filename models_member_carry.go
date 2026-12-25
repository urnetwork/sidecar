//go:build !ios_extension && !sidecar_http && !js

// What a person keeps of a device's notes and settings when they remove it. From the removal on, none of its versions
// count (QD-1392), so that a stolen device's last change goes with it. Where the person says so, this device writes them
// again under its own name.
//
//	notes     whole. Memory stays off where it is off without the device
//	settings  a value alone that counts without the device too, as the strictest of what was read
//	          (models_member_unconfirmed.go): the person's word makes it their own. Everything else the device changed
//	          is named for them to set again, and not written
//
// Nothing is written where another device wrote over the removed one's version meanwhile: what counts then is that.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// The state this device reads by still holds the device that is removed.
var errMemberFileCarryEarly = errors.New("the removal is not in the state yet")

// A place's judgements as they are once deviceId is removed.
type memberConfigAuthorityWithout struct {
	MemberHarnessConfigAuthority
	deviceId Id
}

// The removed device counts as no writer.
func (self *memberConfigAuthorityWithout) ConfigWriter(sidecarId Id, memberId Id) bool {
	return sidecarId != self.deviceId && self.MemberHarnessConfigAuthority.ConfigWriter(sidecarId, memberId)
}

// The removed device still counts as the member's own.
func (self *memberConfigAuthorityWithout) OwnDevice(sidecarId Id, memberId Id) bool {
	if sidecarId == self.deviceId {
		return true
	}
	own, ok := self.MemberHarnessConfigAuthority.(memberHarnessConfigOwnDevices)
	return ok && own.OwnDevice(sidecarId, memberId)
}

// The first admission among the devices that count today: without one of them it is no earlier.
func (self *memberConfigAuthorityWithout) ConfigWritersSince(memberId Id) uint64 {
	if admissions, ok := self.MemberHarnessConfigAuthority.(memberHarnessConfigAdmissions); ok {
		return admissions.ConfigWritersSince(memberId)
	}
	return 0
}

// One of the member's files, whose newest version deviceId wrote.
type memberFileCarry struct {
	deviceId Id
	path     string
	read     *MemberHarnessConfigRead
}

// The file at path as a removal of deviceId would leave it behind, nil where what counts is the same without it.
func (self *MemberHarnessConfig) readCarry(ctx context.Context, place *memberHarnessConfigPlace, path string, deviceId Id) (*memberFileCarry, error) {
	read, err := self.readFileAt(ctx, place, path)
	if err != nil || read.Source != MemberHarnessConfigSourceFile || read.WriterSidecarId != deviceId {
		return nil, err
	}
	after := *place
	after.authority = &memberConfigAuthorityWithout{MemberHarnessConfigAuthority: place.authority, deviceId: deviceId}
	after.isDraft = true
	without, err := self.readFileAt(ctx, &after, path)
	if err != nil {
		return nil, err
	}
	carry := &memberFileCarry{deviceId: deviceId, path: path, read: read}
	if path == harnessMemoryPath {
		notes, _ := read.Key("memory")
		other, _ := without.Key("memory")
		if harnessJsonSame(notes, other) {
			return nil, nil
		}
		return carry, nil
	}
	// what the removal alone puts to the person isn't the device's
	if edits, setAgain := carry.settings(without.file()); len(edits) == 0 && len(setAgain) == 0 {
		return nil, nil
	}
	return carry, nil
}

// Whether the file, as it counts now, holds what the device wrote already, another device having written over it.
func (self *memberFileCarry) overtaken(now *MemberHarnessConfigRead) (bool, error) {
	if now.WriterSidecarId == self.deviceId && now.Version != 0 {
		return false, errMemberFileCarryEarly
	}
	return self.read.Version < now.Version, nil
}

// The device's notes in place of what memory holds.
func (self *memberFileCarry) notes(memory *HarnessMemory) error {
	kept, err := harnessReadMemory(self.read)
	if err != nil {
		return err
	}
	memory.Entries, memory.Disabled = kept.Entries, memory.Disabled || kept.Disabled
	return nil
}

// The edits that carry the device's settings into now, and the names of what it changed besides, in order. now says of
// each setting what counts without the device: where that is the device's own value, the person's word keeps it.
func (self *memberFileCarry) settings(now *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, []string) {
	edits, setAgain := []*MemberHarnessConfigEdit{}, []string{}
	compare := func(path ...string) {
		name := strings.Join(path, ".")
		value, _ := self.read.Key(path...)
		current, _ := now.Key(path...)
		entry := now.unconfirmed(name)
		switch isSame := harnessJsonSame(value, current); {
		case isSame && entry == nil:
		case isSame && !entry.Ask:
			edits = append(edits, &MemberHarnessConfigEdit{Path: path, Value: value})
		default:
			setAgain = append(setAgain, name)
		}
	}
	for _, setting := range memberSettings {
		compare(setting.path...)
	}
	for _, path := range memberOtherSettings(self.read, now) {
		compare(path...)
	}
	slices.Sort(setAgain)
	return edits, setAgain
}
