//go:build !ios_extension && !sidecar_http

// What a member saves that every one of their agents follows from then on: the standing instructions, a remembered
// text, memory switched on again, and defaults that let an agent take more time or more runs. In a browser each such
// save takes the person's presence key once (owner decision 1179), since whoever runs the page could save it otherwise:
//
//	asked     over the vault, the save and its exact content, once the value it replaces was read and found to be the
//	          editor's; a save that changes nothing, erases what is remembered, switches memory off or lowers a default
//	          asks nothing. Another text always asks, also an empty one: the instructions and a remembered text can hold
//	          limits that the person set for their agents, and without them an agent does more
//	once      a save that lost a race to another write is applied again with the same content, under the same approval
//	bound     the ceremony ends with the owner the save writes through, and the write's own checks follow it: the
//	          identity, the config pin and the follower, before and after the signature and at each send
//
// An app and ur ask for none here: their own confirmation stands before the save. They are asked where they hand a
// step over.

package sidecar

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A save the person confirms, by the name a host tells them what it is with.
type HarnessSave string

const (
	// The standing instructions' text, also an empty one.
	HarnessSaveInstructions HarnessSave = "instructions"
	// A remembered text the person changed.
	HarnessSaveMemoryText HarnessSave = "memory_text"
	// Memory, switched on again.
	HarnessSaveMemoryOn HarnessSave = "memory_on"
	// Defaults that let an agent start more runs beside each other.
	HarnessSaveParallel HarnessSave = "parallel_defaults"
	// Defaults that let an agent work longer.
	HarnessSaveDeadline HarnessSave = "deadline_defaults"
)

// The local domain of a save's presence check, and its body's version. Nothing signed under it leaves the device.
const (
	harnessSavePurpose = "harness-save"
	harnessSaveVersion = 1
)

// One save: who confirmed it, what it is, and whether it needs the person's presence over the value it replaces, which
// one that doesn't read always does.
type harnessSaving struct {
	args    *MemberHarnessConfigUpdateArgs
	save    HarnessSave
	content []byte
	needed  func(read *MemberHarnessConfigRead) bool
}

// The save's step for the person's presence, nil where the host hands none over.
func (self *harnessSaving) presence(ctx context.Context) SidecarPresenceCheck {
	if self == nil || self.args == nil || self.args.Presence == nil {
		return nil
	}
	return self.args.Presence(ctx, self.save)
}

// Whether the host that saves has the person's presence checked: a browser always, any other where it hands a step over.
func (self *harnessSaving) checked(browser bool) bool {
	return browser || self != nil && self.args != nil && self.args.Presence != nil
}

// change, confirmed with the person's presence once where the save needs it. Every retry runs it again over the newest
// value; what was confirmed is the content, which no retry changes. A save nobody declared writes nothing in a browser.
func (self *Sidecar) confirmHarnessSave(ctx context.Context, browser bool, saving *harnessSaving, change MemberHarnessConfigChange) MemberHarnessConfigChange {
	if !saving.checked(browser) {
		return change
	}
	confirmed := false
	return func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if saving == nil {
			return nil, fmt.Errorf("%w: a browser saves only what the person confirmed", ErrHarnessConfigRefused)
		}
		edits, err := change(read)
		if err != nil || len(edits) == 0 || confirmed || !saving.needed(read) {
			return edits, err
		}
		if err := self.checkHarnessSavePresence(ctx, read.VaultId, saving); err != nil {
			return nil, err
		}
		confirmed = true
		return edits, nil
	}
}

// Has a live presence key of this device's member confirm the save's bytes. ErrSidecarActPresence for everything else.
func (self *Sidecar) checkHarnessSavePresence(ctx context.Context, vaultId Id, saving *harnessSaving) error {
	authority, identity, own, err := (&ApprovalApprover{sidecar: self}).standing()
	if err != nil {
		return err
	}
	if _, err := self.presenceCountersignature(harnessSavePurpose, bridge.SignedType_SIGNED_HUMAN_INPUT,
		harnessSaveBody(identity.NetworkId, own.MemberId, vaultId, saving), saving.presence(ctx),
		approverPresenceKey(authority, identity, own)); err != nil {
		return err
	}
	// an answer can overtake the end of what it was asked for
	return ctx.Err()
}

// The version, the network, the member and the vault, each fixed in size, then the save's name after its size, then the
// content.
func harnessSaveBody(networkId, memberId, vaultId Id, saving *harnessSaving) []byte {
	body := []byte{harnessSaveVersion}
	body = append(body, networkId.Bytes()...)
	body = append(body, memberId.Bytes()...)
	body = append(body, vaultId.Bytes()...)
	body = binary.BigEndian.AppendUint32(body, uint32(len(saving.save)))
	body = append(body, saving.save...)
	return append(body, saving.content...)
}

// Every changed text needs the person.
func harnessSaveAlways(read *MemberHarnessConfigRead) bool {
	return true
}

// More runs beside each other than the stored defaults allow.
func (self HarnessParallelDefaults) raises(from HarnessParallelDefaults) bool {
	hedges := map[HarnessHedge]int{HarnessHedgeOff: 0, HarnessHedgeAuto: 1, HarnessHedgeOn: 2}
	starts := map[HarnessWhenBusy]int{HarnessWhenBusyQueue: 0, HarnessWhenBusyAuto: 1, HarnessWhenBusyNew: 2}
	return hedges[from.Hedge] < hedges[self.Hedge] || starts[from.WhenBusy] < starts[self.WhenBusy]
}

// More time than the stored defaults allow, for a run or for what an agent may ask for.
func (self HarnessDeadlineDefaults) raises(from HarnessDeadlineDefaults) bool {
	return from.DefaultMinutes < self.DefaultMinutes || from.ProposalCapMinutes < self.ProposalCapMinutes
}
