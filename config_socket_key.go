//go:build !ios_extension

// §9.4's K_sock as a config writer keeps it in the config repo's socket/key (§8.8; socket_key_ring.go has the file's
// rules, the rotation's classes and its times). WithSocketKey is the step a writer's plan runs on the head it is about to
// save (ConfigWriterArgs.SocketKey), whatever saves it:
//
//	made      where the head holds no file, a network's from before BootstrapNetwork made one with the first head. No
//	          policy of such a network names an application's socket, which compiles under K_sock alone, so no rule
//	          changes. Two writers making one at once leave one: a head is saved over the version it was read at, and the
//	          other's retry reads the first one's
//	rotated   where somebody who held K_sock has left since it was drawn: a member, a member device or what a compromise
//	          retires at once, other departures and expiries 24 h after the first (SocketKeyRotationDue)
//	settled   where the overlap of the last rotation is over, its previous key cleared (SettleSocketKeyFile)
//
// Only a device whose member may change the access policy does any of it, since the file is among the policy's
// (config_base_changes.go): an IT admin's writer, which folds the log, leaves it to theirs.
//
// Who held K_sock is who holds the config repo's key (§10.5's KeyHolders), so its shrinks and expiries, which the
// verified log gives every reader alike (config_coverage.go), are the triggers. What the key in the file covers is read
// from the push that brought it, by the authorization position that push is signed at (configHeadFile.pushedAt): evs
// takes a push only under a generation that covers every shrink up to there, so nobody who had left by then could open
// it. The file's own rotated_at_ms can't say it, since the head that settles the file clears it, and a writer's clock
// may run ahead of the log's. A ref that doesn't say where a push was signed, a test's, is judged by rotated_at_ms, and
// by the newest base once that is cleared, before which every head was due the same step.
//
// A file no rule allows is left as it is: every reader refuses the names under it already, and what put it there is not
// known here. On every leg but the iPhone extension's, whose forwarder has no writer; no connect type. The key's draw
// calls testHookSecret (newSocketKey).

package sidecar

import (
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many departures a writer looks at one by one, each on the states around it, before it judges the rest by the rows
// alone (socketKeyTriggers): a network whose agents come and go by the thousand makes no head wait for them.
const socketKeyDepartureMaxCount = 64

// ConfigWriterArgs.SocketKey: see the file header. now is the writer's clock; the log's own time stands where that is
// later, so a clock that runs behind delays no rotation.
func WithSocketKey(state *ConfigState, head *ConfigHead, sidecarId Id, now time.Time) (*ConfigHead, error) {
	if head == nil {
		return head, nil
	}
	if state == nil {
		return nil, errors.New("socket key: no state")
	}
	if !configBaseMayChange(state, sidecarId, configPolicySigns) {
		return head, nil
	}
	next := func(file *protocol.SocketKeyFile) (*ConfigHead, error) {
		data, err := MarshalSocketKeyFile(file)
		if err != nil {
			return nil, err
		}
		return head.WithFile(ConfigHeadSocketKeyPath, data)
	}
	if !head.HasFile(ConfigHeadSocketKeyPath) {
		return next(NewSocketKeyFile())
	}
	data, err := head.fileBytes(ConfigHeadSocketKeyPath)
	if err != nil {
		return nil, err
	}
	file, err := ParseSocketKeyFile(data)
	if err != nil {
		return head, nil
	}
	settings := DefaultSocketKeyRingSettings()
	nowMs := max(now.UnixMilli(), state.TimeMs())
	cover, err := socketKeyCoverOf(state, head, file)
	if err != nil {
		return nil, err
	}
	if SocketKeyRotationDue(socketKeyTriggers(state, cover, nowMs), nowMs, settings).Due {
		// no trigger is later than nowMs, so the rotation covers each
		rotated, err := RotateSocketKeyFile(file, nowMs)
		if err != nil {
			return nil, err
		}
		return next(rotated)
	}
	settled, changed, err := SettleSocketKeyFile(file, nowMs, settings)
	if err != nil {
		return nil, err
	}
	if !changed {
		return head, nil
	}
	return next(settled)
}

// Who the current key was drawn without: everybody who had left by the log's position n, and, where the ref doesn't
// say at which position the key was pushed, by rotatedAtMs too.
type socketKeyCover struct {
	n uint64
	// n's time, 0 where nothing here keeps it: then everything since counts as long ago, which rotates sooner
	timeMs      int64
	rotatedAtMs int64
}

// Whether the key was drawn after a departure at n, whose time is timeMs.
func (self *socketKeyCover) covers(n uint64, timeMs int64) bool {
	return n <= self.n || timeMs <= self.rotatedAtMs
}

// The time from which a departure is not covered.
func (self *socketKeyCover) sinceMs() int64 {
	return max(self.timeMs, self.rotatedAtMs)
}

// What the file's current key covers, by the push that brought it: the one that last wrote the file where that holds a
// previous key, a rotation's, or where no other wrote it before, and else the one before, since the last only settled it.
func socketKeyCoverOf(state *ConfigState, head *ConfigHead, file *protocol.SocketKeyFile) (*socketKeyCover, error) {
	pushedAt := head.files[ConfigHeadSocketKeyPath].pushedAt
	if len(pushedAt) == 0 {
		cover := &socketKeyCover{rotatedAtMs: file.GetRotatedAtMs()}
		if state.base != nil {
			cover.n, cover.timeMs = state.base.n, state.base.timeMs
		}
		return cover, nil
	}
	cover := &socketKeyCover{n: pushedAt[len(pushedAt)-1]}
	if len(file.GetPreviousKey()) == 0 {
		cover.n = pushedAt[0]
	}
	if cover.n == 0 {
		// the network's first head, signed at its Genesis
		cover.timeMs = state.genesis.GetTimeMs()
		return cover, nil
	}
	if kept := state.keptEntryAt(cover.n); kept != nil {
		cover.timeMs = kept.entry.GetTimeMs()
		return cover, nil
	}
	timeMs, _, err := head.recordTimeMs(cover.n)
	if err != nil {
		return nil, err
	}
	cover.timeMs = timeMs
	return cover, nil
}

// What has left the config repo's key holders since cover, for SocketKeyRotationDue: each shrink of the log, newest
// first, up to the first that rotates at once, which decides alone, and the first expiry by nowMs. A shrink this device
// no longer keeps the states around, or past socketKeyDepartureMaxCount, is judged by the rows: at once where they show a
// member device's removal or a compromise since cover, and else as a batched one from cover's time on, so that it waits
// no longer than the first of them would and no two rotations come closer than the batch's 24 h.
func socketKeyTriggers(state *ConfigState, cover *socketKeyCover, nowMs int64) []*SocketKeyTrigger {
	triggers := []*SocketKeyTrigger{}
	configRepoId, named := configGenesisRepoId(state.genesis)
	if !named {
		return triggers
	}
	shrink := func(state *ConfigState) (uint64, int64) {
		shrinkTime, _ := state.shrinkTime(configRepoId)
		return state.ShrunkAt(configRepoId), shrinkTime.UnixMilli()
	}
	n, timeMs := shrink(state)
	for count := 0; !cover.covers(n, timeMs); count += 1 {
		before, after, kept := (*ConfigState)(nil), (*ConfigState)(nil), (*configKeptEntry)(nil)
		if count < socketKeyDepartureMaxCount {
			before, after, kept = state.around(n)
		}
		if kept == nil {
			trigger := &SocketKeyTrigger{Event: SocketKeyEventHolderShrink, TimeMs: cover.sinceMs()}
			if socketKeyRowsShowRemoval(state, cover.n, n) {
				trigger = &SocketKeyTrigger{Event: SocketKeyEventMemberDeviceRemoved, TimeMs: timeMs}
			}
			triggers = append(triggers, trigger)
			break
		}
		trigger := &SocketKeyTrigger{Event: socketKeyShrinkEvent(before, after, kept, configRepoId), TimeMs: timeMs}
		triggers = append(triggers, trigger)
		if trigger.Event.Class() == SocketKeyTriggerImmediate {
			break
		}
		n, timeMs = shrink(before)
	}
	expiry, expired, err := state.ExpiriesFor(configRepoId, time.UnixMilli(cover.sinceMs()), time.UnixMilli(nowMs))
	switch {
	case err != nil:
		// holders that don't compute are no holders to rely on: as a departure since cover
		triggers = append(triggers, &SocketKeyTrigger{Event: SocketKeyEventHolderShrink, TimeMs: cover.sinceMs()})
	case expired:
		triggers = append(triggers, &SocketKeyTrigger{Event: SocketKeyEventAuthorizationExpiry, TimeMs: expiry.UnixMilli()})
	}
	return triggers
}

// S(n-1), S(n) and the entry between them, all nil where this log no longer keeps one of them.
func (self *ConfigState) around(n uint64) (*ConfigState, *ConfigState, *configKeptEntry) {
	kept := self.keptEntryAt(n)
	if kept == nil {
		return nil, nil, nil
	}
	before, held := self.history.stateAt(n - 1)
	if !held {
		return nil, nil, nil
	}
	after, held := self.history.stateAt(n)
	if !held {
		return nil, nil, nil
	}
	return before, after, kept
}

// The class of a shrink of the config repo's holders at kept, between before and after (§9.4): a member's removal, a
// compromise, a member device that left, a suspended one's too, or another holder's departure. Holders that don't
// compute rotate at once.
func socketKeyShrinkEvent(before *ConfigState, after *ConfigState, kept *configKeptEntry, configRepoId Id) SocketKeyEvent {
	effects := configEntryEffects(kept.statement, kept.activations)
	for _, effect := range effects {
		if _, removes := effect.body.(*bridge.MemberRevoke); removes {
			return SocketKeyEventMemberRemoved
		}
	}
	retired := configCompromisesOf(effects)
	if len(retired.sidecarIds) != 0 || len(retired.memberIds) != 0 || len(retired.delegationIds) != 0 {
		return SocketKeyEventCompromise
	}
	at := time.UnixMilli(kept.entry.GetTimeMs())
	beforeHolders, err := KeyHolders(before, configRepoId, at)
	if err != nil {
		return SocketKeyEventMemberDeviceRemoved
	}
	afterHolders, err := KeyHolders(after, configRepoId, at)
	if err != nil {
		return SocketKeyEventMemberDeviceRemoved
	}
	for _, holder := range beforeHolders.Dropped(afterHolders) {
		switch holder.Kind {
		case GkmHolderAgent, GkmHolderDelegation, GkmHolderForwarding:
		default:
			// a member device, or a member's recovery key
			return SocketKeyEventMemberDeviceRemoved
		}
	}
	return SocketKeyEventHolderShrink
}

// Whether the rows show a member device's revocation, or a compromise's, in (after, through]: what is left to judge a
// departure by once the log no longer keeps its entry.
func socketKeyRowsShowRemoval(state *ConfigState, after uint64, through uint64) bool {
	within := func(n uint64) bool { return after < n && n <= through }
	for _, row := range state.sidecars {
		if within(row.GetParkedAt()) || within(row.GetRevokedAt()) &&
			(configRowMemberDevice(row) || row.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE) {
			return true
		}
	}
	return false
}
