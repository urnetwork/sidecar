// §9.4's rotation of K_sock where it runs: what the verified log says left the config repo's key holders since the
// newest rotation, and the head a config writer saves for it.
//
//	covered  socket/key names the log position and the time its newest rotation stood at (SocketKeyFile.covered_n and
//	         covered_ms), 0 for the key the repo was made with, and keeps them past the overlap. A departure at an
//	         entry past the position, or an expiry past the time, is pending; positions, not clocks, order the entries
//	trigger  read off the rows of one verified state, which keep every revocation as a tombstone: a member's or a
//	         member device's removal and a compromise at once, any other holder's end batched, a covered agent's reap
//	         and an unpaired device's none. Where the config repo's own shrink (holders_shrunk_at) is newer than
//	         everything the rows explain, it is a batched one itself, so no departure is missed
//	made     a head with no socket/key, a network's from before BootstrapNetwork made one with the first head, gets one
//	         from the next head a config writer saves
//	rotate   a due rotation rides whichever head a config writer saves next, and the first head past the overlap clears
//	         the previous key (ConfigWriter.plan). The device that made the removal saves one for it at once
//	         (Sidecar.saveBridgeBlockAfter), as for the bridge block
//	who      only a device whose member may change the access policy does any of it, since the file is among the policy's
//	         (config_base_changes.go): an IT admin's writer, which folds the log, leaves it to theirs
//	watch    every such device that is on saves a head for a rotation that is still due (socket_key_watch.go)
//
// Peers learn a key from a config head they verified and by no other way: nothing here sends one, and a device with only
// the previous key finds listeners under it until the overlap ends and then reads the head that holds the new one.
//
// On every leg, with ConfigWriter: root Id, no connect type.

package sidecar

import (
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What one state asks of a head's K_sock.
type socketKeyRotation struct {
	// the head's file, checked
	file    *protocol.SocketKeyFile
	verdict *SocketKeyRotationVerdict
	// the newest pending trigger's time, 0 for none
	newestMs int64
}

// The time and body of the log's entry at a position, false for one this device does not hold.
type socketKeyEntrySource func(n uint64) (timeMs int64, body []byte, held bool)

// What left the config repo's key holders since file's newest rotation, as this state's rows say it at nowMs.
func (self *ConfigState) socketKeyTriggers(file *protocol.SocketKeyFile, nowMs int64, entryAt socketKeyEntrySource) ([]*SocketKeyTrigger, error) {
	configRepoId, named := configGenesisRepoId(self.genesis)
	if !named {
		return nil, nil
	}
	coveredN, coveredMs := file.GetCoveredN(), max(file.GetCoveredMs(), self.genesis.GetTimeMs())
	shrinkTime, held := self.shrinkTime(configRepoId)
	if !held {
		return nil, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, configRepoId)
	}
	triggers := []*SocketKeyTrigger{}
	explainedN := uint64(0)
	// notAfterMs is when the holder's own access ended without the entry, 0 for never
	add := func(event SocketKeyEvent, n uint64, notAfterMs int64) {
		if n <= coveredN {
			return
		}
		explainedN = max(explainedN, n)
		if notAfterMs != 0 && notAfterMs <= coveredMs {
			// it had expired when the newest rotation was saved
			return
		}
		// an entry this device no longer holds came at or before the repo's newest shrink
		timeMs := shrinkTime.UnixMilli()
		if entryMs, _, held := entryAt(n); held {
			timeMs = entryMs
		}
		if notAfterMs != 0 {
			timeMs = min(timeMs, notAfterMs)
		}
		triggers = append(triggers, &SocketKeyTrigger{Event: event, TimeMs: timeMs})
	}

	// Whether the Delegation that admitted row still held the key when row left at n, so its key opens what row read
	covered := func(row *bridge.SidecarRow, n uint64) bool {
		delegation := self.delegations[string(row.GetDelegationId())]
		return len(row.GetDelegationId()) != 0 && delegation != nil &&
			(delegation.GetEndedAt() == 0 || n < delegation.GetEndedAt()) &&
			(delegation.GetKeyDroppedAt() == 0 || n < delegation.GetKeyDroppedAt())
	}
	// Delegations a leaked bundle's DelegationRevoke ended, by the entry it ended at
	leaked := map[string]uint64{}
	for _, row := range self.sidecars {
		if len(row.GetDelegationId()) != 0 && row.GetParkedAt() != 0 {
			leaked[string(row.GetDelegationId())] = max(leaked[string(row.GetDelegationId())], row.GetParkedAt())
		}
		n := row.GetRevokedAt()
		if n == 0 || configRowPaired(row) {
			continue
		}
		memberId, untagged := configRowMember(row)
		switch {
		case row.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE:
			add(SocketKeyEventCompromise, n, 0)
		case untagged && self.members[memberId] == nil:
			add(SocketKeyEventMemberRemoved, n, 0)
		case configRowMemberDevice(row):
			add(SocketKeyEventMemberDeviceRemoved, n, 0)
		case row.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED && covered(row, n):
			add(SocketKeyEventCoveredAgentReap, n, row.GetNotAfter())
		default:
			add(SocketKeyEventHolderShrink, n, row.GetNotAfter())
		}
	}
	for _, member := range self.members {
		for _, binding := range member.GetBindings() {
			if binding.GetReason() == bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE {
				add(SocketKeyEventCompromise, binding.GetAt(), 0)
			}
		}
	}
	for delegationId, delegation := range self.delegations {
		n := delegation.GetKeyDroppedAt()
		if n == 0 || delegation.GetEndedAt() != 0 && delegation.GetEndedAt() < n {
			n = delegation.GetEndedAt()
		}
		event := SocketKeyEventHolderShrink
		if endedAt := delegation.GetEndedAt(); coveredN < endedAt && (leaked[delegationId] == endedAt || socketKeyLeakedBundle(endedAt, entryAt)) {
			// a leaked bundle's, though an earlier entry had dropped the Delegation's key
			event, n = SocketKeyEventCompromise, endedAt
		}
		add(event, n, delegation.GetNotAfter())
	}
	for _, suspension := range self.aclRows.GetSuspensions() {
		add(SocketKeyEventHolderShrink, suspension.GetAt(), 0)
	}
	if shrunkAt := self.ShrunkAt(configRepoId); explainedN < shrunkAt {
		add(SocketKeyEventHolderShrink, shrunkAt, 0)
	}

	expiry, expired, err := self.ExpiriesFor(configRepoId, time.UnixMilli(coveredMs), time.UnixMilli(nowMs))
	if err != nil {
		return nil, err
	}
	if expired {
		triggers = append(triggers, &SocketKeyTrigger{Event: SocketKeyEventAuthorizationExpiry, TimeMs: expiry.UnixMilli()})
	}
	return triggers, nil
}

// Whether the entry at n is a leaked bundle's DelegationRevoke, one with a since_n.
func socketKeyLeakedBundle(n uint64, entryAt socketKeyEntrySource) bool {
	_, body, held := entryAt(n)
	signed := &bridge.Signed{}
	if !held || proto.Unmarshal(body, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_DELEGATION_REVOKE {
		return false
	}
	revoke := &protocol.DelegationRevoke{}
	return proto.Unmarshal(signed.GetBody(), revoke) == nil && revoke.GetSinceN() != 0
}

// What state asks of head's K_sock at now, nil for a head with no socket/key. The time is never before the log's own,
// so a removal api has stamped is due on a device whose clock is behind. The caller holds followLock, under which the
// log's kept entries are read.
func (self *ConfigClient) socketKeyRotation(state *ConfigState, head *ConfigHead, now time.Time, settings *SocketKeyRingSettings) (*socketKeyRotation, error) {
	if !head.HasFile(ConfigHeadSocketKeyPath) {
		return nil, nil
	}
	fileBytes, err := head.ReadFile(ConfigHeadSocketKeyPath)
	if err != nil {
		return nil, err
	}
	file, err := ParseSocketKeyFile(fileBytes)
	if err != nil {
		return nil, err
	}
	log := self.configLog.Load()
	entryAt := func(n uint64) (int64, []byte, bool) {
		if log != nil {
			if kept := log.keptEntry(n); kept != nil {
				return kept.entry.GetTimeMs(), kept.entry.GetBody(), true
			}
		}
		record, err := head.recordAt(n)
		if err != nil || record == nil {
			return 0, nil, false
		}
		return record.GetTimeMs(), record.GetBody(), true
	}
	nowMs := max(now.UnixMilli(), state.timeMs)
	triggers, err := state.socketKeyTriggers(file, nowMs, entryAt)
	if err != nil {
		return nil, err
	}
	rotation := &socketKeyRotation{file: file, verdict: SocketKeyRotationDue(triggers, nowMs, settings)}
	for _, trigger := range triggers {
		if trigger.Event.Class() != SocketKeyTriggerNone {
			rotation.newestMs = max(rotation.newestMs, trigger.TimeMs)
		}
	}
	return rotation, nil
}

// next, which sidecarId's writer is about to save on state at now, with the K_sock it owes: a first one where it holds
// none, another where the rotation is due, and next itself otherwise, or where sidecarId's member may not change the
// policy's files. self is what state asks of next's file, nil where that isn't known. settles says that next's file
// stands, so a head saved for anything else clears its previous key once the overlap is over (settle).
func (self *socketKeyRotation) step(state *ConfigState, sidecarId Id, next *ConfigHead, now time.Time) (head *ConfigHead, settles bool, err error) {
	switch {
	case !configBaseMayChange(state, sidecarId, configPolicySigns):
		return next, false, nil
	case !next.HasFile(ConfigHeadSocketKeyPath):
		// no policy of a network without the file names an application's socket, so no rule changes. Two writers making one
		// at once leave one: a head is saved over the version it was read at, and the other's retry reads the first one's
		head, err = socketKeyWithFile(next, NewSocketKeyFile())
		return head, false, err
	case self == nil:
		return next, false, nil
	case self.verdict.Due:
		head, err = self.rotate(next, state.n, now)
		return head, false, err
	}
	return next, true, nil
}

// head with K_sock rotated at the log position n, for a head saved at now.
func (self *socketKeyRotation) rotate(head *ConfigHead, n uint64, now time.Time) (*ConfigHead, error) {
	rotated, err := RotateSocketKeyFile(self.file, n, max(now.UnixMilli(), self.newestMs))
	if err != nil {
		return nil, err
	}
	return socketKeyWithFile(head, rotated)
}

// head with the previous key cleared where its overlap has ended by now, else head itself.
func (self *socketKeyRotation) settle(head *ConfigHead, now time.Time, settings *SocketKeyRingSettings) (*ConfigHead, error) {
	settled, changed, err := SettleSocketKeyFile(self.file, now.UnixMilli(), settings)
	if err != nil || !changed {
		return head, err
	}
	return socketKeyWithFile(head, settled)
}

// head with file as its socket/key.
func socketKeyWithFile(head *ConfigHead, file *protocol.SocketKeyFile) (*ConfigHead, error) {
	fileBytes, err := MarshalSocketKeyFile(file)
	if err != nil {
		return nil, err
	}
	return head.WithFile(ConfigHeadSocketKeyPath, fileBytes)
}

// The first time after nowMs a sidecar's or a Delegation's access ends by itself, 0 for none: no later than the first
// expiry of a config key holder, which a covered agent's end is not.
func (self *ConfigState) nextSocketKeyExpiry(nowMs int64) int64 {
	expiryMs := int64(0)
	next := func(notAfterMs int64) {
		if nowMs < notAfterMs && (expiryMs == 0 || notAfterMs < expiryMs) {
			expiryMs = notAfterMs
		}
	}
	for _, row := range self.sidecars {
		if row.GetRevokedAt() == 0 {
			next(row.GetNotAfter())
		}
	}
	for _, delegation := range self.delegations {
		if delegation.GetEndedAt() == 0 {
			next(delegation.GetNotAfter())
		}
	}
	return expiryMs
}

// The record this head's folds hold for the log's entry at n, nil for one none of them holds.
func (self *ConfigHead) recordAt(n uint64) (*protocol.ConfigRecord, error) {
	for i, shape := range self.folds {
		if n <= shape.after || shape.foldedThrough < n {
			continue
		}
		fold, err := self.foldAt(uint64(i) + 1)
		if err != nil {
			return nil, err
		}
		for _, record := range fold.GetRecords() {
			if record.GetN() == n {
				return record, nil
			}
		}
	}
	return nil, nil
}
