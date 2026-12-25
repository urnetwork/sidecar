// The reading of the vault before a member removes a device of its own (owner decision 1125; RECORD.md section 5.5's old
// pin row). What the device wrote is judged in full by a device that reads it while the device still stands. Read after
// the removal, by a device that never held the state it was written at, it stays unchecked. So RevokeDevicePlan reads
// the vault to its end first, and keeps what it judged there. The word it gives to the devices after it follows the
// removal, whose position it names (record_judged_word.go).
//
// The removal comes first all the same: it waits at most vaultReadTimeout, and a vault that can't be read holds it up
// no longer. DeviceRevocation.VaultRead says which of the two it was.
//
// Every leg: where the leg opens no record, nothing is read.

package sidecar

import (
	"context"
	"time"
)

// When the device that a removal names last changed the member's notes and settings that count now, 0 where they stand
// the same without it: what an app asks "Keep the notes and settings from <device>?" with.
type DeviceRevokeKeep struct {
	MemoryMillis int64
	ConfigMillis int64
}

// What RevokeDeviceKeeping kept.
type DeviceRevokeKept struct {
	// The notes, and the settings, of the device count on, as this device's own. True as well where the device had
	// changed none.
	Memory bool
	Config bool
	// What isn't kept yet is still being saved: this device holds the person's answer and what they were shown, and
	// writes it once the removal is in its state (DeviceRevokesSaving).
	Saving bool
	// The settings the device changed that were not kept, since they are wider than the default or than what counts
	// without it, each by its path in the file, models.allow for one.
	SetAgain []string
}

// When the next pass looks at the answers a device holds (identity_revoke_answer.go), under the plans' lock.
type sidecarRevokeKeeping struct {
	isRunning bool
	// no answer is left
	isDone bool
	next   time.Time
	wait   time.Duration
	// ends the wait for next
	stopWake func()
	// the devices whose removal this device signs now, which looks at their answers itself
	signing map[Id]int
	// what each removal carried that landed while an answer was left, by its entry: the statement, or the proposal a
	// cosign completed
	landed map[uint64][]byte
}

// Whether this device read its member's vault to the end now, within the plans' time for it. The read of a vault that
// took too long is told to end, and the removal does not wait for that.
func (self *Sidecar) readVaultBeforeRevoke(ctx context.Context) bool {
	record, err := self.Record()
	if err != nil {
		return false
	}
	route, err := recordVaultRoute(record.writer.auth(), record.writer.sidecarId)
	if err != nil || route.deposit {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, self.vaultReadTimeout())
	read := make(chan bool, 1)
	go func() {
		defer cancel()
		read <- record.Reader().Sync(ctx, route.logId) == nil && record.Reader().readToEnd(route.logId)
	}()
	select {
	case whole := <-read:
		return whole
	case <-ctx.Done():
	}
	// a read that ended as the time did
	select {
	case whole := <-read:
		return whole
	default:
		self.log.Infof("[identity]the vault was not read to its end before the removal")
		return false
	}
}

// How long a read of the vault may take, taking the default settings on first use.
func (self *Sidecar) vaultReadTimeout() time.Duration {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	if self.revokePlans.settings == nil {
		self.revokePlans.settings = defaultSidecarRevokePlanSettings()
	}
	return self.revokePlans.settings.vaultReadTimeout
}

// Has the record's loop give its word on the removed device now (RecordAccounting.giveWords).
func (self *Sidecar) signalRevokeWord() {
	if record, err := self.Record(); err == nil {
		record.writer.signal()
	}
}

// Whether the last sync of logId read every stream to its head.
func (self *RecordReader) readToEnd(logId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	return log != nil && log.complete
}
