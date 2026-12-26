//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

// Why this device still keeps a session's text, for the tests outside this package that wait for it on another device
// (cli's vault tests): what the caps and the writer know at this moment (session_cap.go's holds). Reads alone.

package sidecar

import (
	"fmt"
)

// What this device knows of logId's held bodies and of why they are held, on one line.
func (self *Sidecar) SessionTextHoldForTest(logId Id) string {
	record, err := self.Record()
	if err != nil {
		return err.Error()
	}
	held, err := record.HeldBodies(logId)
	line := fmt.Sprintf("held %v (%v)", held, err)
	func() {
		record.writer.stateLock.Lock()
		defer record.writer.stateLock.Unlock()
		if queue := record.writer.logQueues[logId]; queue != nil {
			line += fmt.Sprintf(", known to the writer %t, plan %t, next attempt in %dms", queue.bodiesHeld, queue.plan != nil,
				max(0, queue.nextAttemptMillis-record.writer.clock.Now().UnixMilli()))
		}
	}()
	mode, selection := self.sessionStoreSelection()
	_, answered := self.StorageLimits()
	line += fmt.Sprintf(", store %q %d, limits answered %t, mode known %t", mode, selection, answered, self.storageModeKnown())
	component, err := sidecarComputeComponent[sidecarSession](self, sessionComponentName)
	if err != nil {
		return line + ", " + err.Error()
	}
	component.stateLock.Lock()
	caps := component.caps
	component.stateLock.Unlock()
	if caps == nil {
		return line + ", no caps yet"
	}
	room, community := caps.historyAllowance(&logId)
	line += fmt.Sprintf(", room %d, community %t", room, community)
	if state := caps.State(); state != nil {
		line += fmt.Sprintf(", checked %dms ago, unavailable %t, size %q, capped %t", record.writer.clock.Now().UnixMilli()-state.CheckedMillis,
			state.StatusUnavailable, state.StoreSize, state.Capped())
	} else {
		line += ", never checked"
	}
	return line
}
