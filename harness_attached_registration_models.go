//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Model choices from the local subagent adapter belong to one path
// and one live account. Neither a watcher nor a queue transfers them.

package sidecar

import (
	"context"
	"maps"
	"time"
)

// An explicit empty list suppresses inheritance from a preceding hook.
func (self *AttachedHarnessHook) clearAdapterModels() {
	self.ModelPath = ""
	self.ModelsCurrent = nil
	self.Models = []AttachedHarnessModel{}
	self.RestoreModel = false
	self.Effort = "current"
}

// Reopen the original process and login outside the host lock. The
// caller compares the row again after the lock has been reacquired.
func (self *AttachedHarnessHost) modelOwnerCurrent(ctx context.Context, current func(context.Context) bool) bool {
	self.stateLock.Unlock()
	defer self.stateLock.Lock()
	return current(ctx)
}

// Check both before taking a queue slot and again after recording its
// origin. A lost login cannot inherit an earlier task or a later hook.
func (self *AttachedHarnessHost) nextOnRoute(ctx context.Context, relay *AttachedHarnessRelay, name, path string, ready bool, watch *AttachedHarnessWatch) (*AttachedDelivery, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.sessions[name]
	if row == nil || row.session == nil || row.relay != relay || row.session.Path != path || ready && row.watch != watch {
		return nil, errAttachedStale
	}
	if row.hook.ModelPath == "" {
		return self.nextWithLock(ctx, relay, name, path, ready, watch)
	}
	current := row.hook.ModelsCurrent
	if current == nil || row.hook.ModelPath != path || !self.modelOwnerCurrent(ctx, current) {
		if ctx.Err() == nil && self.sessions[name] == row {
			self.forget(name)
			self.publish(ctx)
		}
		return nil, errAttachedStale
	}
	if self.sessions[name] != row || ctx.Err() != nil {
		return nil, errAttachedStale
	}
	task, err := self.nextWithLock(ctx, relay, name, path, ready, watch)
	if err != nil || task == nil {
		return task, err
	}
	if !self.modelOwnerCurrent(ctx, current) || ctx.Err() != nil || self.sessions[name] != row {
		if self.sessions[name] == row {
			self.completeWithLock(ctx, relay, name, path, task.Thread, "", "delivery_unknown", "")
			self.forget(name)
			self.publish(ctx)
		}
		return nil, errAttachedStale
	}
	return task, nil
}

// Snapshot before dropping the lock to inspect each original owner.
// A delayed answer can withdraw only its own row, never a successor.
func (self *AttachedHarnessHost) refreshModels(next time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stop == nil || !self.next.Equal(next) {
		return
	}
	ctx := context.Background()
	for name, row := range maps.Clone(self.sessions) {
		if row.hook.ModelPath == "" || self.sessions[name] != row {
			continue
		}
		current := row.hook.ModelsCurrent
		valid := current != nil && row.hook.ModelPath == row.session.Path && self.modelOwnerCurrent(ctx, current)
		if self.stop == nil || !self.next.Equal(next) {
			return
		}
		if !valid && self.sessions[name] == row {
			self.forget(name)
		}
	}
	self.publish(ctx)
}
