//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"slices"
	"time"
)

// One wait on an already published session. The authenticated command
// cannot name a path or inherit a different process's waiter.
type AttachedHarnessWatch struct {
	host    *AttachedHarnessHost
	relay   *AttachedHarnessRelay
	session string
	path    string
}

// A watcher is available only during its host's wait. Do not supersede
// a channel, app-server or dedicated sidecar with a lower-ranked path.
func (self *AttachedHarnessHost) BeginWatch(ctx context.Context, relay *AttachedHarnessRelay, session string) (*AttachedHarnessWatch, error) {
	route, err := self.Route(ctx, relay, session)
	if err != nil {
		return nil, err
	}
	var path string
	switch relay.Binary {
	case "grok":
		path = "monitor"
	case "copilot":
		path = "notification"
	case "agy":
		path = "pull"
	default:
		return nil, errAttachedSession
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.sessions[route.Session]
	if ctx.Err() != nil || row == nil || row.relay != relay || row.watch != nil || row.session.Path != "hook" || route.Path != "hook" || row.hook.RecordStart == nil {
		return nil, errAttachedSession
	}
	vault, err := self.vault()
	if err != nil || !vault.paths.enabled(relay.Binary, relay.Version, path) {
		return nil, errAttachedSession
	}
	watch := &AttachedHarnessWatch{host: self, relay: relay, session: route.Session, path: path}
	self.watchPath(row, watch)
	if err := self.publish(ctx); err != nil {
		if current := self.sessions[route.Session]; current != nil && current.watch == watch {
			self.watchPath(current, nil)
		}
		return nil, err
	}
	if self.sessions[route.Session] == nil {
		return nil, errAttachedStale
	}
	return watch, nil
}

// Copy both the session and its advertised row. A periodic poll may
// still hold a reference to an earlier snapshot.
func (self *AttachedHarnessHost) watchPath(row *attachedHostSession, watch *AttachedHarnessWatch) {
	current := *row
	session := *row.session
	session.Path = "hook"
	current.hook.Paths = []string{"hook"}
	if watch != nil {
		session.Path = watch.path
		current.hook.Paths = append(current.hook.Paths, watch.path)
	}
	current.watch = watch
	current.session = &session
	self.sessions[session.Session] = &current
}

// Match the original wait even if the same terminal label is reused
// after closure. Once closed, the local proof cannot claim another task.
func (self *AttachedHarnessWatch) Current(route *AttachedHarnessRoute) bool {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	row := self.host.sessions[self.session]
	return row != nil && row.watch == self && row.relay == self.relay && route != nil && route.Session == self.session && route.Path == self.path && slices.Contains(row.hook.Paths, self.path)
}

// A monitor exit never cancels an admitted turn. Its ordinary hook
// remains responsible for completion. The next wait must bind again.
func (self *AttachedHarnessWatch) Close(ctx context.Context) error {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	row := self.host.sessions[self.session]
	if row == nil || row.watch != self {
		return nil
	}
	self.host.watchPath(row, nil)
	return self.host.publish(ctx)
}

// A waiter's next poll cannot redirect itself to another live waiter.
func (self *AttachedHarnessWatch) Next(ctx context.Context) (*AttachedDelivery, error) {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	if self.path == "notification" || ctx.Err() != nil {
		return nil, errAttachedSession
	}
	return self.host.nextWithLock(ctx, self.relay, self.session, self.path, true, self)
}

// End the shell only when there is a queued task. The next matching
// notification hook may consume that wake once, within one wait bound.
func (self *AttachedHarnessWatch) Wake() bool {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	row := self.host.sessions[self.session]
	if row == nil || row.watch != self || self.path != "notification" || row.waiting() == 0 || !row.session.Idle {
		return false
	}
	vault, err := self.host.vault()
	if err != nil {
		return false
	}
	row.wakeUntil = self.host.clock.Now().Add(vault.agents.settings.Attached.WatchTimeout)
	return true
}

// A shell's exit confers no permission. Consume the wake before every
// other control, including the ordinary signed queue and policy checks.
func (self *AttachedHarnessHost) Notification(ctx context.Context, relay *AttachedHarnessRelay, name string) (*AttachedDelivery, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.sessions[name]
	if row == nil || relay == nil || row.relay != relay || relay.Binary != "copilot" || !self.clock.Now().Before(row.wakeUntil) {
		return nil, errAttachedSession
	}
	row.wakeUntil = time.Time{}
	return self.nextWithLock(ctx, relay, name, "hook", true, nil)
}
