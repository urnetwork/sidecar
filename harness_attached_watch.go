//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// A bounded wait on a confirmed local registration. Only the verified
// App owner may consume a task without returning it to the waiter.

package sidecar

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// One wait on an already published session. The authenticated command
// cannot name a path or inherit a different process's waiter.
type AttachedHarnessWatch struct {
	registration Id
	owner        AttachedAppCommand
	program      string
	host         *AttachedHarnessHost
	relay        *AttachedHarnessRelay
	session      string
	path         string
}

// A watcher is available only during its host's wait. Do not supersede
// a channel, app-server or dedicated sidecar with a lower-ranked path.
func (self *AttachedHarnessHost) BeginWatch(ctx context.Context, relay *AttachedHarnessRelay, session string) (*AttachedHarnessWatch, error) {
	return self.beginWatch(ctx, relay, session, nil, nil)
}

// The App resolves its own conversation and project independently of
// the MCP handshake. Neither value may come from the watch request.
type AttachedAppCommand interface {
	AttachedSessionCommand
	Session() string
	Directory() string
}

// A companion is a distinct verified process, never an alternative output
// format for a pull. Production builds supply no unverified owner.
func (self *AttachedHarnessHost) BeginAppWatch(ctx context.Context, relay *AttachedHarnessRelay, session string, owner AttachedSessionCommand) (*AttachedHarnessWatch, error) {
	app, ok := owner.(AttachedAppCommand)
	if session != "" || relay == nil || relay.Binary != "agy" || !ok || !relay.Process.Known() || relay.Process.StartMillis <= 0 {
		return nil, errAttachedSession
	}
	return self.beginWatch(ctx, relay, session, app, nil)
}

// Only the process owner can attest the conversation's local executable.
func (self *AttachedHarnessHost) beginWatch(ctx context.Context, relay *AttachedHarnessRelay, session string, owner AttachedAppCommand, prior *AttachedHarnessWatch) (*AttachedHarnessWatch, error) {
	route, err := self.Route(ctx, relay, session)
	if err != nil {
		return nil, err
	}
	var path, program string
	switch relay.Binary {
	case "claude":
		path = "mod"
	case "grok":
		path = "monitor"
	case "copilot":
		path = "notification"
	case "agy":
		path = "pull"
		if owner != nil {
			path = "sidecar"
			program, err = owner.VerifiedPath(ctx, relay.Process, "agentapi")
			if err != nil || !filepath.IsAbs(program) || filepath.Clean(program) != program || strings.TrimSuffix(filepath.Base(program), ".exe") != "agentapi" || !attachedModelToken(route.Session) {
				return nil, errAttachedSession
			}
		}
	default:
		return nil, errAttachedSession
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.sessions[route.Session]
	if ctx.Err() != nil || row == nil || row.relay != relay || row.watch != nil || row.session.Path != "hook" || route.Path != "hook" || row.hook.RecordStart == nil {
		return nil, errAttachedSession
	}
	if owner != nil && !self.appConversation(row, owner) {
		return nil, errAttachedSession
	}
	vault, err := self.vault()
	if err != nil || !self.holdsSession(ctx, vault, row) || !vault.paths.enabled(relay.Binary, relay.Version, path) {
		return nil, errAttachedSession
	}
	watch := &AttachedHarnessWatch{owner: owner, program: program, registration: row.registration, host: self, relay: relay, session: route.Session, path: path}
	if prior != nil && !watch.SameRegistration(prior) {
		return nil, errAttachedStale
	}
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

// Check uniqueness under the host lock, including on renewals and
// after any process lookup outside that lock.
func (self *AttachedHarnessHost) appConversation(row *attachedHostSession, owner AttachedAppCommand) bool {
	if row == nil || row.session == nil || row.relay == nil || row.hook.Directory == "" ||
		row.hook.Directory != owner.Directory() || row.session.Session != owner.Session() {
		return false
	}
	for _, other := range self.sessions {
		if other != row && other.relay == row.relay {
			return false
		}
	}
	return true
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
	if current.hook.ModelPath != "" && current.hook.ModelPath != session.Path {
		current.hook.clearAdapterModels()
		session.Models = attachedDeliveryModels(current.relay, &current.hook, session.Path)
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
	vault, err := self.host.vault()
	if err != nil || !self.host.holdsSession(context.Background(), vault, row) {
		return false
	}
	return row != nil && row.watch == self && row.relay == self.relay && (self.owner == nil || self.host.appConversation(row, self.owner)) &&
		route != nil && route.Session == self.session && route.Path == self.path && slices.Contains(row.hook.Paths, self.path)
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
	if self.path == "notification" || self.path == "sidecar" || ctx.Err() != nil {
		return nil, errAttachedSession
	}
	return self.host.nextOnRoute(ctx, self.relay, self.session, self.path, true, self)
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
	if err != nil || !self.host.holdsSession(context.Background(), vault, row) {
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

// Renew only the exact host registration and relay. Session labels can
// be reused between distinct logins or after a process restart.
func (self *AttachedHarnessWatch) SameRegistration(prior *AttachedHarnessWatch) bool {
	return self != nil && prior != nil && self.registration != (Id{}) && prior.registration == self.registration &&
		self.host == prior.host && self.relay == prior.relay && self.session == prior.session && self.path == prior.path && self.program == prior.program
}

// Keep text inside the authenticated host. Submit is a single attempt,
// with the command and conversation fixed independently of the caller.
func (self *AttachedHarnessWatch) Submit(ctx context.Context) (bool, error) {
	if self.path != "sidecar" || self.owner == nil || self.relay.Binary != "agy" || ctx.Err() != nil {
		return false, errAttachedSession
	}
	program, err := self.owner.VerifiedPath(ctx, self.relay.Process, "agentapi")
	if err != nil || program != self.program {
		return false, errAttachedSession
	}
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	row := self.host.sessions[self.session]
	if !self.host.appConversation(row, self.owner) || row.watch != self || row.registration != self.registration {
		return false, errAttachedStale
	}
	task, err := self.host.nextWithLock(ctx, self.relay, self.session, self.path, true, self)
	if err != nil || task == nil {
		return false, err
	}
	row = self.host.sessions[self.session]
	if ctx.Err() != nil || !self.host.appConversation(row, self.owner) || row.watch != self || row.registration != self.registration || row.relay != self.relay {
		return false, errAttachedStale
	}
	vault, err := self.host.vault()
	if err != nil || !self.host.holdsSession(ctx, vault, row) {
		return false, errAttachedStale
	}
	if err := self.owner.Submit(ctx, self.relay.Process, program, []string{"send-message", self.session, "--", task.Text}); err != nil {
		// The API may have received the task. Never retry or let an
		// unrelated Stop turn this attempt into a successful answer.
		self.host.completeWithLock(ctx, self.relay, self.session, self.path, task.Thread, "", "delivery_unknown", "")
		return false, errAttachedStale
	}
	return true, nil
}

// Revalidate the original registration before publishing another wait.
// In particular, a restarted process cannot briefly advertise a task path.
func (self *AttachedHarnessWatch) Renew(ctx context.Context) (*AttachedHarnessWatch, error) {
	return self.host.beginWatch(ctx, self.relay, self.session, self.owner, self)
}
