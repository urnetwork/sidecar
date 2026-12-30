//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Sessions the daemon starts for runs beside a busy connected harness
// (DESIGN-COMPUTE §34.11's new). Only a release adapter with a passing live
// conformance row for the exact harness, version and path starts one, and it
// proves the same process, login and executable at every step (QD-2223). No
// adapter ships while no row passes, so every run for a busy session queues.
//
// A started session's own hooks record it, as any session of its harness. Its
// SessionStart hook binds the record entry that names the run, before the run's
// text is handed over: a harness whose hooks report no session start can't
// write that entry first, so none is started for it.
package mcp

import (
	"context"
	"sync"

	"github.com/urnetwork/sidecar"
)

// Starts sessions of the harness whose process it attests, by the interface its
// vendor documents.
type attachedStartAdapter interface {
	attachedSessionAdapter
	// What it can do now, from what it already knows.
	ability(context.Context, attachedSessionIdentity) sidecar.AttachedSessionAbility
	// Starts one session and no turn. It names the session to starting before the
	// session's process runs, so that no hook of it comes unannounced.
	open(ctx context.Context, identity attachedSessionIdentity, opening sidecar.AttachedSessionOpening, starting func(session string)) (attachedStartedSession, error)
}

// One started session as its release adapter drives it. See
// sidecar.AttachedNewSession for each call.
type attachedStartedSession interface {
	Facts() sidecar.AttachedNewSessionFacts
	Submit(context.Context, string) error
	Steer(context.Context, string) (bool, error)
	Stop(context.Context) error
	Answer(ctx context.Context, prompt string, decision string) error
	Poll(context.Context) (*sidecar.AttachedNewSessionEvent, error)
	Close()
	// The process its hooks have to come from.
	process() sidecar.ProcessIdentity
}

// A session started here, by the network and harness of the session it runs beside.
type attachedOwnKey struct {
	network sidecar.Id
	binary  string
	session string
}

// What the session's own start hook binds: the process it came from and the
// record entry it may write.
type attachedOwnRecord struct {
	// The session is over and its start hook never came. One on its way still
	// may, and is no session of the person's.
	over    bool
	bound   chan struct{}
	process sidecar.ProcessIdentity
	start   func(context.Context, sidecar.AttachedTaskOrigin) error
}

// The sessions this daemon started, until each one's end. Their hooks offer
// nothing and take no task.
type attachedOwnSessions struct {
	stateLock sync.Mutex
	records   map[attachedOwnKey]*attachedOwnRecord
}

// Announces a session before its process runs.
func (self *attachedOwnSessions) expect(key attachedOwnKey) *attachedOwnRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.records == nil {
		self.records = map[attachedOwnKey]*attachedOwnRecord{}
	}
	record := self.records[key]
	if record == nil {
		record = &attachedOwnRecord{bound: make(chan struct{})}
		self.records[key] = record
	}
	return record
}

// Forgets a session that is over, or never started, once its own start hook
// came. Until then only that hook is remembered.
func (self *attachedOwnSessions) forget(key attachedOwnKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if record := self.records[key]; record != nil && record.start == nil {
		record.over = true
		return
	}
	delete(self.records, key)
}

// Takes one hook of a session started here: true for any of its events, which
// then go no further. Only its first fresh start, read whole, binds its record.
func (self *attachedOwnSessions) note(key attachedOwnKey, process sidecar.ProcessIdentity, event *HookEvent) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	record := self.records[key]
	if record == nil {
		return false
	}
	if record.over {
		// anything but that late start is a session opened since, or nothing's
		delete(self.records, key)
		return event.Kind == HookEventSessionStart && event.Start == HookStartFresh
	}
	if event.Kind == HookEventSessionEnd {
		delete(self.records, key)
		return true
	}
	if record.start == nil && event.Kind == HookEventSessionStart && event.Start == HookStartFresh && !event.Unknown && !event.Drifted &&
		event.attached != nil && event.attached.run.networkId == key.network && event.attached.run.runId != (sidecar.Id{}) {
		record.process, record.start = process, event.attached.start
		close(record.bound)
	}
	return true
}

// One busy session's starter, bound to its verified process.
type attachedStarter struct {
	owner   *attachedSessionOwner
	adapter attachedStartAdapter
	own     *attachedOwnSessions
}

// The starter of a session its hooks just opened, nil where this release has
// none for the harness, version and account, as every shipped one has.
func (self *attachedSessionCommands) starter(ctx context.Context, own *attachedOwnSessions, relay *sidecar.AttachedHarnessRelay, hook *sidecar.AttachedHarnessHook) sidecar.AttachedSessionStarter {
	if self == nil || own == nil || relay == nil || hook == nil || hook.End || !hook.Start || hook.RecordStart == nil || hook.Session == "" ||
		hook.Binary != relay.Binary || hook.NetworkId != relay.NetworkId || hook.Process != relay.Process {
		return nil
	}
	if adapter, ok := HookAdapterFor(relay.Binary); !ok || !adapter.ReportsSessionStart() {
		return nil
	}
	owner, err := self.verified(ctx, relay, hook.Session, sidecar.AttachedNewSessionPath, hook.Directory)
	if err != nil {
		return nil
	}
	adapter, ok := owner.adapter.(attachedStartAdapter)
	if !ok {
		return nil
	}
	return &attachedStarter{owner: owner, adapter: adapter, own: own}
}

// See sidecar.AttachedSessionStarter. Open proves the login and the executable,
// this reads only what is known.
func (self *attachedStarter) Ability(ctx context.Context) sidecar.AttachedSessionAbility {
	if !self.owner.relay.Current() {
		return sidecar.AttachedSessionAbility{}
	}
	return self.adapter.ability(ctx, self.owner.identity)
}

// See sidecar.AttachedSessionStarter.
func (self *attachedStarter) Open(ctx context.Context, opening sidecar.AttachedSessionOpening) (sidecar.AttachedNewSession, error) {
	id := self.owner.identity
	if opening.Process != id.process || opening.Beside != id.session || opening.Directory == "" || !self.owner.current(ctx) {
		return nil, errHookTaskUnavailable
	}
	key := attachedOwnKey{network: id.network, binary: id.binary}
	var record *attachedOwnRecord
	started, err := self.adapter.open(ctx, id, opening, func(session string) {
		if record == nil && session != "" && session != id.session {
			key.session = session
			record = self.own.expect(key)
		}
	})
	if err != nil || started == nil {
		if record != nil {
			self.own.forget(key)
		}
		return nil, errHookTaskUnavailable
	}
	if record == nil || started.Facts().Session != key.session || !self.owner.current(ctx) {
		started.Close()
		if record != nil {
			self.own.forget(key)
		}
		return nil, errHookTaskUnavailable
	}
	return &attachedNewSession{attachedStartedSession: started, starter: self, key: key, record: record}, nil
}

// A started session held to the login and executable it was started by.
type attachedNewSession struct {
	attachedStartedSession
	starter *attachedStarter
	key     attachedOwnKey
	record  *attachedOwnRecord
}

// Waits for the session's own start hook and writes the entry that names the
// run. No hook in ctx's time, or one of another process, starts no run.
func (self *attachedNewSession) RecordStart(ctx context.Context, origin sidecar.AttachedTaskOrigin) error {
	select {
	case <-self.record.bound:
	case <-ctx.Done():
		return errAttachedRecord
	}
	if self.record.process != self.process() || !self.starter.owner.current(ctx) {
		return errAttachedRecord
	}
	return self.record.start(ctx, origin)
}

// See sidecar.AttachedNewSession.
func (self *attachedNewSession) Submit(ctx context.Context, text string) error {
	if !self.starter.owner.current(ctx) {
		return errHookTaskUnavailable
	}
	return self.attachedStartedSession.Submit(ctx, text)
}

// See sidecar.AttachedNewSession.
func (self *attachedNewSession) Steer(ctx context.Context, text string) (bool, error) {
	if !self.starter.owner.current(ctx) {
		return false, errHookTaskUnavailable
	}
	return self.attachedStartedSession.Steer(ctx, text)
}

// See sidecar.AttachedNewSession. A denial needs no proof of the login.
func (self *attachedNewSession) Answer(ctx context.Context, prompt string, decision string) error {
	if decision != "deny" && (decision != "allow" || !self.starter.owner.current(ctx)) {
		return errHookTaskUnavailable
	}
	return self.attachedStartedSession.Answer(ctx, prompt, decision)
}

// See sidecar.AttachedNewSession. A hook of the closed process that is still on
// its way starts nothing: it is no start, or it is the one still remembered.
func (self *attachedNewSession) Close() {
	self.attachedStartedSession.Close()
	self.starter.own.forget(self.key)
}
