//go:build !ios_extension

// Search's limits (§16.10's limits row; D-MCP-21, D-MCP-25; SEARCH-M10-26), from §5.4's Search fields:
//
//	session  Search.SessionSearchCount calls at once a session and Search.SessionSearchRate new searches, each past
//	         either waiting until its context's deadline (wait_ms), then answering ErrSearchBusy, retryable;
//	         Search.SessionCursorCount open cursors, the oldest dropped (search_cursor.go)
//	daemon   Search.DaemonSearchCount calls at once on this engine; a page within Search.PageCpu, charged as a compute
//	         slot's busy time on the engine's clock (QD-420's reading), and Search.PageCandidateCount candidates
//	         checked; a partition past Search.TooBroadCandidateCount answers too_broad
//	result   Search.PageByteCount of hits a page; a hit's fields and snippet within their caps
//
// A call holds one of its session's slots from its start to its page's return, and one daemon slot while it works: it
// gives that one up while it waits for the network (searchAdmission.yield: a sync of a log it opens, a shard "search
// more" downloads), so slow calls never stop local searches (DESIGN-THIRD-PASS §53.6). What it keeps meanwhile is what
// an open search keeps between its pages. Waits are on channels and the engine's clock, never a sleep. Safe for
// concurrent use.

package sidecar

import (
	"context"
	"sync"
	"time"
)

// A session no caller named: the daemon's own calls (ur search, a control-mode method), one session together.
var searchLocalSession = Id{}

// The engine's admission.
type searchLimits struct {
	settings *SidecarSearchSettings
	clock    Clock
	// Search.DaemonSearchCount slots.
	daemon chan struct{}

	stateLock sync.Mutex
	sessions  map[Id]*searchSessionLimits
}

// One session's slots and rate.
type searchSessionLimits struct {
	slots chan struct{}
	// The rate's tokens, as of refilledAt.
	tokens     float64
	refilledAt time.Time
}

// The engine's admission over settings.
func newSearchLimits(settings *SidecarSearchSettings, clock Clock) *searchLimits {
	return &searchLimits{
		settings: settings,
		clock:    clock,
		daemon:   make(chan struct{}, settings.DaemonSearchCount),
		sessions: map[Id]*searchSessionLimits{},
	}
}

// The session's limits, made on first use.
func (self *searchLimits) sessionOf(session Id) *searchSessionLimits {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	limits := self.sessions[session]
	if limits == nil {
		limits = &searchSessionLimits{
			slots:      make(chan struct{}, self.settings.SessionSearchCount),
			tokens:     float64(self.settings.SessionSearchRate.Burst),
			refilledAt: self.clock.Now(),
		}
		self.sessions[session] = limits
	}
	return limits
}

// Forgets the limits of a session that ended, so a daemon's sessions leave none behind. A call of it still running
// releases what it holds as before.
func (self *searchLimits) forget(session Id) {
	if session == searchLocalSession {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.sessions, session)
}

// Takes one of the rate's tokens for a new search of session, or answers when one comes.
func (self *searchLimits) takeToken(limits *searchSessionLimits) (bool, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rate := self.settings.SessionSearchRate
	now := self.clock.Now()
	perToken := rate.Interval / time.Duration(rate.Count)
	if elapsed := now.Sub(limits.refilledAt); 0 < elapsed {
		limits.tokens = min(float64(rate.Burst), limits.tokens+float64(elapsed)/float64(perToken))
		limits.refilledAt = now
	}
	if 1 <= limits.tokens {
		limits.tokens -= 1
		return true, time.Time{}
	}
	return false, now.Add(time.Duration((1 - limits.tokens) * float64(perToken)))
}

// Admits one call of session: a new search takes a rate token first; then a session slot and a daemon slot, each
// waited for until ctx ends, which answers ErrSearchBusy. Its release gives both slots back.
func (self *searchLimits) admit(ctx context.Context, session Id, newSearch bool) (*searchAdmission, error) {
	limits := self.sessionOf(session)
	if newSearch && session != searchLocalSession {
		for {
			ok, tokenAt := self.takeToken(limits)
			if ok {
				break
			}
			// for the time the token comes itself (QD-1425)
			select {
			case <-ctx.Done():
				return nil, ErrSearchBusy
			case <-ClockAfterAt(self.clock, tokenAt):
			}
		}
	}
	select {
	case limits.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ErrSearchBusy
	}
	admission := &searchAdmission{limits: self, session: limits}
	if err := admission.hold(ctx); err != nil {
		<-limits.slots
		return nil, err
	}
	return admission, nil
}

// One admitted call: its slots, until release. Not safe for concurrent use: the call's own goroutine alone holds,
// yields and releases.
type searchAdmission struct {
	limits  *searchLimits
	session *searchSessionLimits
	// whether it holds its daemon slot
	held bool
}

// The context key a call's admission rides under, to where the call waits for the network.
type searchAdmissionKey struct{}

// ctx carrying the admission.
func (self *searchAdmission) context(ctx context.Context) context.Context {
	return context.WithValue(ctx, searchAdmissionKey{}, self)
}

// The admission ctx carries, nil for none.
func searchAdmissionOf(ctx context.Context) *searchAdmission {
	admission, _ := ctx.Value(searchAdmissionKey{}).(*searchAdmission)
	return admission
}

// Takes the daemon slot the call works in where it holds none, in the order calls ask, or answers ErrSearchBusy where
// ctx ends first. A nil admission holds nothing.
func (self *searchAdmission) hold(ctx context.Context) error {
	if self == nil || self.held {
		return nil
	}
	select {
	case self.limits.daemon <- struct{}{}:
		self.held = true
		return nil
	case <-ctx.Done():
		return ErrSearchBusy
	}
}

// Gives the daemon slot up for a wait for the network, after which the call holds again before it works on. A nil
// admission gives nothing.
func (self *searchAdmission) yield() {
	if self != nil && self.held {
		self.held = false
		<-self.limits.daemon
	}
}

// Ends the call: gives back the slots it holds.
func (self *searchAdmission) release() {
	self.yield()
	<-self.session.slots
}

// A page's context: ctx, ended at Search.PageCpu on the engine's clock as well. The answer releases its timer.
func (self *searchLimits) pageContext(ctx context.Context) (context.Context, func()) {
	pageCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(self.settings.PageCpu, cancel)
	return pageCtx, func() {
		stop()
		cancel()
	}
}
