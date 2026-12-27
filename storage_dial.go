//go:build !sidecar_http && !ios_extension

// The dialer's half of evs/store (§9.9, §11.13.1's socket and caller rows; D-SOCK-17, D-EVS-74, D-ARCH-5): how a
// Community device reaches the store another device holds. Its evs, gkm and log routes ride HTTP/1.1 over StoreOpen
// kind 1 streams end to end, and no token crosses: the holder judges the stream's verified Hello alone.
//
//	DialStoreHolder   one stream to holder's evs/store: the Find names the holder, the checks before OPEN hold the
//	                  verified sidecar to it and its claim to evs/store under the expected mark and store_genesis, no
//	                  listen grant is asked, and the StoreOpen header rides the OPEN as its early data (socket_dial.go)
//	NewStorageTransport  an http.RoundTripper over such streams: Proxy nil, MaxConnsPerHost Storage.StreamCount, idle
//	                  streams closing after Storage.StreamIdleTimeout, HTTP/2 off, and the base url
//	                  http://evs-store.invalid, which no resolver answers, since every connection is a dial of the
//	                  holder. It strips Authorization and Cookie from each request, so no token reaches a peer
//	StorageHolderLink    the device's link to its holder: a dial that finds no listener, or no ACCEPT within the
//	                  dial's accept timeout, makes the link offline, and every dial then answers
//	                  ErrStorageHolderOffline at once while it redials in the background at HolderRetryInterval,
//	                  doubling to HolderRetryMaxInterval on the link's clock; Retry, at a foreground, the person's
//	                  retry or this device's return to the network, redials at once. While somebody waits for an answer
//	                  (Await), a call of theirs having found the holder away within HolderWaitWindow, it redials as a
//	                  device tries a store it was just told of: Device.ListenRetryInterval, 1 s, doubling to
//	                  HolderRetryInterval, and then goes on with the long schedule where that stood. The holder's own
//	                  word on its verified session, a Hello, a call or an answer, has it redial at once and begin both
//	                  schedules anew (heard); the next such redials keep the short schedule's waits between them, so a
//	                  holder that comes and goes, or one that speaks and serves no store, is dialed no more often than
//	                  that. Any answer from the holder makes it online again
//	KeepHints         the link's one hints stream (§9.9's count): StoreOpen kind 2 streams through the link's dial,
//	                  read into a holder lane of the device's push feed and reopened on loss, waiting out the
//	                  link's offline state (storage_hints.go); Retry passes on to it, and Close ends it
//
// Relayed bytes debit transfer through connect's same-network contract as any §6 stream's do (D-QUOTA-15), and a
// direct path nothing; nothing here counts bytes of its own. Nothing here logs a name or a digest (I-13). Safe for
// concurrent use.
//
// A spent network (§20.6; storage-plan-spent-direct-path, QD-1573): its Find marks the holder's ticket direct-only,
// which no relayed path may carry, so the dial refuses it before any byte leaves (socket_dial.go's evs/store
// paragraph) and answers quota. StorageHolderLink takes quota as away: the link goes offline, its error quota beside
// ErrStorageHolderOffline, the device works from its cache and queues its writes, and a redial finds the holder again
// once a grant reopens the network.

package sidecar

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The holder could not be reached: no listener, or no ACCEPT in time. The link redials on its own.
var ErrStorageHolderOffline = errors.New("storage holder offline")

// The host StorageServiceUrl names, the one a storage transport takes.
const storageServiceHost = "evs-store.invalid"

// One stream of kind to holder's evs/store, its StoreOpen header sent in the OPEN: see the file header. Errors are
// Dial's.
func (self *Sidecar) DialStoreHolder(ctx context.Context, holder *StorageHolder, kind protocol.StoreOpenKind) (net.Conn, error) {
	return self.dialStoreHolder(ctx, holder, kind, nil)
}

// DialStoreHolder with settings, nil for the defaults.
func (self *Sidecar) dialStoreHolder(ctx context.Context, holder *StorageHolder, kind protocol.StoreOpenKind, settings *SocketDialSettings) (net.Conn, error) {
	opError := func(err error) error {
		return &net.OpError{Op: "dial", Net: "ur", Err: err}
	}
	if kind != protocol.StoreOpenKind_STORE_OPEN_HTTP && kind != protocol.StoreOpenKind_STORE_OPEN_HINTS {
		return nil, opError(ErrStoreOpenInvalid)
	}
	component := self.socketComponent()
	if component == nil {
		return nil, opError(&SocketCodeError{Err: ErrSocketUnavailable})
	}
	conn, err := component.dialStore(ctx, holder, kind, settings)
	if err != nil {
		return nil, opError(err)
	}
	return conn, nil
}

// A dial of one stream of kind to the holder, its StoreOpen header sent.
type StorageHolderDial func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error)

// What NewStorageTransport carries.
type StorageTransportArgs struct {
	// Each new connection's dial: a StoreOpen kind 1 stream. Required.
	Dial StorageHolderDial
	// §5.4's Storage settings: StreamCount and StreamIdleTimeout. nil for the defaults.
	Settings *SidecarStorageSettings
}

// A RoundTripper over StoreOpen kind 1 streams: see the file header.
func NewStorageTransport(args *StorageTransportArgs) (http.RoundTripper, error) {
	if args == nil || args.Dial == nil {
		return nil, errors.New("storage transport: a dial is required")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarStorageSettings()
	}
	if settings.StreamCount <= 0 || settings.StreamIdleTimeout <= 0 {
		return nil, errors.New("storage transport: settings out of range")
	}
	dial := args.Dial
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			if address != storageServiceHost+":80" {
				return nil, fmt.Errorf("storage transport: only %s", StorageServiceUrl)
			}
			return dial(ctx, protocol.StoreOpenKind_STORE_OPEN_HTTP)
		},
		MaxConnsPerHost:     settings.StreamCount,
		MaxIdleConnsPerHost: settings.StreamCount,
		IdleConnTimeout:     settings.StreamIdleTimeout,
		ForceAttemptHTTP2:   false,
		// a non-nil empty map turns HTTP/2 off: kind 1 is HTTP/1.1
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	return &storageTransport{transport: transport}, nil
}

// NewStorageTransport's RoundTripper: the requests it takes, stripped of every token.
type storageTransport struct {
	transport *http.Transport
}

// See http.RoundTripper. A request to any other origin than StorageServiceUrl is refused unsent.
func (self *storageTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL == nil || request.URL.Scheme != "http" || request.URL.Host != storageServiceHost {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, fmt.Errorf("storage transport: only %s", StorageServiceUrl)
	}
	// a held store reads no token, and a token shown to a peer is one it could replay (D-PROTO-25)
	stripped := request.Clone(request.Context())
	stripped.Header.Del("Authorization")
	stripped.Header.Del("Cookie")
	stripped.Header.Del("Proxy-Authorization")
	return self.transport.RoundTrip(stripped)
}

// Closes the idle streams.
func (self *storageTransport) CloseIdleConnections() {
	self.transport.CloseIdleConnections()
}

// What NewStorageHolderLink takes.
type StorageHolderLinkArgs struct {
	// The holder's sidecar: its stream dials go through DialStoreHolder. Exactly one of Sidecar and Dial.
	Sidecar *Sidecar
	Holder  *StorageHolder
	// A test's or a host's own dial of the holder, in place of Sidecar's.
	Dial StorageHolderDial
	// Called as the holder answered a dial, once the link is online and before the dial's caller has its stream. nil for
	// none.
	Answered func()
	// How long a dial waits for its listener's ACCEPT; 0 is SidecarSocketSettings.DialAcceptTimeout.
	AcceptTimeout time.Duration
	// HolderRetryInterval, HolderRetryMaxInterval, HolderWaitWindow, Device.ListenRetryInterval, StreamCount and
	// StreamIdleTimeout. nil for the defaults.
	Settings *SidecarStorageSettings
	// nil is real time.
	Clock Clock
}

// A device's link to its holder: see the file header.
type StorageHolderLink struct {
	dial     StorageHolderDial
	answered func()
	settings *SidecarStorageSettings
	clock    Clock

	ctx    context.Context
	cancel context.CancelFunc

	transport http.RoundTripper

	stateLock sync.Mutex
	offline   bool
	// how often the holder answered, a dial or a request: a dial that fails knows by it whether it did since the dial began
	answers uint64
	// how often the holder spoke while the link was online, which a dial that fails reads as it reads answers
	words uint64
	// the wait before the next background redial while offline
	interval time.Duration
	// when somebody last waited for the holder (Await) and the wait of the short schedule's last step, 0 while it is
	// not running
	awaitedAt     time.Time
	awaitInterval time.Duration
	// stops the armed redial; nil for none
	stopRedial func() bool
	// when the armed redial goes, and whether one is under way, whose end arms the next
	redialAt  time.Time
	redialing bool
	// the dials under way, whoever asked for them
	dialingCount int
	// when the holder's word last brought a redial at once, and the least wait from then to the next such redial
	heardAt       time.Time
	heardInterval time.Duration
	// when that word last began the schedules anew, and the answers by then
	heardAnewAt      time.Time
	heardAnewAnswers uint64
	// closed and replaced at each change of offline
	changed chan struct{}
	// the one hints stream's dialer (KeepHints), nil for none
	hints *StorageHintDialer
}

// A link to args' holder, online until a dial says otherwise.
func NewStorageHolderLink(args *StorageHolderLinkArgs) (*StorageHolderLink, error) {
	if args == nil || (args.Sidecar == nil) == (args.Dial == nil) {
		return nil, errors.New("storage holder link: exactly one of a sidecar and a dial")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarStorageSettings()
	}
	if settings.HolderRetryInterval <= 0 || settings.HolderRetryMaxInterval < settings.HolderRetryInterval {
		return nil, errors.New("storage holder link: retry intervals out of range")
	}
	dial := args.Dial
	if dial == nil {
		if err := args.Holder.check(); err != nil {
			return nil, err
		}
		sidecar, holder := args.Sidecar, args.Holder.clone()
		var dialSettings *SocketDialSettings
		if 0 < args.AcceptTimeout {
			dialSettings = &SocketDialSettings{AcceptTimeout: args.AcceptTimeout}
		}
		dial = func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			return sidecar.dialStoreHolder(ctx, holder, kind, dialSettings)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	self := &StorageHolderLink{
		dial:     dial,
		answered: args.Answered,
		settings: settings,
		clock:    clockOrReal(args.Clock),
		ctx:      ctx,
		cancel:   cancel,
		interval: settings.HolderRetryInterval,
		changed:  make(chan struct{}),
	}
	transport, err := NewStorageTransport(&StorageTransportArgs{Dial: self.Dial, Settings: settings})
	if err != nil {
		cancel()
		return nil, err
	}
	self.transport = transport
	return self, nil
}

// Whether a dial's error says the holder is away: no listener, or no ACCEPT within the accept timeout, which the
// dialer reports as no listener too (§9.6); or quota, a spent network with no direct path to its holder (§20.6;
// QD-1573), which leaves the device on its cache and its queue as an away holder does.
func storageHolderAway(err error) bool {
	return errors.Is(err, ErrSocketNoListener) || errors.Is(err, ErrSocketQuota)
}

// One stream of kind to the holder, or ErrStorageHolderOffline at once while the link is offline.
func (self *StorageHolderLink) Dial(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
	if self.Offline() {
		return nil, ErrStorageHolderOffline
	}
	return self.dialOnce(ctx, kind)
}

// A dial whatever the link's state, which moves it as the answer says. A device whose network comes back has dials under
// way that began while it was gone, and they fail after the holder answered something newer. Such a failure says nothing of
// the holder now, so it leaves the link as it is, and the dial is made once more for its caller. So it is with a dial an
// online link began before its holder came back and spoke: the first such failure is the outage's.
func (self *StorageHolderLink) dialOnce(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
	self.addDialing(1)
	defer self.addDialing(-1)
	for again := false; ; again = true {
		answers, words := self.answerCount()
		conn, err := self.dial(ctx, kind)
		switch {
		case err == nil:
			self.noteAnswer()
			if self.answered != nil {
				self.answered()
			}
			return conn, nil
		case errors.Is(err, ErrSocketDenied) || errors.Is(err, ErrSocketBusy):
			// a holder that refuses is there: left offline, its refusal would read as its absence
			self.noteAnswer()
			return nil, err
		case !storageHolderAway(err):
			return nil, err
		}
		if stands := self.noteAway(answers, words, again); stands || again || ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", ErrStorageHolderOffline, err)
		}
	}
}

// Counts a dial that begins, 1, or ends, -1.
func (self *StorageHolderLink) addDialing(change int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dialingCount += change
}

// How often the holder answered a dial or a request, and how often it spoke while the link was online.
func (self *StorageHolderLink) answerCount() (answers uint64, words uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.answers, self.words
}

// The holder answered a dial or a request: the link is online.
func (self *StorageHolderLink) noteAnswer() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answers += 1
	self.setOfflineWithLock(false)
}

// A dial that began after answers answers and words words found the holder away: the link is offline, unless the holder
// answered since, or spoke since on a link that was online and this was not the dial made once more. Whether it is.
func (self *StorageHolderLink) noteAway(answers uint64, words uint64, again bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.answers != answers || !again && !self.offline && self.words != words {
		return false
	}
	self.setOfflineWithLock(true)
	return true
}

// Moves the link's state, arming the first redial as it goes offline and resetting the interval as it comes back. Called
// with stateLock held.
func (self *StorageHolderLink) setOfflineWithLock(offline bool) {
	if self.ctx.Err() != nil || self.offline == offline {
		return
	}
	self.offline = offline
	close(self.changed)
	self.changed = make(chan struct{})
	if offline {
		self.interval = self.settings.HolderRetryInterval
		self.armRedialWithLock()
		return
	}
	if self.stopRedial != nil {
		self.stopRedial()
		self.stopRedial = nil
	}
	self.interval = self.settings.HolderRetryInterval
	self.awaitInterval = 0
}

// Somebody waits for an answer of the holder, whom a call of theirs just found away: the redials go on the short
// schedule for HolderWaitWindow from now (the file header). A schedule that runs already goes on where it stands, so
// asking again and again brings no redial forward. A link that is online has nothing to wait for.
func (self *StorageHolderLink) Await() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil || !self.offline || self.settings.HolderWaitWindow <= 0 {
		return
	}
	now := self.clock.Now()
	running := 0 < self.awaitInterval && now.Sub(self.awaitedAt) < self.settings.HolderWaitWindow
	self.awaitedAt = now
	if running {
		return
	}
	self.awaitInterval = 0
	if wait := self.nextAwaitIntervalWithLock(); !self.redialing && now.Add(wait).Before(self.redialAt) {
		self.awaitInterval = wait
		self.armRedialAfterWithLock(wait)
	}
}

// The holder spoke on its verified session: answer for an answer to something this device sent, else a word of its own.
// Whether to redial at once, which the caller does, and whether the word began the schedules anew. An offline link that
// hears its holder has no reason to sit out waits that grew while the holder said nothing, so the first word begins the
// short schedule and the long one anew as well. The words that follow within twice HolderRetryInterval bring a redial only
// once the short schedule's wait since the last has passed, 1 s doubling to HolderRetryInterval, and one that comes sooner
// brings the armed redial forward to that time. The schedules begin anew once for each time the holder was reached, and
// else once a HolderRetryMaxInterval, for a holder that goes on speaking and serves no store. An answer while this link
// dials is that dial's own Hello, whose end says more.
func (self *StorageHolderLink) heard(answer bool) (redials bool, anew bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil || answer && 0 < self.dialingCount {
		return false, false
	}
	if !self.offline {
		self.words += 1
		return false, false
	}
	now := self.clock.Now()
	first := self.heardAt.IsZero() || 2*self.settings.HolderRetryInterval <= now.Sub(self.heardAt)
	if first {
		self.heardInterval = 0
	}
	if due := self.heardAt.Add(self.heardInterval); !first && now.Before(due) {
		if !self.redialing && due.Before(self.redialAt) {
			self.armRedialAfterWithLock(due.Sub(now))
		}
		return false, false
	}
	self.heardAt = now
	self.heardInterval = self.shortIntervalWithLock(self.heardInterval)
	anew = first && (self.heardAnewAt.IsZero() || self.heardAnewAnswers != self.answers ||
		self.settings.HolderRetryMaxInterval <= now.Sub(self.heardAnewAt))
	if anew {
		self.heardAnewAt = now
		self.heardAnewAnswers = self.answers
		self.interval = self.settings.HolderRetryInterval
		self.awaitedAt = now
		self.awaitInterval = 0
		if !self.redialing {
			self.armRedialWithLock()
		}
	}
	return true, anew
}

// The short schedule's wait after last, 0 for its first. Called with stateLock held.
func (self *StorageHolderLink) shortIntervalWithLock(last time.Duration) time.Duration {
	device := self.settings.Device
	if device == nil {
		device = DefaultSidecarStorageSettings().Device
	}
	return storageListenRetry(last, self.settings, device)
}

// The short schedule's wait after awaitInterval. Called with stateLock held.
func (self *StorageHolderLink) nextAwaitIntervalWithLock() time.Duration {
	return self.shortIntervalWithLock(self.awaitInterval)
}

// Arms the next background redial: on the short schedule while somebody waits, else at the interval, which it then
// doubles to the cap. Called with stateLock held.
func (self *StorageHolderLink) armRedialWithLock() {
	if !self.awaitedAt.IsZero() && self.clock.Now().Sub(self.awaitedAt) < self.settings.HolderWaitWindow {
		self.awaitInterval = self.nextAwaitIntervalWithLock()
		self.armRedialAfterWithLock(self.awaitInterval)
		return
	}
	self.awaitInterval = 0
	wait := self.interval
	self.interval = min(2*self.interval, self.settings.HolderRetryMaxInterval)
	self.armRedialAfterWithLock(wait)
}

// Arms the next background redial after wait, in place of the one armed. Called with stateLock held.
func (self *StorageHolderLink) armRedialAfterWithLock(wait time.Duration) {
	if self.stopRedial != nil {
		self.stopRedial()
	}
	self.redialAt = self.clock.Now().Add(wait)
	self.stopRedial = self.clock.AfterFunc(wait, func() {
		go self.redial()
	})
}

// A background redial: an http stream's open, closed at once with no request, since any ACCEPT says the holder is back.
func (self *StorageHolderLink) redial() {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ctx.Err() != nil || self.redialing {
			return false
		}
		self.redialing = true
		return true
	}()
	if !first {
		return
	}
	conn, err := self.dialOnce(self.ctx, protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err == nil {
		conn.Close()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.redialing = false
	if self.offline && self.ctx.Err() == nil {
		self.armRedialWithLock()
	}
}

// Redials at once, at a foreground or the person's retry: nil once the holder answered, ErrStorageHolderOffline while
// it is still away. A link that is online dials nothing. The hints stream's dialer ends its wait at once too.
func (self *StorageHolderLink) Retry(ctx context.Context) error {
	self.stateLock.Lock()
	hints := self.hints
	self.stateLock.Unlock()
	if hints != nil {
		hints.Retry()
	}
	if !self.Offline() {
		return nil
	}
	conn, err := self.dialOnce(ctx, protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err != nil {
		return err
	}
	return conn.Close()
}

// Whether the link is offline now.
func (self *StorageHolderLink) Offline() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.offline
}

// A channel closed at the next change of Offline.
func (self *StorageHolderLink) Changed() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.changed
}

// The wait before the next background redial would be armed, for a test.
func (self *StorageHolderLink) retryInterval() time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.interval
}

// The link's RoundTripper over StorageServiceUrl (NewStorageTransport): an offline link answers each request
// ErrStorageHolderOffline unsent.
func (self *StorageHolderLink) Transport() http.RoundTripper {
	return self.transport
}

// The link's one hints stream to its holder (§9.9's count; storage_hints.go), read into lane until ctx ends or the
// link closes, opened called as each stream's reset completes (StorageHintDialerArgs.Opened). While a dialer runs on
// lane it is the one answered, its opened kept; a call with another lane, a new generation's, ends it and starts one
// on the new lane.
func (self *StorageHolderLink) KeepHints(ctx context.Context, lane *PushHolderLane, opened func()) (*StorageHintDialer, error) {
	if lane == nil {
		return nil, errors.New("storage holder link: hints need a lane")
	}
	dialer, previous, err := func() (*StorageHintDialer, *StorageHintDialer, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ctx.Err() != nil {
			return nil, nil, fmt.Errorf("storage holder link: %w", net.ErrClosed)
		}
		if self.hints != nil && self.hints.lane == lane && !self.hints.ended() {
			return self.hints, nil, nil
		}
		dialer, err := NewStorageHintDialer(ctx, &StorageHintDialerArgs{Link: self, Lane: lane, Opened: opened})
		if err != nil {
			return nil, nil, err
		}
		previous := self.hints
		if previous != nil {
			// ended before the new one dials far, and waited for below, outside the lock its dials take
			previous.cancel()
		}
		self.hints = dialer
		return dialer, previous, nil
	}()
	if previous != nil {
		previous.Close()
	}
	return dialer, err
}

// Ends the background redials and the hints stream, and closes the idle streams.
func (self *StorageHolderLink) Close() {
	self.stateLock.Lock()
	self.cancel()
	if self.stopRedial != nil {
		self.stopRedial()
		self.stopRedial = nil
	}
	hints := self.hints
	self.hints = nil
	self.stateLock.Unlock()
	if hints != nil {
		hints.Close()
	}
	if closer, ok := self.transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
