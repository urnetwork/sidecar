//go:build !sidecar_http && !sidecar_page && !ios_extension

// The device's side of a holder's hints (§9.9's kind 2, §6.8's Local stores; D-PROTO-24, D-SOCK-17): a Community
// device keeps one hints stream open to its holder, and feeds what it reads into that holder's lane of its push feed
// (push_holder.go), where its subscribers hear it as they hear the resident's hints.
//
//	open      a dial gives one evs/store stream of kind 2, its header in the OPEN: the device's StorageHolderLink's,
//	          whose KeepHints keeps the one stream a device holds to its holder (§9.9's count), or a test's or the
//	          holder's own in-process DialStream. The lane restarts, and the stream's reset, a run of PushReset parts
//	          until one is complete, carries every topic that moved while no stream was open (§22.5's "hints after a
//	          reconnect"); Opened runs then, where a device re-creates its leases, which a holder that restarted lost
//	          (§11.10's Local stores)
//	lost      a stream that ends, one the lane asks to reopen (its seq gap or abandoned run), and one whose frame does
//	          not decode or passes Hints.FrameMaxByteCount, is closed. One that carried its complete reset and then a
//	          hint, or lived HolderRetryInterval, is followed by the next at once; one that carried its reset alone,
//	          or that the lane asked to reopen past its reset, which no honest holder's stream gives, by one more at
//	          once and then on the backoff's waits, so a holder that ends every stream so costs a dial per wait
//	away      a link that finds its holder away answers ErrStorageHolderOffline, and the dialer waits for the link's
//	          own redials (HolderRetryInterval, 30 s, doubling to HolderRetryMaxInterval, 10 min) to find it back; any
//	          other failure, a refusal or a stream lost before its reset completed, waits the same doubling here
//	retry     Retry ends a wait at once: a foreground or the person's retry, which StorageHolderLink.Retry passes on
//
// The dialer writes nothing on kind 2, and nothing here logs a topic or a version (I-13). StorageHintRouterSettingsOf
// gives a held store's router its limits from SidecarStorageSettings.Hints, so every limit is a setting (QD-702).
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A held store's router settings from its storage settings: the defaults, with Hints' coalescing, bodies, queue,
// client life, client streams and table, and ListenStreamCount as its streams' bound, each taken where it is positive,
// as SidecarSettings' validation holds it. settings nil gives the defaults.
func StorageHintRouterSettingsOf(settings *SidecarStorageSettings) *StorageHintRouterSettings {
	router := DefaultStorageHintRouterSettings()
	if settings == nil {
		return router
	}
	if 0 < settings.ListenStreamCount {
		router.StreamMaxCount = settings.ListenStreamCount
	}
	hints := settings.Hints
	if hints == nil {
		return router
	}
	if 0 < hints.CoalesceInterval {
		router.CoalesceInterval = hints.CoalesceInterval
	}
	if 0 < hints.TopicHintBodyCount {
		router.TopicHintBodyCount = hints.TopicHintBodyCount
	}
	if 0 < hints.StreamQueueMaxCount {
		router.StreamQueueMaxCount = hints.StreamQueueMaxCount
	}
	if 0 < hints.ClientIdleLifetime {
		router.ClientIdleLifetime = hints.ClientIdleLifetime
	}
	if 0 < hints.ClientStreamMaxCount {
		router.ClientStreamMaxCount = hints.ClientStreamMaxCount
	}
	if 0 < hints.TableMaxByteCount {
		router.TableMaxByteCount = hints.TableMaxByteCount
	}
	return router
}

// One evs/store stream of kind 2 to the holder, its StoreOpen header sent.
type StorageHintDial func(ctx context.Context) (net.Conn, error)

// What NewStorageHintDialer takes.
type StorageHintDialerArgs struct {
	// The device's link to its holder, whose Dial gives each stream and whose offline state the dialer waits out.
	// Exactly one of Link and Dial.
	Link *StorageHolderLink
	// A test's or the holder's own dial, in place of a link's.
	Dial StorageHintDial
	// The holder's lane of the device's push feed (PushClient.HolderLane). Required.
	Lane *PushHolderLane
	// Called on the dialer's goroutine as each stream's reset completes, where a device re-creates its leases; it must
	// not block. nil for none.
	Opened func()
	// HolderRetryInterval, HolderRetryMaxInterval and Hints.FrameMaxByteCount. nil takes the link's, or the defaults.
	Settings *SidecarStorageSettings
	// nil takes the link's clock, or real time.
	Clock Clock
}

// What a dialer has counted.
type StorageHintDialerStats struct {
	// Streams opened, and dials that failed, each while the link was offline among them.
	OpenCount      uint64
	DialErrorCount uint64
	// Streams lost, and of them the ones the lane asked to reopen.
	LostCount   uint64
	ReopenCount uint64
	// Resets completed, and hints taken.
	ResetCount uint64
	HintCount  uint64
}

// See the file header.
type StorageHintDialer struct {
	ctx      context.Context
	cancel   context.CancelFunc
	link     *StorageHolderLink
	dial     StorageHintDial
	lane     *PushHolderLane
	opened   func()
	settings *SidecarStorageSettings
	clock    Clock
	retry    chan struct{}
	done     chan struct{}
	stats    *MonitorValue[StorageHintDialerStats]
}

// A dialer, running until ctx ends or Close.
func NewStorageHintDialer(ctx context.Context, args *StorageHintDialerArgs) (*StorageHintDialer, error) {
	if args == nil || args.Lane == nil || (args.Link == nil) == (args.Dial == nil) {
		return nil, errors.New("storage hints: a dialer needs its Lane and exactly one of a Link and a Dial")
	}
	settings, clock, dial := args.Settings, args.Clock, args.Dial
	if link := args.Link; link != nil {
		if settings == nil {
			settings = link.settings
		}
		if clock == nil {
			clock = link.clock
		}
		dial = func(ctx context.Context) (net.Conn, error) {
			return link.Dial(ctx, protocol.StoreOpenKind_STORE_OPEN_HINTS)
		}
	}
	if settings == nil {
		settings = DefaultSidecarStorageSettings()
	}
	if settings.Hints == nil {
		copied := *settings
		copied.Hints = defaultSidecarStorageHintsSettings()
		settings = &copied
	}
	if settings.HolderRetryInterval <= 0 || settings.HolderRetryMaxInterval < settings.HolderRetryInterval || settings.Hints.FrameMaxByteCount <= 0 {
		return nil, errors.New("storage hints: settings out of range")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &StorageHintDialer{
		ctx:      cancelCtx,
		cancel:   cancel,
		link:     args.Link,
		dial:     dial,
		lane:     args.Lane,
		opened:   args.Opened,
		settings: settings,
		clock:    clockOrReal(clock),
		retry:    make(chan struct{}, 1),
		done:     make(chan struct{}),
		stats:    NewMonitorValue(StorageHintDialerStats{}),
	}
	go self.run()
	return self, nil
}

// The holder whose stream this is.
func (self *StorageHintDialer) HolderId() Id {
	return self.lane.HolderId()
}

// Ends a wait at once: a foreground, or the person's retry.
func (self *StorageHintDialer) Retry() {
	select {
	case self.retry <- struct{}{}:
	default:
	}
}

// Ends the stream and the redials, and waits for them.
func (self *StorageHintDialer) Close() {
	self.cancel()
	<-self.done
}

// Whether the dialer has stopped, or been told to.
func (self *StorageHintDialer) ended() bool {
	return self.ctx.Err() != nil
}

// What the dialer has counted, and a channel closed at its next change.
func (self *StorageHintDialer) Stats() (StorageHintDialerStats, chan struct{}) {
	return self.stats.Get()
}

// Counts in the stats, waking a waiter on them.
func (self *StorageHintDialer) count(update func(stats *StorageHintDialerStats)) {
	self.stats.Update(func(stats StorageHintDialerStats) StorageHintDialerStats {
		update(&stats)
		return stats
	})
}

// How one stream went: whether it carried its complete reset, and whether it was healthy, a stream whose loss
// reopens it at once: its reset, then a hint or HolderRetryInterval's life, and no reopen the lane asked for.
type storageHintServed struct {
	resetDone bool
	healthy   bool
}

// The file header's open, lost and away.
func (self *StorageHintDialer) run() {
	defer close(self.done)
	// the wait the backoff last took, 0 before any or after a healthy stream, and whether the last stream lost
	// carried its reset alone
	interval := time.Duration(0)
	resetAlone := false
	for self.ctx.Err() == nil {
		conn, err := self.dial(self.ctx)
		if err != nil {
			self.count(func(stats *StorageHintDialerStats) { stats.DialErrorCount += 1 })
			if self.ctx.Err() != nil {
				return
			}
			if self.link != nil && errors.Is(err, ErrStorageHolderOffline) {
				self.awaitOnline()
				continue
			}
			interval = self.backoff(interval)
			continue
		}
		self.count(func(stats *StorageHintDialerStats) { stats.OpenCount += 1 })
		served := self.serve(conn)
		self.count(func(stats *StorageHintDialerStats) { stats.LostCount += 1 })
		switch {
		case self.ctx.Err() != nil:
			return
		case served.healthy:
			interval, resetAlone = 0, false
		case served.resetDone && !resetAlone:
			resetAlone = true
		default:
			interval = self.backoff(interval)
		}
	}
}

// Waits the backoff's next step, HolderRetryInterval doubling to HolderRetryMaxInterval from the last, or until Retry:
// the step taken.
func (self *StorageHintDialer) backoff(interval time.Duration) time.Duration {
	if interval == 0 {
		interval = self.settings.HolderRetryInterval
	} else {
		interval = min(2*interval, self.settings.HolderRetryMaxInterval)
	}
	select {
	case <-self.ctx.Done():
	case <-self.retry:
	case <-self.clock.After(interval):
	}
	return interval
}

// Waits while the link is offline, its own redials finding the holder back, or until Retry.
func (self *StorageHintDialer) awaitOnline() {
	for {
		changed := self.link.Changed()
		if !self.link.Offline() {
			return
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.retry:
			return
		case <-changed:
		}
	}
}

// Reads conn into the lane until it ends or the lane asks to reopen it: see the file header's open and lost.
func (self *StorageHintDialer) serve(conn net.Conn) (served storageHintServed) {
	defer conn.Close()
	stop := context.AfterFunc(self.ctx, func() { conn.Close() })
	defer stop()
	// a Retry from before the stream opened had no wait left to end: the stream's loss waits by its own rules
	select {
	case <-self.retry:
	default:
	}
	openedAt := self.clock.Now()
	hinted, reopened := false, false
	defer func() {
		lived := self.settings.HolderRetryInterval <= self.clock.Now().Sub(openedAt)
		served.healthy = served.resetDone && !reopened && (hinted || lived)
	}()
	self.lane.Restart()
	reader := NewStorageHintReader(conn, self.settings.Hints.FrameMaxByteCount)
	for {
		frame, err := reader.Next()
		if err != nil {
			return served
		}
		reopen := false
		if frame.Reset != nil {
			reopen = self.lane.ApplyResetPart(frame.Reset)
			if frame.Reset.GetComplete() && !reopen {
				served.resetDone = true
				self.count(func(stats *StorageHintDialerStats) { stats.ResetCount += 1 })
				if self.opened != nil {
					self.opened()
				}
			}
		} else {
			reopen = self.lane.ApplyHint(frame.Hint)
			hinted = true
			self.count(func(stats *StorageHintDialerStats) { stats.HintCount += 1 })
		}
		if reopen {
			reopened = true
			self.count(func(stats *StorageHintDialerStats) { stats.ReopenCount += 1 })
			return served
		}
	}
}
