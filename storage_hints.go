//go:build !sidecar_http && !sidecar_page && !ios_extension

// The device's side of a holder's hints (§9.9's kind 2, §6.8's Local stores; D-PROTO-24, D-SOCK-17): a Community
// device keeps one hints stream open to each holder whose store it reads, and feeds what it reads into that holder's
// lane of its push feed (push_holder.go), where its subscribers hear it as they hear the resident's hints.
//
//	open      Dial gives one evs/store stream of kind 2, its header written (storage-socket's dialer to the holder,
//	          or the holder's own in-process DialStream); the lane restarts, and the stream's reset, a run of
//	          PushReset parts until one is complete, carries every topic that moved while no stream was open
//	          (§22.5's "hints after a reconnect")
//	lost      a stream that ends, or one the lane asks to reopen (its seq gap, its abandoned run, a frame that does
//	          not decode or passes Hints.FrameMaxByteCount), is closed and opened again at once once it had carried
//	          a complete reset; one that never did waits HolderRetryInterval, 30 s doubling to
//	          HolderRetryMaxInterval, 10 min, before the next dial, which Retry (a foreground, the person's retry)
//	          ends early
//	one       StorageHintHolders keeps at most one dialer per holder, so a device holds one hints stream to each
//	          (§9.9's count)
//
// Nothing here writes to the stream: the dialer writes nothing on kind 2. Nothing logs a topic or a version (I-13).
// StorageHintRouterSettingsOf gives the holder's router its limits from SidecarStorageSettings.Hints, every limit a
// setting (QD-702). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// The holder's router's settings from a device's storage settings: the defaults, with Hints' coalescing, body count,
// queue and client life, and the listener's stream count as its streams' bound. settings nil gives the defaults.
func StorageHintRouterSettingsOf(settings *SidecarStorageSettings) *StorageHintRouterSettings {
	router := DefaultStorageHintRouterSettings()
	if settings == nil {
		return router
	}
	if 0 < settings.ListenStreamCount {
		router.StreamMaxCount = settings.ListenStreamCount
	}
	if hints := settings.Hints; hints != nil {
		router.CoalesceInterval = hints.CoalesceInterval
		router.TopicHintBodyCount = hints.TopicHintBodyCount
		if 0 < hints.StreamQueueMaxCount {
			router.StreamQueueMaxCount = hints.StreamQueueMaxCount
		}
		router.ClientIdleLifetime = hints.ClientIdleLifetime
	}
	return router
}

// One evs/store stream of kind 2 to the holder, its StoreOpen header written.
type StorageHintDial func(ctx context.Context) (net.Conn, error)

// What NewStorageHintDialer takes.
type StorageHintDialerArgs struct {
	// Required.
	Dial StorageHintDial
	// The holder's lane of the device's push feed (PushClient.HolderLane). Required.
	Lane *PushHolderLane
	// nil takes the defaults.
	Settings *SidecarStorageSettings
	// nil is real time.
	Clock Clock
}

// What a dialer has counted.
type StorageHintDialerStats struct {
	// Streams opened, and dials that failed.
	OpenCount      uint64
	DialErrorCount uint64
	// Streams the lane asked to reopen.
	ReopenCount uint64
	// Reset runs completed, and hints taken.
	ResetCount uint64
	HintCount  uint64
}

// See the file header.
type StorageHintDialer struct {
	ctx      context.Context
	cancel   context.CancelFunc
	dial     StorageHintDial
	lane     *PushHolderLane
	settings *SidecarStorageSettings
	clock    Clock
	retry    chan struct{}
	done     chan struct{}

	stateLock sync.Mutex
	stats     StorageHintDialerStats
	// closed and replaced as stats change, for a test's wait
	changed chan struct{}
}

// A dialer, running until ctx ends or Close.
func NewStorageHintDialer(ctx context.Context, args *StorageHintDialerArgs) (*StorageHintDialer, error) {
	if args == nil || args.Dial == nil || args.Lane == nil {
		return nil, errors.New("storage hints: a dialer needs its Dial and Lane")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarStorageSettings()
	}
	if settings.Hints == nil {
		copied := *settings
		copied.Hints = defaultSidecarStorageHintsSettings()
		settings = &copied
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &StorageHintDialer{
		ctx:      cancelCtx,
		cancel:   cancel,
		dial:     args.Dial,
		lane:     args.Lane,
		settings: settings,
		clock:    clockOrReal(args.Clock),
		retry:    make(chan struct{}, 1),
		done:     make(chan struct{}),
		changed:  make(chan struct{}),
	}
	go self.run()
	return self, nil
}

// The holder whose stream this is.
func (self *StorageHintDialer) HolderId() Id {
	return self.lane.HolderId()
}

// Ends a retry wait at once: a foreground, or the person's retry.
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

// What the dialer has counted, and a channel closed at its next change.
func (self *StorageHintDialer) Stats() (StorageHintDialerStats, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stats, self.changed
}

func (self *StorageHintDialer) count(update func(stats *StorageHintDialerStats)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	update(&self.stats)
	close(self.changed)
	self.changed = make(chan struct{})
}

// The file header's open and lost.
func (self *StorageHintDialer) run() {
	defer close(self.done)
	interval := time.Duration(0)
	for self.ctx.Err() == nil {
		served := false
		conn, err := self.dial(self.ctx)
		if err == nil {
			self.count(func(stats *StorageHintDialerStats) { stats.OpenCount += 1 })
			served = self.serve(conn)
		} else {
			self.count(func(stats *StorageHintDialerStats) { stats.DialErrorCount += 1 })
		}
		if self.ctx.Err() != nil {
			return
		}
		if served {
			interval = 0
			continue
		}
		if interval == 0 {
			interval = self.settings.HolderRetryInterval
		} else {
			interval = min(2*interval, self.settings.HolderRetryMaxInterval)
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.retry:
		case <-self.clock.After(interval):
		}
	}
}

// Reads conn into the lane until it ends or the lane asks to reopen it. Whether it carried a complete reset.
func (self *StorageHintDialer) serve(conn net.Conn) (served bool) {
	defer conn.Close()
	stop := context.AfterFunc(self.ctx, func() { conn.Close() })
	defer stop()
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
			if frame.Reset.Complete && !reopen {
				served = true
				self.count(func(stats *StorageHintDialerStats) { stats.ResetCount += 1 })
			}
		} else {
			reopen = self.lane.ApplyHint(frame.Hint)
			self.count(func(stats *StorageHintDialerStats) { stats.HintCount += 1 })
		}
		if reopen {
			self.count(func(stats *StorageHintDialerStats) { stats.ReopenCount += 1 })
			return served
		}
	}
}

// One dialer per holder (the file header's one). Safe for concurrent use.
type StorageHintHolders struct {
	stateLock sync.Mutex
	dialers   map[Id]*StorageHintDialer
}

// None yet.
func NewStorageHintHolders() *StorageHintHolders {
	return &StorageHintHolders{dialers: map[Id]*StorageHintDialer{}}
}

// The holder's dialer, made from args when there is none: a second Keep for one holder keeps the first's stream.
func (self *StorageHintHolders) Keep(ctx context.Context, args *StorageHintDialerArgs) (*StorageHintDialer, error) {
	if args == nil || args.Lane == nil {
		return nil, errors.New("storage hints: a dialer needs its Lane")
	}
	holderId := args.Lane.HolderId()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if dialer, ok := self.dialers[holderId]; ok {
		return dialer, nil
	}
	dialer, err := NewStorageHintDialer(ctx, args)
	if err != nil {
		return nil, err
	}
	self.dialers[holderId] = dialer
	return dialer, nil
}

// Closes the holder's dialer, if any: the store moved, or the device left it.
func (self *StorageHintHolders) Drop(holderId Id) {
	self.stateLock.Lock()
	dialer, ok := self.dialers[holderId]
	delete(self.dialers, holderId)
	self.stateLock.Unlock()
	if ok {
		dialer.Close()
	}
}

// Retry on every dialer.
func (self *StorageHintHolders) Retry() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, dialer := range self.dialers {
		dialer.Retry()
	}
}

// Closes every dialer.
func (self *StorageHintHolders) Close() {
	self.stateLock.Lock()
	dialers := self.dialers
	self.dialers = map[Id]*StorageHintDialer{}
	self.stateLock.Unlock()
	for _, dialer := range dialers {
		dialer.Close()
	}
}
