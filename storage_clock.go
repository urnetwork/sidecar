//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held store's ServiceHost.ClockCheck, in two views (§19.6's clocks row and §11.13.1's work row, as they are answered
// for a holder: QD-1550, storage-plan-holder-clock; QD-1715, storage-host-holder-clock-maxerror; and QD-1726,
// storage-host-step-hold). Hosted evs reads chrony, and while its clock is unsure answers pushes 503 and deletes
// nothing; iOS, Android and macOS give an app no synchronization state it can read, so the literal rule would refuse
// every push to a phone's or a Mac's island. The holder answers instead:
//
//	request    RequestCheck, which the engines' request paths read: always sure. One process writes every fence,
//	           arrival and deadline the store holds and orders them by one clock, so their order holds whatever
//	           true time is; its offset is taken as nothing, and its unsure channel never closes
//	deletion   DeletionCheck, which GC, the purge and evacuation read before they delete (a host built for those jobs
//	           carries it): on every OS a monotonic-step check, every SampleInterval the wall clock and a monotonic
//	           clock that runs through sleep read together, a wall clock that moved against the monotonic one by more
//	           than StepTolerance plus StepSlewPpm of the time between being a step, after which the view is unsure,
//	           deleting nothing, until a hold by the monotonic clock ends (below); and where the OS keeps a
//	           synchronization state, Linux's adjtimex, unsure while it says the clock is not synchronized at all
//	           (STA_UNSYNC or TIME_ERROR), its maximum error reported as the offset but not bounded (QD-1715): the
//	           kernel grows it 500 µs a second between a time daemon's updates, so a bound would tie a holder's GC to
//	           its daemon's poll interval, while what one process's deletions need is that its clock did not step
//	hold       how long a step holds the deletions (QD-1726). A step of at most StepSmallMaxSize holds them for
//	           StepSmallHoldTimeout: it can hurt only an attempt in flight across it, whose arrival it moves apart from
//	           a fence (§11.8's fence row), the age rules having more slack than it moves an age. A larger one holds
//	           them for StepHoldTimeout, past which everything stamped before it is past every age rule. Small steps
//	           that add up past StepSmallMaxSize within one StepHoldTimeout move an age as far as a larger one, so they
//	           hold as one (a reading: the answer speaks of one step). A hold is never shortened by a later step
//
// The deletion view's Sure is so the step check's, not Offset within §19.6's 50 ms as a hosted check's is: a holder's
// one process orders its own fences and margins, which the 50 ms bound exists to keep across processes. The view starts
// unsure and stays so until it has measured, two readings apart; a reading the OS refuses whole is unknown, unsure,
// and the next is measured against the last the OS gave, so a step made meanwhile is seen; and once the check is closed,
// with nothing left to see a step, it is unsure for good.
// Each sure stretch has a channel of its own, closed the moment the clock turns unsure, so a DELETE in flight cancels
// then (host_clock.go). Samples run on the injected Clock's AfterFunc, so a test's fake clock and a fake StorageOsClock
// drive every view; NewStorageOsClock gives this OS's, in storage_clock_linux.go, storage_clock_android.go,
// storage_clock_darwin.go, storage_clock_windows.go and storage_clock_other.go.
//
// Not judged: a step while no process held the store, which no monotonic clock spans; the first reading after open
// is its baseline.
//
// The barriers storage_clock.deletion.before and .after sit around each sample's answer, the edge a DELETE in flight
// cancels at. Safe for concurrent use; no method but a sample does I/O, and a sample's is a system call, never the
// network.

package sidecar

import (
	"context"
	"slices"
	"sync"
	"time"
)

// The clock check's tunables.
type StorageClockSettings struct {
	// How often the deletion view reads the OS: §19.6's every second. Positive.
	SampleInterval time.Duration
	// How far the wall clock may move against the monotonic clock between two readings before the step check calls
	// it a step: §19.6's 50 ms, which §11.8's fence margin and §11.7's collection margins allow. Positive.
	StepTolerance time.Duration
	// Added to StepTolerance per second between two readings: 500 ppm, the most a time daemon slews the clock (RFC
	// 5905's PHI bound), so a slew never reads as a step across a long sleep.
	StepSlewPpm int64
	// The most a small step moves the clock: 10 min (QD-1726), well under the age rules' least slack, an hour (an upload
	// is adopted under 24 h and deleted at 26 h, evacuation waits 25 h). Non-positive takes every step for a larger one.
	StepSmallMaxSize time.Duration
	// How long the deletion view stays unsure after a small step, by the monotonic clock: 1 h (QD-1726), longer than any
	// attempt in flight across it, a push's 10 min and a seal's 30 (§11.8's refuse row). Positive.
	StepSmallHoldTimeout time.Duration
	// How long it stays unsure after a larger one: 26 h, the longest age a deleting job judges by the wall clock (a
	// staged batch's, §11.13; evacuation's 25 h floor), so every object stamped before the step is past it before
	// anything is deleted again. Positive.
	StepHoldTimeout time.Duration
}

// The defaults.
func DefaultStorageClockSettings() *StorageClockSettings {
	return &StorageClockSettings{
		SampleInterval:       1 * time.Second,
		StepTolerance:        50 * time.Millisecond,
		StepSlewPpm:          500,
		StepSmallMaxSize:     10 * time.Minute,
		StepSmallHoldTimeout: 1 * time.Hour,
		StepHoldTimeout:      26 * time.Hour,
	}
}

// One reading of the OS's clocks. Either half may be missing.
type StorageOsClockReading struct {
	// The OS gave its synchronization state (Linux's adjtimex): synced, and the maximum error it keeps, which the
	// deletion view reports and does not bound (QD-1715).
	SyncKnown bool
	Synced    bool
	MaxError  time.Duration
	// The wall clock and a monotonic clock that runs through sleep were read together.
	WallKnown bool
	Wall      time.Time
	// Since an arbitrary origin fixed for the process.
	Monotonic time.Duration
}

// What the deletion view reads: the OS's clocks, or a test's.
type StorageOsClock interface {
	// One reading, taken now. Safe for concurrent use; a system call at most.
	Read() StorageOsClockReading
}

// This OS's clocks (the file header).
func NewStorageOsClock() StorageOsClock {
	return newStorageOsClock()
}

// One small step, at a time by the monotonic clock.
type storageClockStep struct {
	at   time.Duration
	size time.Duration
}

// See the file header.
type StorageClockCheck struct {
	ctx      context.Context
	cancel   context.CancelFunc
	clock    Clock
	osClock  StorageOsClock
	settings *StorageClockSettings
	request  *storageClockRequestView
	deletion *storageClockDeletionView

	stateLock sync.Mutex
	// the last reading of the two clocks the OS gave, and whether there is one
	previous    StorageOsClockReading
	hasPrevious bool
	// whether a step has held the deletions, until when by the monotonic clock, and the newest step's size
	hasHold   bool
	holdUntil time.Duration
	stepSize  time.Duration
	// the small steps within the last StepHoldTimeout, oldest first, since a hold of that length last began. Their sum
	// is at most StepSmallMaxSize and each is past StepTolerance, so they are few
	smallSteps []storageClockStep
	stopTimer  func() bool
	closed     bool
}

// A check reading osClock (nil: NewStorageOsClock) every SampleInterval on clock (nil: real time), until ctx ends or
// Close. settings may be nil for the defaults. Its first reading is taken here.
func NewStorageClockCheck(ctx context.Context, clock Clock, osClock StorageOsClock, settings *StorageClockSettings) *StorageClockCheck {
	if settings == nil {
		settings = DefaultStorageClockSettings()
	}
	if osClock == nil {
		osClock = NewStorageOsClock()
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	check := &StorageClockCheck{
		ctx:      cancelCtx,
		cancel:   cancel,
		clock:    clockOrReal(clock),
		osClock:  osClock,
		settings: settings,
		request:  &storageClockRequestView{never: make(chan struct{})},
		deletion: newStorageClockDeletionView(),
	}
	context.AfterFunc(cancelCtx, check.Close)
	check.sample()
	return check
}

// The request paths' view: always sure.
func (self *StorageClockCheck) RequestCheck() ClockCheck {
	return self.request
}

// The deleting jobs' view: the step check, and the OS's word that its clock is not synchronized.
func (self *StorageClockCheck) DeletionCheck() ClockCheck {
	return self.deletion
}

// Stops sampling. The deletion view is unsure from then on, since nothing sees a step, and a DELETE in flight cancels.
func (self *StorageClockCheck) Close() {
	var stop func() bool
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		self.closed = true
		stop = self.stopTimer
		self.stopTimer = nil
	}()
	if stop != nil {
		stop()
	}
	self.deletion.close()
	self.cancel()
}

// Reads the OS once, sets the deletion view by it, and arms the next sample.
func (self *StorageClockCheck) sample() {
	reading := self.osClock.Read()
	offset, known, sure := func() (time.Duration, bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return 0, false, false
		}
		if !reading.WallKnown {
			return 0, false, false
		}
		// the step check runs on every OS, Linux's synchronized clock among them (QD-1715), and keeps running while
		// the OS says it is not synchronized, so a step its daemon makes when it syncs again is seen
		if self.hasPrevious {
			elapsed := reading.Monotonic - self.previous.Monotonic
			step := reading.Wall.Sub(self.previous.Wall) - elapsed
			tolerance := self.settings.StepTolerance + elapsed.Abs()/(1000*1000)*time.Duration(self.settings.StepSlewPpm)
			switch {
			case elapsed < 0:
				// no monotonic clock runs back, so nothing is known of how far the wall clock moved
				self.holdWithLock(reading.Monotonic, step.Abs(), true)
			case tolerance < step.Abs():
				self.holdWithLock(reading.Monotonic, step.Abs(), self.settings.StepSmallMaxSize < step.Abs())
			}
		}
		measured := self.hasPrevious
		self.previous = reading
		self.hasPrevious = true
		if reading.SyncKnown && !reading.Synced {
			// the OS's own word that its clock is not synchronized at all
			return 0, false, false
		}
		if !measured {
			return 0, false, false
		}
		if self.hasHold && reading.Monotonic < self.holdUntil {
			return self.stepSize, true, false
		}
		if reading.SyncKnown {
			// reported, not bounded (QD-1715)
			return reading.MaxError, true, true
		}
		return 0, true, true
	}()
	testHookBarrier("storage_clock.deletion.before", "")
	self.deletion.set(offset, known, sure)
	testHookBarrier("storage_clock.deletion.after", "")
	stop := self.clock.AfterFunc(self.settings.SampleInterval, self.sample)
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return true
		}
		self.stopTimer = stop
		return false
	}()
	if closed {
		stop()
	}
}

// Holds the deletions for a step of size, found at a reading of the monotonic clock (the file header's hold row): a
// large one, or a small one that adds up with those before it past StepSmallMaxSize, for StepHoldTimeout, which covers
// every step before it; any other for StepSmallHoldTimeout, or as long as the hold it meets.
func (self *StorageClockCheck) holdWithLock(at time.Duration, size time.Duration, large bool) {
	if !large {
		self.smallSteps = slices.DeleteFunc(self.smallSteps, func(step storageClockStep) bool {
			return self.settings.StepHoldTimeout <= at-step.at
		})
		self.smallSteps = append(self.smallSteps, storageClockStep{at: at, size: size})
		total := time.Duration(0)
		for _, step := range self.smallSteps {
			total += step.size
		}
		large = self.settings.StepSmallMaxSize < total
	}
	self.stepSize = size
	if large {
		self.smallSteps = nil
		self.holdUntil = at + self.settings.StepHoldTimeout
	} else if until := at + self.settings.StepSmallHoldTimeout; !self.hasHold || self.holdUntil < until {
		self.holdUntil = until
	}
	self.hasHold = true
}

// The request paths' view (the file header).
type storageClockRequestView struct {
	// never closed
	never chan struct{}
}

// Nothing: one process orders every write the store takes.
func (self *storageClockRequestView) Offset() (time.Duration, bool) {
	return 0, true
}

// Always.
func (self *storageClockRequestView) Sure() bool {
	return true
}

// A channel that never closes.
func (self *storageClockRequestView) UnsureChannel() <-chan struct{} {
	return self.never
}

// The deleting jobs' view, as the last sample left it (the file header).
type storageClockDeletionView struct {
	stateLock sync.Mutex
	// no sample changes it any more
	closed bool
	offset time.Duration
	known  bool
	sure   bool
	// open through one sure stretch, closed at its end, and closed while unsure
	unsureChannel chan struct{}
}

// Unknown and unsure, its channel closed, until a sample measures.
func newStorageClockDeletionView() *storageClockDeletionView {
	unsureChannel := make(chan struct{})
	close(unsureChannel)
	return &storageClockDeletionView{unsureChannel: unsureChannel}
}

// A sample's answer, a sample still running as the view closed changing nothing.
func (self *storageClockDeletionView) set(offset time.Duration, known bool, sure bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	self.setWithLock(offset, known, sure)
}

// Unknown and unsure, for good.
func (self *storageClockDeletionView) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	self.setWithLock(0, false, false)
}

// A new channel as a sure stretch begins, the old one closed as it ends.
func (self *storageClockDeletionView) setWithLock(offset time.Duration, known bool, sure bool) {
	self.offset = offset
	self.known = known
	if sure == self.sure {
		return
	}
	self.sure = sure
	if sure {
		self.unsureChannel = make(chan struct{})
	} else {
		close(self.unsureChannel)
	}
}

// The newest step's size while a hold lasts, else the OS's maximum error where it keeps one, else zero; zero and false
// while unknown.
func (self *storageClockDeletionView) Offset() (time.Duration, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.known {
		return 0, false
	}
	return self.offset, true
}

// Whether the deleting jobs may delete.
func (self *storageClockDeletionView) Sure() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sure
}

// The current sure stretch's channel, or a closed one while unsure.
func (self *storageClockDeletionView) UnsureChannel() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.unsureChannel
}
