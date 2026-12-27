//go:build !ios_extension && !sidecar_http

// The publisher (DESIGN-COMPUTE §26.6's When, §26.7; R-LSTN-3, R-LSTN-7, D-LSTN-10, IC-21; Q-LSTN-10; LSTN-M13-10): one
// goroutine, run, that owns this device's file in its network's listeners repo and the hook's listed set, so both move
// in one order.
//
//	build     each wake that asks for one builds the list as it would publish (the component's build: BuildListenersList
//	          over the last dump and the host's own state, then the gate), a publication: the file, withheld or not,
//	          its own view, its listed set and its content's key, the file's bytes with updated cleared
//	when      a write PublishDelay after the last change of the key, at most one each PublishMinInterval, one each
//	          PublishRefreshInterval with the key unchanged, and at once for a hide or a withholding (a file whose
//	          withheld reason the last write did not carry), each a versionless s/<sidecar_id> (ListenersFileWriter).
//	          A write that fails is tried again PublishMinInterval after it began, with what the list holds then
//	kept      while the repo keeps every version (ListenersKeptFiles: §19.11's format2 gate is closed), a write is for
//	          good, so the writer reads what stands before each and writes nothing where that lists the same: no list is
//	          written again by the clock or by a restart, and one the store lost or never had, as after a move to
//	          another, is there again within PublishRefreshInterval. After PublishKeptDayCount changed lists in 24 hours
//	          the next waits PublishKeptInterval; a hide or a withholding still goes out at once. That holds the device
//	          that changes all day under 5 MB a month (listeners_kept_test.go)
//	hook      the set in force is the last written file's listed set less every port the newest build no longer lists:
//	          a removal (a socket closed, a second socket sharing its port, a hide, a withholding) reaches the sink at
//	          once, on the wake that built it, before any write, and an addition only once the write that lists it has
//	          landed, so the hook never opens more than the last file lists (D-LSTN-10); a write that fails keeps its
//	          additions out. A sink call that fails is tried again HookRetryInterval later. A hook that lost its set, a
//	          rebuilt bridge or a restarted VPN component, takes the set in force whole again at Resend (LSTN-M13-14)
//	timed     a build names the instant it may change by time alone, a grace's end (ListenersAck.GraceEnd) or the first
//	          end of a map, forward or tls entry it holds, and the loop builds again then: at an acknowledgment's lapse
//	          the file goes out withheld at once, every listed port taken from the hook first, and a map's port leaves
//	          the hook as the map ends, so no flow reaches the socket a map hid there unlisted
//	close     the publisher's end takes every port in force out of the hook: with no poll and no write behind it the
//	          set could no longer lose a port a socket gives up, so it holds none (the closed direction)
//
// Rebuild asks for a build from any goroutine and returns at once; Rebuilt waits for one asked later than a call. A
// write runs on a goroutine of its own, so the hook's removals never wait for one. Nothing a dump holds reaches a log
// but counts (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Where the publisher writes this device's file (§26.6's repo).
type ListenersFileWriter interface {
	// Writes data as this device's s/<sidecar_id> in its network's listeners repo, filing the repo first where this
	// device is its filer and none stands. An error means nothing landed, as far as the publisher counts, and it tries
	// again on its schedule.
	WriteListenersFile(ctx context.Context, data []byte) error
}

// A ListenersFileWriter whose repo may keep every version of the file. One that is not this keeps the newest alone.
type ListenersKeptFiles interface {
	ListenersFileWriter
	// Whether a write made now adds a version that stays.
	KeepsVersions() bool
}

// The time PublishKeptDayCount counts writes over.
const listenersKeptDay = 24 * time.Hour

// One build of the list as the gate leaves it.
type listenersPublication struct {
	// the file as it would publish: withheld, with no entries, where the gate withholds
	file *protocol.ListenersFile
	// the list before the gate, its entries kept: what this device's own view shows its person (ListenersOwnList)
	whole *protocol.ListenersFile
	// the own view, own_view set on each
	own []*protocol.ListenersEntry
	// the listed set the file gives: empty where withheld
	listed *ListenersListedSet
	// the file's bytes with updated cleared: what a write compares
	key string
	// what this device's own view shows of the build, its key (listenersViewKeyOf): a change of it is told to every open
	// view of the viewer
	viewKey string
	// when the build may change by time alone, a grace's end or an entry's; zero for none
	changesAt time.Time
	// the gate's inputs have been read once: before, nothing is written, since whether the device may publish is not
	// known yet
	ready bool
	// the reported gate reason follows an available input rather than a fail-closed default
	waitKnown bool
}

// The withheld reason the publication's file carries.
func (self *listenersPublication) withheld() protocol.ListenersWithheld {
	return self.file.GetWithheld()
}

// A publication over file, own and listed, its key computed.
func newListenersPublication(file *protocol.ListenersFile, own []*protocol.ListenersEntry, listed *ListenersListedSet, changesAt time.Time) *listenersPublication {
	keyed := proto.Clone(file).(*protocol.ListenersFile)
	keyed.Updated = 0
	keyBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(keyed)
	if listed == nil {
		listed = &ListenersListedSet{Entries: []*ListenersListedEntry{}}
	}
	return &listenersPublication{file: file, own: own, listed: listed, key: string(keyBytes), changesAt: changesAt}
}

// The key of what a viewer shows of this device's own list (ListenersComponent.ownList): the list before the gate, or
// the file where there is none, with the own view, the gate's withheld reason and the truncated mark, updated aside; two
// builds a viewer shows alike share it.
func listenersViewKeyOf(publication *listenersPublication) string {
	shown := publication.whole
	if shown == nil {
		shown = publication.file
	}
	keyed := &protocol.ListenersFile{
		Withheld:  publication.withheld(),
		Truncated: shown.GetTruncated(),
		Entries:   append(slices.Clone(shown.GetEntries()), publication.own...),
	}
	keyBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(keyed)
	return string(keyBytes)
}

// What a write came to.
type listenersWriteResult struct {
	publication *listenersPublication
	at          time.Time
	err         error
}

// What NewListenersPublisher takes.
type listenersPublisherArgs struct {
	// Builds the newest publication at now, on the loop. Required.
	build  func(now time.Time) *listenersPublication
	writer ListenersFileWriter
	// nil lists nothing to a hook
	sink ListenersHookSink
	// called with each set the hook takes, on the loop, outside every lock; it must not block. Nil for none.
	onListed func(set *ListenersListedSet)
	// called after each build whose own view moved (listenersPublication.viewKey), on the loop, outside every lock; it
	// must not block. Nil for none.
	onViewChanged func()
	settings      *ListenersSettings
	clock         Clock
	log           Logger
	supportLog    SupportLogWriter
}

// The publisher (the file's comment).
type listenersPublisher struct {
	ctx    context.Context
	cancel context.CancelFunc
	args   *listenersPublisherArgs
	// holds at most one wake
	wake chan struct{}
	done chan struct{}

	stateLock sync.Mutex
	// what a wake asks: a build, and whether it follows a hide; each Rebuild's sequence number, and the highest a build
	// has taken
	rebuildWanted bool
	urgentWanted  bool
	rebuildAsked  uint64
	rebuildTaken  uint64
	// the sink's hook lost the set in force, so the next pass hands it the set whole again (Resend)
	resendWanted bool
	// closed after each build, and replaced
	rebuilt chan struct{}
	// a write's result, once it ends
	writeResult *listenersWriteResult
	// published for readers: the newest build and the set in force at the hook
	current *listenersPublication
	inForce *ListenersListedSet
	// closed once the newest write's goroutine has handed its result to the loop; nil before the first
	lastWriteEnded chan struct{}
	// when the last write that landed began, and what it withheld: zero before one
	landedAt       time.Time
	landedWithheld protocol.ListenersWithheld
	// writes begun, and failures, counted, never their contents (I-13)
	writeCount       uint64
	failedWriteCount uint64
	failedHookCount  uint64

	// the loop's own state, read and written on its goroutine alone
	written   *listenersPublication
	writtenAt time.Time
	// when each write of a changed list that landed in the last listenersKeptDay began, oldest first
	landedTimes   []time.Time
	writing       bool
	writeEnded    chan struct{}
	lastAttemptAt time.Time
	lastChangeAt  time.Time
	failed        bool
	urgent        bool
	// the last observed gate reason, held across builds with unavailable inputs
	reportedWithheld protocol.ListenersWithheld
	// the last set's generation the sink took
	generation  uint64
	hookRetryAt time.Time
	// a Resend not yet taken by the sink: kept until one of its calls succeeds, retried as any of them is
	resendOwed bool
}

// A publisher running at once; its first build is made as it starts.
func newListenersPublisher(ctx context.Context, args *listenersPublisherArgs) *listenersPublisher {
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &listenersPublisher{
		ctx:           cancelCtx,
		cancel:        cancel,
		args:          args,
		wake:          make(chan struct{}, 1),
		done:          make(chan struct{}),
		rebuilt:       make(chan struct{}),
		inForce:       &ListenersListedSet{Entries: []*ListenersListedEntry{}},
		rebuildWanted: true,
	}
	go self.run()
	return self
}

// Wakes the loop, joining a wake already waiting.
func (self *listenersPublisher) wakeUp() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Asks for a build; urgent where it follows a hide, which writes at once. Returns the request's sequence number at
// once, which Rebuilt waits for.
func (self *listenersPublisher) Rebuild(urgent bool) uint64 {
	var asked uint64
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.rebuildWanted = true
		self.urgentWanted = self.urgentWanted || urgent
		self.rebuildAsked += 1
		asked = self.rebuildAsked
	}()
	self.wakeUp()
	return asked
}

// Asks for the set in force to go to the sink's hook whole again: the hook lost it, a rebuilt bridge or a restarted VPN
// component, which hold none (ListenersComponent.ResendListed). The loop's next pass hands it over by SetListed under a
// new generation, retried as any sink call is; an empty set owes the hook nothing.
func (self *listenersPublisher) Resend() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.resendWanted = true
	}()
	self.wakeUp()
}

// Waits for a build that took request asked, and answers it; an error once ctx ends or the publisher closes.
func (self *listenersPublisher) Rebuilt(ctx context.Context, asked uint64) (*listenersPublication, error) {
	for {
		var rebuilt chan struct{}
		var current *listenersPublication
		taken := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			rebuilt, current = self.rebuilt, self.current
			return asked <= self.rebuildTaken
		}()
		if taken {
			return current, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.done:
			return nil, fmt.Errorf("%w: the publisher closed", ErrComputeComponentUnavailable)
		case <-rebuilt:
		}
	}
}

// The newest build, nil before the first.
func (self *listenersPublisher) Current() *listenersPublication {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current
}

// Closed once the newest write has handed its result to the loop, nil before the first write.
func (self *listenersPublisher) LastWriteEnded() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lastWriteEnded
}

// The set the hook holds in force.
func (self *listenersPublisher) InForce() *ListenersListedSet {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.inForce
}

// How many writes began, how many failed and how many sink calls failed.
func (self *listenersPublisher) Counts() *ListenersPublishCounts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &ListenersPublishCounts{Writes: self.writeCount, FailedWrites: self.failedWriteCount, FailedHookCalls: self.failedHookCount}
}

// When the last write that landed began, and the reason its file withheld, unspecified where it listed: zero before
// one.
func (self *listenersPublisher) Landed() (time.Time, protocol.ListenersWithheld) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.landedAt, self.landedWithheld
}

// What the publisher has done, in counts alone (I-13): for ur status.
type ListenersPublishCounts struct {
	// Writes begun, each counted as it begins, the failed among them.
	Writes       uint64
	FailedWrites uint64
	// Calls into the hook's sink that failed, each tried again.
	FailedHookCalls uint64
}

// Ends the loop and waits for it and for a write in flight, which ends with it.
func (self *listenersPublisher) Close() {
	self.cancel()
	<-self.done
}

// The loop (the file's comment).
func (self *listenersPublisher) run() {
	defer close(self.done)
	stop := func() bool { return false }
	defer func() {
		stop()
		if self.writing {
			<-self.writeEnded
		}
		self.withdraw()
	}()
	for {
		self.pass()
		stop()
		if at := self.nextWakeAt(); !at.IsZero() {
			stop = ClockAfterFuncAt(self.args.clock, at, self.wakeUp)
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.wake:
		}
	}
}

// One pass: a write's end taken, a build where one is wanted or the gate's instant has come, the hook brought to the
// set it may hold, and a write started where one is due.
func (self *listenersPublisher) pass() {
	var rebuild, urgent, resend bool
	var asked uint64
	var result *listenersWriteResult
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		rebuild, urgent, asked, resend = self.rebuildWanted, self.urgentWanted, self.rebuildAsked, self.resendWanted
		self.rebuildWanted, self.urgentWanted, self.resendWanted = false, false, false
		result, self.writeResult = self.writeResult, nil
	}()
	if resend {
		self.resendOwed = true
	}
	if result != nil {
		self.writing = false
		if result.err == nil {
			if self.written == nil || self.written.key != result.publication.key {
				self.landedTimes = append(self.landedTimes, result.at)
			}
			self.written, self.writtenAt, self.failed = result.publication, result.at, false
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.landedAt = result.at
				self.landedWithheld = result.publication.withheld()
			}()
		} else {
			self.failed = true
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.failedWriteCount += 1
			}()
			self.args.log.Warningf("[listeners] a write of this device's list failed; it is tried again on the schedule")
		}
	}
	now := self.args.clock.Now()
	current := self.Current()
	if current != nil && !current.changesAt.IsZero() && !now.Before(current.changesAt) {
		rebuild = true
	}
	if rebuild || current == nil {
		self.adopt(self.args.build(now), urgent, asked, now)
	}
	self.applyHook(now)
	if !self.writing {
		if due := self.dueAt(now); !due.IsZero() && !now.Before(due) {
			self.startWrite(now)
		}
	}
}

// Whether a write now adds a version that stays (the file's kept row).
func (self *listenersPublisher) keepsVersions() bool {
	files, ok := self.args.writer.(ListenersKeptFiles)
	return ok && files.KeepsVersions()
}

// Until when a changed list waits at now because the last day's writes are for good (the file's kept row); zero for no
// wait.
func (self *listenersPublisher) keptUntil(now time.Time) time.Time {
	settings := self.args.settings
	since := now.Add(-listenersKeptDay)
	self.landedTimes = slices.DeleteFunc(self.landedTimes, func(at time.Time) bool { return !since.Before(at) })
	landedCount := len(self.landedTimes)
	if landedCount < settings.PublishKeptDayCount || !self.keepsVersions() {
		return time.Time{}
	}
	return self.landedTimes[landedCount-1].Add(settings.PublishKeptInterval)
}

// Takes a build as the newest: the debounce's change time where its key moved, and urgent where it follows a hide or
// newly withholds what the last write did not. Only a build whose gate has been read is urgent: one made before is
// withheld for want of a reading, which no write carries, so it would otherwise leave the first real build written at
// once, inside its delay.
func (self *listenersPublisher) adopt(publication *listenersPublication, urgent bool, asked uint64, now time.Time) {
	var rebuilt chan struct{}
	changed, viewChanged := false, false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.current == nil || self.current.key != publication.key {
			changed = true
			self.lastChangeAt = now
		}
		viewChanged = self.current == nil || self.current.viewKey != publication.viewKey
		self.current = publication
		self.rebuildTaken = max(self.rebuildTaken, asked)
		rebuilt = self.rebuilt
		self.rebuilt = make(chan struct{})
	}()
	withheld := publication.withheld()
	if publication.waitKnown && withheld != self.reportedWithheld {
		self.reportedWithheld = withheld
		switch withheld {
		case protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE:
			self.args.supportLog.Event(SupportLogCodeListenersWithheldDisclosure)
		case protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE:
			self.args.supportLog.Event(SupportLogCodeListenersWithheldDevice)
		case protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK:
			self.args.supportLog.Event(SupportLogCodeListenersWithheldNetworkAck)
		case protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN:
			self.args.supportLog.Event(SupportLogCodeListenersWithheldHidden)
		case protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK:
			self.args.supportLog.Event(SupportLogCodeListenersWithheldNetwork)
		}
	}
	close(rebuilt)
	if viewChanged && self.args.onViewChanged != nil {
		self.args.onViewChanged()
	}
	differs := self.written == nil || self.written.key != publication.key
	withholds := withheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED &&
		(self.written == nil || self.written.withheld() != withheld)
	switch {
	case !differs:
		// the newest build is what the last write holds: nothing is owed at once
		self.urgent = false
	case !publication.ready:
	case urgent || (withholds && changed):
		// a withholding is urgent as it comes, not again at each build while a write of it fails
		self.urgent = true
	}
}

// When the next write is due, zero for none (the file's when row).
func (self *listenersPublisher) dueAt(now time.Time) time.Time {
	current := self.Current()
	if current == nil || !current.ready {
		return time.Time{}
	}
	settings := self.args.settings
	if self.written != nil && self.written.key == current.key {
		due := self.writtenAt.Add(settings.PublishRefreshInterval)
		if self.failed {
			due = listenersLater(due, self.lastAttemptAt.Add(settings.PublishMinInterval))
		}
		return due
	}
	switch {
	case self.urgent:
		return now
	case self.failed:
		return self.lastAttemptAt.Add(settings.PublishMinInterval)
	}
	due := self.lastChangeAt.Add(settings.PublishDelay)
	if !self.lastAttemptAt.IsZero() {
		due = listenersLater(due, self.lastAttemptAt.Add(settings.PublishMinInterval))
	}
	return listenersLater(due, self.keptUntil(now))
}

// The later of two times.
func listenersLater(a time.Time, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

// The next instant the loop must wake on its own: a write due, the gate's, a sink call's retry; zero for none.
func (self *listenersPublisher) nextWakeAt() time.Time {
	now := self.args.clock.Now()
	at := time.Time{}
	take := func(candidate time.Time) {
		if !candidate.IsZero() && (at.IsZero() || candidate.Before(at)) {
			at = candidate
		}
	}
	if !self.writing {
		take(self.dueAt(now))
	}
	if current := self.Current(); current != nil {
		take(current.changesAt)
	}
	take(self.hookRetryAt)
	return at
}

// Starts writing the newest build, its updated now, on a goroutine of its own.
func (self *listenersPublisher) startWrite(now time.Time) {
	publication := self.Current()
	changedList := publication.withheld() == protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED &&
		(self.written == nil || self.written.key != publication.key)
	self.lastAttemptAt, self.urgent = now, false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.writeCount += 1
	}()
	file := proto.Clone(publication.file).(*protocol.ListenersFile)
	file.Updated = now.UnixMilli()
	data, err := MarshalListenersFile(file, self.args.settings)
	if err != nil {
		// a list the writer refuses is no write: counted, and tried again on the schedule
		self.failed = true
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.failedWriteCount += 1
		}()
		return
	}
	self.writing = true
	self.writeEnded = make(chan struct{})
	writeEnded := self.writeEnded
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.lastWriteEnded = writeEnded
	}()
	testHookBarrier("listeners_publish.write.before", "")
	go func() {
		defer close(writeEnded)
		ctx, cancel := context.WithTimeout(self.ctx, self.args.settings.PublishWriteTimeout)
		defer cancel()
		err := self.args.writer.WriteListenersFile(ctx, data)
		// The repository accepted the changed list even if the publisher closes before taking the result.
		if err == nil && changedList {
			self.args.supportLog.Event(SupportLogCodeListenersPublished)
		}
		testHookBarrier("listeners_publish.write.after", "")
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.writeResult = &listenersWriteResult{publication: publication, at: now, err: err}
		}()
		self.wakeUp()
	}()
}

// The set the hook may hold: the last written file's listed set less every port the newest build does not hold.
func (self *listenersPublisher) target() *ListenersListedSet {
	target := &ListenersListedSet{Entries: []*ListenersListedEntry{}}
	current := self.Current()
	if self.written == nil || current == nil {
		return target
	}
	for _, entry := range self.written.listed.Entries {
		if current.listed.Holds(entry.Protocol, entry.Port) {
			target.Entries = append(target.Entries, entry)
		}
	}
	return target
}

// Brings the hook to the target (the file's hook row): an addition by SetListed, which swaps the whole set and closes
// what it drops, else a removal by Remove, at once. A hook that lost its set (Resend) takes the target whole by SetListed
// though nothing moved, its ports in force among it, since it holds none of them; one owed an empty target takes what
// the set in force would remove.
func (self *listenersPublisher) applyHook(now time.Time) {
	target := self.target()
	inForce := self.InForce()
	resend := self.resendOwed && 0 < len(target.Entries)
	if !resend && listenersListedSetEqual(inForce, target) {
		self.resendOwed = false
		self.hookRetryAt = time.Time{}
		return
	}
	if sink := self.args.sink; sink != nil && (resend || !slices.Equal(inForce.Ports(), target.Ports())) {
		var err error
		if resend || inForce.Adds(target) {
			// above every generation this device's earlier publishers gave, which the device role holds sets to: the
			// clock's ms where it has passed the last one, else one more
			generation := max(self.generation+1, uint64(max(now.UnixMilli(), 0)))
			testHookBarrier("listeners_publish.hook.set", "")
			err = sink.SetListed(target, generation)
			if err == nil {
				self.generation = generation
			}
		} else {
			testHookBarrier("listeners_publish.hook.remove", "")
			err = sink.Remove(inForce.Removed(target))
		}
		if err != nil {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.failedHookCount += 1
			}()
			self.args.log.Warningf("[listeners] the hook did not take the listed set; it is tried again")
			self.hookRetryAt = now.Add(self.args.settings.HookRetryInterval)
			return
		}
	}
	self.resendOwed = false
	self.hookRetryAt = time.Time{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.inForce = target
	}()
	if self.args.onListed != nil {
		self.args.onListed(target)
	}
}

// Takes every port in force out of the hook as the loop ends (the file's close row), DESIGN §17.7.1's view with them.
func (self *listenersPublisher) withdraw() {
	inForce := self.InForce()
	if len(inForce.Entries) == 0 {
		return
	}
	if sink := self.args.sink; sink != nil {
		testHookBarrier("listeners_publish.hook.withdraw", "")
		if err := sink.Remove(inForce.Ports()); err != nil {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.failedHookCount += 1
			}()
			self.args.log.Warningf("[listeners] the hook did not give up the listed set as the publisher ended")
		}
	}
	empty := &ListenersListedSet{Entries: []*ListenersListedEntry{}}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.inForce = empty
	}()
	if self.args.onListed != nil {
		self.args.onListed(empty)
	}
}

// Whether two sets hold the same entries, descriptions and types included.
func listenersListedSetEqual(a *ListenersListedSet, b *ListenersListedSet) bool {
	return slices.EqualFunc(a.Entries, b.Entries, func(x *ListenersListedEntry, y *ListenersListedEntry) bool {
		return *x == *y
	})
}

// ListenersFileWriter over a Sidecar's evs client and standing config: the network's listeners repo from the state,
// filed first through FileListenersRepo where this device is its filer and none stands, and resumed through it where
// this device filed it and no write has landed in it here yet, so a creation a kill cut short is placed and activated
// before a write needs it; then s/<sidecar_id> written versionless, as format 2's gate admits (§11.7), and outside it as
// the path's own versioning, where every version is kept, as the approval notices are written. There each write reads
// what stands first, and writes nothing where it lists the same. A repo deleted, or none yet on a device that is no
// filer, is an error the schedule tries again. Safe for concurrent use.
type listenersSidecarFiles struct {
	sidecar  *Sidecar
	settings *ListenersSettings

	stateLock sync.Mutex
	// the repos a write of this device's file landed in: active, so nothing of their creation is resumed again
	landed map[Id]bool
}

// See ListenersKeptFiles. Before the client runs nothing says that the gate is open, so a version counts as kept.
func (self *listenersSidecarFiles) KeepsVersions() bool {
	client := self.sidecar.EvsClient()
	return client == nil || !client.Format2Admitted()
}

// See ListenersFileWriter.
func (self *listenersSidecarFiles) WriteListenersFile(ctx context.Context, data []byte) error {
	client := self.sidecar.EvsClient()
	state, sidecarId, ok := listenersSidecarState(self.sidecar)
	if client == nil || !ok {
		return ErrListenersNoState
	}
	repoId, err := self.repo(withStatementUpkeep(ctx), client, state, sidecarId)
	if err != nil {
		return err
	}
	if err := writeListenersFile(ctx, client.Repo(repoId), sidecarId, data, self.settings); err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.landed == nil {
			self.landed = map[Id]bool{}
		}
		self.landed[repoId] = true
	}()
	return nil
}

// Writes data as sidecarId's file in the network's listeners repo, under the versioning its gate gives
// (EvsListenersVersioning). Where that keeps every version, nothing is written over a file that lists the same, and a
// version is written whole: a file this small rides in its own version with its chain, so a diff would add to each
// version and save nothing.
func writeListenersFile(ctx context.Context, repo *EvsRepo, sidecarId Id, data []byte, settings *ListenersSettings) error {
	kept := !repo.client.Format2Admitted()
	versioning := EvsVersioningOff
	if kept {
		if listenersFileStands(ctx, repo, sidecarId, data, settings) {
			return nil
		}
		versioning = EvsVersioningKeepSetting
	}
	_, err := repo.WritePaths(ctx, &EvsWritePathsArgs{
		Writes: []*EvsPathWrite{{
			Path:            ListenersFilePath(sidecarId),
			Content:         bytes.NewReader(data),
			ForceCheckpoint: kept,
			Options:         &EvsWriteOptions{Versioning: versioning},
		}},
	})
	return err
}

// Whether the file that stands at sidecarId's path lists what data lists, updated aside; false where none stands or it
// does not read, so data is written.
func listenersFileStands(ctx context.Context, repo *EvsRepo, sidecarId Id, data []byte, settings *ListenersSettings) bool {
	held := &listenersCappedBuffer{max: settings.FileMaxByteCount}
	_, err := repo.ReadHead(ctx, &EvsReadArgs{
		RefName: EvsMainRefName, Path: ListenersFilePath(sidecarId), Fresh: true, MaxByteCount: int64(settings.FileMaxByteCount),
	}, held)
	if err != nil || held.refused {
		return false
	}
	standing, err := ParseListenersFile(held.Bytes(), sidecarId, settings)
	if err != nil {
		return false
	}
	next, err := ParseListenersFile(data, sidecarId, settings)
	if err != nil {
		return false
	}
	standing.Updated, next.Updated = 0, 0
	return proto.Equal(standing, next)
}

// The network's listeners repo, filed where this device files it and none stands, and resumed where this device filed
// it and no write landed in it here yet.
func (self *listenersSidecarFiles) repo(ctx context.Context, client *EvsClient, state *ConfigState, sidecarId Id) (Id, error) {
	if repo := state.ListenersRepo(); repo != nil {
		deletion := repo.GetDeletion()
		if deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0 {
			return Id{}, fmt.Errorf("%w: the network's listeners repo is deleted", ErrListenersRepoNoState)
		}
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			return Id{}, fmt.Errorf("%w: a listeners repo row of %d bytes: %w", ErrListenersRepoNoState, len(repo.GetRepoId()), err)
		}
		landed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.landed[repoId]
		}()
		if landed || !listenersRepoCreatedBy(repo, sidecarId) {
			return repoId, nil
		}
	} else if !ListenersRepoDue(state, sidecarId) {
		return Id{}, fmt.Errorf("%w: none stands yet, and this device does not file it", ErrListenersRepoNoState)
	}
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok || client.args.FileStatement == nil {
		return Id{}, ErrListenersRepoUnwired
	}
	result, err := FileListenersRepo(ctx, &ListenersRepoArgs{
		SidecarId:     sidecarId,
		State:         authority.client.State,
		CatchUp:       authority.client.CatchUp,
		FileStatement: client.args.FileStatement,
		CreateRepo:    client.CreateRepo,
	})
	if err != nil {
		// refused, or filed with its placement or activation cut short, which the next write resumes
		return Id{}, err
	}
	return result.RepoId, nil
}
