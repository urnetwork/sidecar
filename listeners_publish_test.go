//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One thing the world saw happen, in the order it happened: a write begun (its file), the hook's swap (its ports and
// generation), a removal from the hook (its ports), or an address claim.
type testListenersEvent struct {
	kind       string
	file       *protocol.ListenersFile
	ports      []sidecar.ListenersListedPort
	generation uint64
}

// The repo as a test sees it: each write logged, then answered by err, or with manual set by a result the test sends.
type testListenersFiles struct {
	world   *testListenersWorld
	results chan error

	stateLock sync.Mutex
	manual    bool
	err       error
	// the repo keeps every version (sidecar.ListenersKeptFiles)
	kept bool
	// what the device knows to be missing for a write to land
	missing error
}

// See sidecar.ListenersKeptFiles.
func (self *testListenersFiles) KeepsVersions() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.kept
}

// The repo keeps every version, or the newest alone, from now on.
func (self *testListenersFiles) keep(kept bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kept = kept
}

func (self *testListenersFiles) FileWaits() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.missing
}

// From now on the device knows that err keeps a write from landing, and one tried all the same answers it; nil for
// nothing missing.
func (self *testListenersFiles) miss(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.manual, self.err, self.missing = false, err, err
}

func (self *testListenersFiles) WriteListenersFile(ctx context.Context, data []byte) error {
	file, err := sidecar.ParseListenersFile(data, self.world.sidecarId, self.world.settings)
	if err != nil {
		self.world.t.Errorf("a write the readers refuse: %v", err)
	}
	self.world.events <- &testListenersEvent{kind: "write", file: file}
	manual, preset := func() (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.manual, self.err
	}()
	if !manual {
		return preset
	}
	select {
	case err := <-self.results:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Writes answer err from now on.
func (self *testListenersFiles) answer(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.manual, self.err = false, err
}

// Writes wait for the test's result from now on.
func (self *testListenersFiles) hold() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.manual = true
}

// The device role's listed set as a test sees it: each call logged.
type testListenersSink struct {
	world *testListenersWorld
}

func (self *testListenersSink) SetListed(set *sidecar.ListenersListedSet, generation uint64) error {
	// the answer is read before the call is logged, so a test that saw the call knows what it answered
	err := func() error {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		return self.world.sinkErr
	}()
	self.world.events <- &testListenersEvent{kind: "set", ports: set.Ports(), generation: generation}
	return err
}

func (self *testListenersSink) Remove(ports []sidecar.ListenersListedPort) error {
	self.world.events <- &testListenersEvent{kind: "remove", ports: slices.Clone(ports)}
	return nil
}

// listeners:publish's acknowledgments as a test sets them.
type testListenersAcks struct {
	stateLock sync.Mutex
	ack       sidecar.ListenersAck
}

func (self *testListenersAcks) Publish(ctx context.Context) (*sidecar.ListenersAck, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ack := self.ack
	return &ack, nil
}

func (self *testListenersAcks) set(ack sidecar.ListenersAck) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ack = ack
}

// The network's listeners block as a test sets it.
type testListenersNetwork struct {
	stateLock sync.Mutex
	publishes bool
}

func (self *testListenersNetwork) Publishes(now time.Time) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.publishes, nil
}

// A listeners world on a fake clock: one component bound to a host whose maps the test sets, with a fake repo, sink,
// acknowledgments, block and, on a desktop, discoverer; what it does logged in one order.
type testListenersWorld struct {
	t          *testing.T
	clock      *sidecartest.FakeClock
	settings   *sidecar.ListenersSettings
	sidecarId  sidecar.Id
	component  *sidecar.ListenersComponent
	files      *testListenersFiles
	acks       *testListenersAcks
	network    *testListenersNetwork
	discoverer *testListenersDiscoverer
	events     chan *testListenersEvent
	claims     chan struct{}
	// the network's listeners repo and config as the component's viewer reads them
	viewFiles   *testListenersViewFiles
	viewNetwork *testListenersViewNetwork
	// ends the binding, as its host's going away does; the test's cleanup calls it too
	unbind func()

	stateLock sync.Mutex
	maps      []*bridge.BridgeRuleMap
	claimErr  error
	// what the sink's swaps answer, after each is logged
	sinkErr error
	log     *testPinLog
}

// The member a world's device is a device of.
var testListenersWorldMember = sidecar.NewId()

// What a world's device is.
type testListenersDevice struct {
	// lists its sockets: a desktop, which needs its person's confirmation, and claims its address
	desktop bool
	// binds a claim of the overlay address though it lists no sockets, as no app device does, so a test can hold that
	// it is never called
	claims bool
	// the acknowledgment that covers it at the start
	ack sidecar.ListenersAck
	// a desktop's sockets, in its first dump
	sockets []*sidecar.ListenersSocket
}

// A world bound at the clock's start, the network's block leaving its device publishing; its acknowledgment has been read
// and a desktop's first dump taken.
func newTestListenersWorld(t *testing.T, device *testListenersDevice) *testListenersWorld {
	t.Helper()
	world := &testListenersWorld{
		t:         t,
		clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		settings:  sidecar.DefaultListenersSettings(),
		sidecarId: sidecar.NewId(),
		acks:      &testListenersAcks{ack: device.ack},
		network:   &testListenersNetwork{publishes: true},
		events:    make(chan *testListenersEvent, 256),
		claims:    make(chan struct{}, 16),
		log:       &testPinLog{},
	}
	world.files = &testListenersFiles{world: world, results: make(chan error, 16)}
	store, err := sidecartest.NewFakeStore().Root().Directory("listeners", "listeners")
	if err != nil {
		t.Fatal(err)
	}
	// the viewer's config: this device alone, a member's, at a documentation address
	world.viewFiles = newTestListenersViewFiles()
	viewNetwork := &testListenersViewNetwork{config: &sidecar.ListenersViewConfig{
		ViewerMemberId: testListenersWorldMember,
		Devices: []*sidecar.ListenersViewDevice{{SidecarId: world.sidecarId, ClientName: "this", MemberId: testListenersWorldMember,
			Address: netip.MustParseAddr("100.64.0.9")}},
	}}
	component, err := sidecar.NewListenersComponent(&sidecar.ListenersComponentArgs{
		SidecarId:       func() (sidecar.Id, bool) { return world.sidecarId, true },
		Settings:        world.settings,
		Clock:           world.clock,
		Store:           func() (sidecar.SidecarStore, error) { return store, nil },
		Acknowledgments: world.acks,
		Network:         world.network,
		Files:           world.files,
		ViewNetwork:     viewNetwork,
		ViewFiles:       world.viewFiles,
		Log:             world.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.component = component
	world.viewNetwork = viewNetwork
	host := &sidecar.ListenersHost{
		Inputs: func() *sidecar.ListenersInputs {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return &sidecar.ListenersInputs{Maps: slices.Clone(world.maps)}
		},
		Sink: &testListenersSink{world: world},
	}
	if device.desktop {
		world.discoverer = newTestListenersDiscoverer()
		world.discoverer.set(device.sockets, nil)
		host.Discoverer = world.discoverer
	}
	if device.desktop || device.claims {
		host.ClaimAddress = func(ctx context.Context) error {
			world.claims <- struct{}{}
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return world.claimErr
		}
	}
	unbind, err := component.Bind(host)
	if err != nil {
		t.Fatal(err)
	}
	world.unbind = unbind
	t.Cleanup(unbind)
	ctx, cancel := context.WithTimeout(context.Background(), sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if err := component.AwaitAcknowledgmentsForTest(ctx); err != nil {
		t.Fatal(err)
	}
	if err := component.AwaitDumpForTest(ctx); err != nil {
		t.Fatal(err)
	}
	return world
}

// Waits for the newest write's result to be taken (SettleWriteForTest): for a write whose answer the test knows comes.
func (self *testListenersWorld) settle() {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if err := self.component.SettleWriteForTest(ctx); err != nil {
		self.t.Fatal(err)
	}
}

// A TCP map of the host's overlay address at port, onto a documentation address.
func testListenersMap(port uint32) *bridge.BridgeRuleMap {
	return &bridge.BridgeRuleMap{
		MapId:      []byte{byte(port >> 8), byte(port)},
		Protocol:   6,
		Ports:      []*bridge.BridgePortRange{{First: port, Last: port}},
		Target:     []byte{192, 0, 2, 10},
		TargetPort: port,
	}
}

// The host's maps from now on, a build asked as the host's change notice asks it, and the passes it asked waited for,
// so the change is the clock's time's.
func (self *testListenersWorld) setMaps(ports ...uint32) {
	self.t.Helper()
	maps := []*bridge.BridgeRuleMap{}
	for _, port := range ports {
		maps = append(maps, testListenersMap(port))
	}
	self.setRuleMaps(maps...)
}

// The host's maps from now on, as setMaps.
func (self *testListenersWorld) setRuleMaps(maps ...*bridge.BridgeRuleMap) {
	self.t.Helper()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.maps = maps
	}()
	self.component.Changed()
	self.sync()
}

// Waits for a round of the component's watch begun after the call (RereadAcknowledgmentsForTest): after the test
// changed what its fake acknowledgments answer, or to hold that a round claimed nothing.
func (self *testListenersWorld) reread() {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if err := self.component.RereadAcknowledgmentsForTest(ctx); err != nil {
		self.t.Fatal(err)
	}
}

// No address was claimed as of the last round the world waited for.
func (self *testListenersWorld) expectNoClaim() {
	self.t.Helper()
	select {
	case <-self.claims:
		self.t.Fatal("an address was claimed")
	default:
	}
}

// The next claim, which a bounded wait must see.
func (self *testListenersWorld) expectClaim() {
	self.t.Helper()
	select {
	case <-self.claims:
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		self.t.Fatal("no address was claimed")
	}
}

// Every pass the clock's time asked for has ended (SyncForTest).
func (self *testListenersWorld) sync() {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if err := self.component.SyncForTest(ctx); err != nil {
		self.t.Fatal(err)
	}
}

// Moves the clock to at, then waits for what it asked.
func (self *testListenersWorld) advanceTo(at time.Time) {
	self.t.Helper()
	self.clock.AdvanceTo(at)
	self.sync()
}

// The next thing the world saw, which a bounded wait must see: a failure, never a sleep.
func (self *testListenersWorld) next() *testListenersEvent {
	self.t.Helper()
	select {
	case event := <-self.events:
		return event
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		self.t.Fatal("nothing happened")
		return nil
	}
}

// The next event, which must be of kind.
func (self *testListenersWorld) expect(kind string) *testListenersEvent {
	self.t.Helper()
	event := self.next()
	if event.kind != kind {
		self.t.Fatalf("%s, want %s: %+v", event.kind, kind, event)
	}
	return event
}

// Nothing happened as of the last sync, and every write begun so far has been seen: the writes counted are writes.
func (self *testListenersWorld) expectNothing(writes uint64) {
	self.t.Helper()
	if counts := self.component.PublishCounts(); counts.Writes != writes {
		self.t.Fatalf("%d writes begun, want %d", counts.Writes, writes)
	}
	select {
	case event := <-self.events:
		self.t.Fatalf("%s happened: %+v", event.kind, event)
	default:
	}
}

// The listed ports of a TCP set.
func testListenersTcpPorts(ports ...uint16) []sidecar.ListenersListedPort {
	listed := []sidecar.ListenersListedPort{}
	for _, port := range ports {
		listed = append(listed, sidecar.ListenersListedPort{Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: port})
	}
	return listed
}

// The map ports a written file lists.
func testListenersFilePorts(file *protocol.ListenersFile) []uint32 {
	ports := []uint32{}
	for _, entry := range file.GetEntries() {
		ports = append(ports, entry.GetPort())
	}
	return ports
}

// The acknowledgment of a person's device that stands.
var testListenersPersonAck = sidecar.ListenersAck{Stands: true}

// §26.6's When: a list is written PublishDelay after its last change and none sooner, the debounce moving with each
// change, then at most once a PublishMinInterval, each write's updated its time.
func TestListenersPublishWritesAfterTheDelayAndAtMostOnceAMinute(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	start := world.clock.Now()
	world.setMaps(8000)
	world.sync()
	world.advanceTo(start.Add(5 * time.Second))
	world.expectNothing(0)
	// a change moves the debounce
	world.setMaps(8000, 9000)
	world.sync()
	world.advanceTo(start.Add(14 * time.Second))
	world.expectNothing(0)
	world.advanceTo(start.Add(15 * time.Second))
	first := world.expect("write")
	if !slices.Equal(testListenersFilePorts(first.file), []uint32{8000, 9000}) || first.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED {
		t.Fatalf("the first write: %v", first.file)
	}
	if updated := time.UnixMilli(first.file.GetUpdated()); !updated.Equal(start.Add(15 * time.Second).Truncate(time.Minute)) {
		t.Errorf("updated %s", updated)
	}
	world.expect("set")

	// a change 10 s later waits out the minute from the last write, not just its own delay
	world.advanceTo(start.Add(25 * time.Second))
	world.setMaps(8000, 9000, 9100)
	world.sync()
	world.advanceTo(start.Add(74 * time.Second))
	world.expectNothing(1)
	world.advanceTo(start.Add(75 * time.Second))
	second := world.expect("write")
	if !slices.Equal(testListenersFilePorts(second.file), []uint32{8000, 9000, 9100}) {
		t.Fatalf("the second write: %v", second.file)
	}
}

// An unchanged list is written again every PublishRefreshInterval, and not before.
func TestListenersPublishRefreshesAnUnchangedList(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	start := world.clock.Now()
	world.setMaps(8000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	world.expect("set")
	written := world.clock.Now()
	world.advanceTo(written.Add(world.settings.PublishRefreshInterval - time.Second))
	world.expectNothing(1)
	world.advanceTo(written.Add(world.settings.PublishRefreshInterval))
	refresh := world.expect("write")
	if !slices.Equal(testListenersFilePorts(refresh.file), []uint32{8000}) {
		t.Errorf("the refresh: %v", refresh.file)
	}
	world.sync()
	world.expectNothing(2)
}

// A hide leaves the hook at once, before any write, and its write goes out at once, inside the minute the last write
// began.
func TestListenersPublishWritesAHideAtOnce(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	start := world.clock.Now()
	world.setMaps(8000, 9000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	if set := world.expect("set"); !slices.Equal(set.ports, testListenersTcpPorts(8000, 9000)) {
		t.Fatalf("the hook took %v", set.ports)
	}
	world.advanceTo(start.Add(world.settings.PublishDelay + 5*time.Second))
	if err := world.component.Hide(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 9000); err != nil {
		t.Fatal(err)
	}
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(9000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	hidden := world.expect("write")
	if !slices.Equal(testListenersFilePorts(hidden.file), []uint32{8000}) {
		t.Fatalf("the hide's write: %v", hidden.file)
	}
	world.sync()
	world.expectNothing(2)
}

// The hook's order (D-LSTN-10): an addition reaches the hook only once the write that lists it lands, and a removal
// reaches it at once, before the write that drops it.
func TestListenersPublishHookTakesAnAdditionOnlyAfterItsWrite(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	world.files.hold()
	start := world.clock.Now()
	world.setMaps(8000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	world.sync()
	world.expectNothing(1)
	world.files.results <- nil
	first := world.expect("set")
	if !slices.Equal(first.ports, testListenersTcpPorts(8000)) || first.generation < uint64(start.UnixMilli()) {
		t.Fatalf("after the write: %+v", first)
	}

	// an addition waits for its write
	world.advanceTo(start.Add(world.settings.PublishDelay + world.settings.PublishMinInterval))
	world.setMaps(8000, 9000)
	world.advanceTo(world.clock.Now().Add(world.settings.PublishDelay))
	if write := world.expect("write"); !slices.Equal(testListenersFilePorts(write.file), []uint32{8000, 9000}) {
		t.Fatalf("the addition's write: %v", write.file)
	}
	world.sync()
	world.expectNothing(2)
	world.files.results <- nil
	if set := world.expect("set"); !slices.Equal(set.ports, testListenersTcpPorts(8000, 9000)) || set.generation <= first.generation {
		t.Fatalf("after the addition's write: %+v", set)
	}

	// a removal goes at once, its write later
	world.advanceTo(world.clock.Now().Add(time.Second))
	world.setMaps(9000)
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	world.sync()
	world.expectNothing(2)
}

// A write that fails keeps its additions out of the hook, and is tried again PublishMinInterval after it began, its
// additions reaching the hook once that write lands.
func TestListenersPublishFailedWriteKeepsAdditionsOut(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	world.files.answer(errors.New("evs refused the push"))
	start := world.clock.Now()
	world.setMaps(8000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	world.settle()
	world.expectNothing(1)
	if counts := world.component.PublishCounts(); counts.FailedWrites != 1 {
		t.Fatalf("counts %+v", counts)
	}
	world.files.answer(nil)
	world.advanceTo(start.Add(world.settings.PublishDelay + world.settings.PublishMinInterval - time.Second))
	world.expectNothing(1)
	world.advanceTo(start.Add(world.settings.PublishDelay + world.settings.PublishMinInterval))
	world.expect("write")
	if set := world.expect("set"); !slices.Equal(set.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("after the retry: %+v", set)
	}
}

// A write that cannot land for what the device itself knows to be missing, its verified state in its first second or a
// store that takes no versionless file, is not tried: none begins, none is counted or warned of, and the log says once
// what the list waits for. The publisher looks again PublishDelay later on its own timer, and writes at the first look
// that finds nothing missing, not PublishMinInterval after a try that had to fail.
func TestListenersPublishWaitsForWhatIsMissing(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	world.files.miss(sidecar.ErrListenersNoState)
	start := world.clock.Now()
	world.setMaps(8000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expectNothing(0)
	world.files.miss(nil)
	// the timer alone: no build is asked for here
	world.clock.AdvanceTo(start.Add(2 * world.settings.PublishDelay))
	world.expect("write")
	world.expect("set")
	world.settle()

	// an hour before a store that takes no list
	world.files.miss(fmt.Errorf("%w: s/%s", sidecar.ErrEvsFormatUnsupported, world.sidecarId))
	world.setMaps(8000, 9000)
	for range 60 {
		world.advanceTo(world.clock.Now().Add(world.settings.PublishMinInterval))
	}
	world.expectNothing(1)
	if counts := world.component.PublishCounts(); counts.FailedWrites != 0 {
		t.Errorf("counts %+v", counts)
	}
	if said, warned := world.log.count("this device's list waits to be written ("), world.log.count("a write of this device's list failed"); said != 2 || warned != 0 {
		t.Errorf("the log said %d times what the list waits for and warned %d times: %q", said, warned, world.log.snapshot())
	}
	if world.log.count(world.sidecarId.String()) != 0 {
		t.Errorf("the log names the device: %q", world.log.snapshot())
	}
	world.files.miss(nil)
	world.clock.AdvanceTo(world.clock.Now().Add(world.settings.PublishDelay))
	if write := world.expect("write"); !slices.Equal(testListenersFilePorts(write.file), []uint32{8000, 9000}) {
		t.Fatalf("once nothing is missing: %v", write.file)
	}
}

// The line of a failed write names its error's kind, and nothing else of an error that holds a path, a name or an id
// (I-13).
func TestListenersPublishFailureNamesItsKindAlone(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	at := world.clock.Now().Add(world.settings.PublishDelay)
	world.setMaps(8000)
	for _, c := range []struct {
		err  error
		kind string
	}{
		{err: &sidecar.EvsError{Status: 402, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT}, kind: "evs refused it, 402 EVS_REFUSAL_QUOTA_PAYMENT"},
		{err: &sidecar.GkmError{Status: 403}, kind: "gkm refused it, 403"},
		{err: sidecar.ErrGkmKeyMissing, kind: "no key of the listeners repo yet"},
		{err: sidecar.ErrStorageStoreUnreachable, kind: "the store is out of reach"},
		{err: context.DeadlineExceeded, kind: "no answer in time"},
		{err: errors.New("a disk of no space"), kind: "another error"},
	} {
		world.files.answer(fmt.Errorf("s/%s of the reading room's desk: %w", world.sidecarId, c.err))
		world.advanceTo(at)
		world.expect("write")
		world.settle()
		if world.log.count("[listeners] a write of this device's list failed ("+c.kind+"); it is tried again on the schedule") != 1 {
			t.Errorf("no line names %q: %q", c.kind, world.log.snapshot())
		}
		at = at.Add(world.settings.PublishMinInterval)
	}
	if world.log.count(world.sidecarId.String()) != 0 || world.log.count("reading room") != 0 {
		t.Errorf("the log holds more than a kind: %q", world.log.snapshot())
	}
}

// A hook that lost its set, a rebuilt bridge or a restarted VPN component (LSTN-M13-14): ResendListed hands the sink the
// set in force whole again under a newer generation though nothing moved, a port removed meanwhile left out of it; a
// resend the hook refuses stays owed until a call succeeds; and an empty set owes the hook nothing.
func TestListenersPublishResendsTheSetToAHookThatLostIt(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	start := world.clock.Now()
	world.setMaps(8000, 9000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	first := world.expect("set")
	world.component.ResendListed()
	if again := world.expect("set"); !slices.Equal(again.ports, testListenersTcpPorts(8000, 9000)) || again.generation <= first.generation {
		t.Fatalf("the resend: %+v after %+v", again, first)
	}
	world.sync()
	world.expectNothing(1)

	// a port removed meanwhile stays out of the resend
	world.advanceTo(world.clock.Now().Add(time.Second))
	world.setMaps(8000)
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(9000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	world.component.ResendListed()
	if resent := world.expect("set"); !slices.Equal(resent.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("the resend after a removal: %+v", resent)
	}
	world.sync()
	world.expectNothing(1)

	// a resend the hook refuses stays owed: each pass tries it again until one call succeeds
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.sinkErr = errors.New("the VPN component does not answer")
	}()
	world.component.ResendListed()
	world.sync()
	refused := 0
	drain := func() {
		t.Helper()
		for {
			select {
			case event := <-world.events:
				if event.kind != "set" || !slices.Equal(event.ports, testListenersTcpPorts(8000)) {
					t.Fatalf("while the hook refuses: %+v", event)
				}
				refused += 1
			default:
				return
			}
		}
	}
	drain()
	world.advanceTo(world.clock.Now().Add(world.settings.HookRetryInterval))
	if again := world.expect("set"); !slices.Equal(again.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("the retry while the hook refuses: %+v", again)
	}
	refused += 1
	world.sync()
	drain()
	if counts := world.component.PublishCounts(); refused < 2 || counts.FailedHookCalls != uint64(refused) {
		t.Fatalf("%d refused swaps, counts %+v", refused, counts)
	}
	// and the log says so once, not once a retry
	if said := world.log.count("the hook did not take the listed set"); said != 1 {
		t.Errorf("%d refused swaps wrote %d warnings", refused, said)
	}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.sinkErr = nil
	}()
	world.advanceTo(world.clock.Now().Add(world.settings.HookRetryInterval))
	if retried := world.expect("set"); !slices.Equal(retried.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("the retried resend: %+v", retried)
	}
	world.sync()
	world.expectNothing(1)

	// an empty set owes the hook nothing
	world.setMaps()
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	world.component.ResendListed()
	world.sync()
	world.expectNothing(1)
}

// An acknowledgment standing only by a new version's grace stops at the grace's end: every listed port leaves the hook
// first, then the file goes out withheld disclosure at once, with no entries.
func TestListenersPublishStopsAtTheGracesEnd(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	graceEnd := start.Add(2 * time.Hour)
	world := newTestListenersWorld(t, &testListenersDevice{ack: sidecar.ListenersAck{Stands: true, GraceEnd: graceEnd}})
	world.setMaps(8000)
	world.advanceTo(start.Add(world.settings.PublishDelay))
	world.expect("write")
	world.expect("set")
	world.advanceTo(graceEnd.Add(-time.Second))
	world.expectNothing(1)
	world.advanceTo(graceEnd)
	if removed := world.expect("remove"); !slices.Equal(removed.ports, testListenersTcpPorts(8000)) {
		t.Fatalf("removed %v", removed.ports)
	}
	withheld := world.expect("write")
	if withheld.file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE || len(withheld.file.GetEntries()) != 0 {
		t.Fatalf("at the grace's end: %v", withheld.file)
	}
}
