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
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The network's listeners repo as a viewer test sets it: each path's newest version, removals among them.
type testListenersViewFiles struct {
	repoId sidecar.Id

	stateLock sync.Mutex
	// no repo stands yet
	absent  bool
	reads   map[sidecar.Id]*sidecar.ListenersFileRead
	version uint64
	// what every read ends in, nil for none
	refused error
	// the lease's callback while one is held, and how many were taken and released
	changed  func()
	leases   int
	releases int
}

func newTestListenersViewFiles() *testListenersViewFiles {
	return &testListenersViewFiles{repoId: sidecar.NewId(), reads: map[sidecar.Id]*sidecar.ListenersFileRead{}}
}

func (self *testListenersViewFiles) Read(ctx context.Context, known []sidecar.Id) (sidecar.Id, []*sidecar.ListenersFileRead, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.absent {
		return sidecar.Id{}, nil, sidecar.ErrListenersRepoNoState
	}
	if self.refused != nil {
		return sidecar.Id{}, nil, self.refused
	}
	reads := []*sidecar.ListenersFileRead{}
	for sidecarId, read := range self.reads {
		// a removal is read only for a path the viewer knows, as a listing shows none
		if read.Removed && !slices.Contains(known, sidecarId) {
			continue
		}
		copied := *read
		reads = append(reads, &copied)
	}
	return self.repoId, reads, nil
}

func (self *testListenersViewFiles) Lease(changed func()) (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.absent {
		return nil, sidecar.ErrListenersRepoNoState
	}
	self.changed = changed
	self.leases += 1
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.changed = nil
		self.releases += 1
	}, nil
}

// Writes a file at sidecarId's path, signed by signer, and calls the lease's callback.
func (self *testListenersViewFiles) write(sidecarId sidecar.Id, signer sidecar.Id, data []byte) {
	changed := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.version += 1
		self.reads[sidecarId] = &sidecar.ListenersFileRead{SidecarId: sidecarId, Data: data, Signer: signer, Version: self.version}
		return self.changed
	}()
	if changed != nil {
		changed()
	}
}

// Removes sidecarId's file, signed by signer.
func (self *testListenersViewFiles) remove(sidecarId sidecar.Id, signer sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.version += 1
	self.reads[sidecarId] = &sidecar.ListenersFileRead{SidecarId: sidecarId, Signer: signer, Removed: true, Version: self.version}
}

// The network as a viewer test sets it.
type testListenersViewNetwork struct {
	stateLock sync.Mutex
	config    *sidecar.ListenersViewConfig
	// each read waits until it closes, nil for none
	held chan struct{}
}

func (self *testListenersViewNetwork) Config(ctx context.Context, viewerId sidecar.Id) (*sidecar.ListenersViewConfig, error) {
	if self.held != nil {
		select {
		case <-self.held:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.config, nil
}

// A viewer world: the viewer's member's phone (this device) and laptop, another member's desktop, a tagged server and a
// device with no address, on a fake clock.
type testListenersViewWorld struct {
	t        *testing.T
	clock    *sidecartest.FakeClock
	settings *sidecar.ListenersSettings
	files    *testListenersViewFiles
	network  *testListenersViewNetwork
	viewer   *sidecar.ListenersViewer
	events   chan sidecar.SidecarEvent

	member, otherMember                     sidecar.Id
	phone, laptop, desktop, server, nowhere *sidecar.ListenersViewDevice

	stateLock sync.Mutex
	reach     sidecar.ListenersReachFunction
	overlay   bool
	own       *sidecar.ListenersOwnList
}

func newTestListenersViewWorld(t *testing.T) *testListenersViewWorld {
	t.Helper()
	world := &testListenersViewWorld{
		t:           t,
		clock:       sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		settings:    sidecar.DefaultListenersSettings(),
		files:       newTestListenersViewFiles(),
		events:      make(chan sidecar.SidecarEvent, 64),
		member:      sidecar.NewId(),
		otherMember: sidecar.NewId(),
		overlay:     true,
	}
	device := func(name string, member sidecar.Id, address string, tags ...sidecar.Id) *sidecar.ListenersViewDevice {
		device := &sidecar.ListenersViewDevice{SidecarId: sidecar.NewId(), ClientName: name, PrivateName: name + ".net.ur.example",
			MemberId: member, TagIds: tags}
		if address != "" {
			device.Address = netip.MustParseAddr(address)
		}
		return device
	}
	world.phone = device("phone", world.member, "100.64.0.2")
	world.laptop = device("laptop", world.member, "100.64.0.3")
	world.desktop = device("desktop", world.otherMember, "100.64.0.4")
	world.server = device("server", sidecar.Id{}, "100.64.0.5", sidecar.NewId())
	world.nowhere = device("nowhere", world.otherMember, "")
	world.network = &testListenersViewNetwork{config: &sidecar.ListenersViewConfig{
		ViewerMemberId: world.member,
		Zone:           "net.ur.example",
		Devices:        []*sidecar.ListenersViewDevice{world.server, world.desktop, world.nowhere, world.laptop, world.phone},
	}}
	viewer, err := sidecar.NewListenersViewer(&sidecar.ListenersViewerArgs{
		ViewerId: func() (sidecar.Id, bool) { return world.phone.SidecarId, true },
		Settings: world.settings,
		Clock:    world.clock,
		Network:  world.network,
		Files:    world.files,
		Reach: func() sidecar.ListenersReachFunction {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return world.reach
		},
		Overlay: func() bool {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return world.overlay
		},
		Own: func(ctx context.Context) (*sidecar.ListenersOwnList, error) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if world.own == nil {
				return nil, errors.New("no own list")
			}
			return world.own, nil
		},
		Emit: func(event sidecar.SidecarEvent) { world.events <- event },
	})
	if err != nil {
		t.Fatal(err)
	}
	world.viewer = viewer
	return world
}

// A file of device's, its updated at, holding entries, marshalled as its writer writes it.
func (self *testListenersViewWorld) file(device *sidecar.ListenersViewDevice, updated time.Time, withheld protocol.ListenersWithheld,
	entries ...*protocol.ListenersEntry) []byte {
	self.t.Helper()
	file := &protocol.ListenersFile{V: sidecar.ListenersFileVersion, Sidecar: device.SidecarId.Bytes(), Updated: updated.UnixMilli(), Withheld: withheld}
	if withheld == protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED {
		file.Entries = entries
	}
	data, err := sidecar.MarshalListenersFile(file, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return data
}

// A TCP socket entry on every IPv4 interface.
func testListenersViewSocket(port uint32, desc string) *protocol.ListenersEntry {
	return &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
		Port: port, Bind: "0.0.0.0", Desc: desc, DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM}
}

// The view now.
func (self *testListenersViewWorld) list() *sidecar.ListenersView {
	self.t.Helper()
	view, err := self.viewer.List(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The device's view in view, failing where there is none.
func testListenersDeviceIn(t *testing.T, view *sidecar.ListenersView, device *sidecar.ListenersViewDevice) *sidecar.ListenersDeviceView {
	t.Helper()
	for _, deviceView := range view.Devices {
		if deviceView.SidecarId == device.SidecarId {
			return deviceView
		}
	}
	t.Fatalf("no view of %s", device.ClientName)
	return nil
}

// The next alarm, which a bounded wait must see.
func (self *testListenersViewWorld) expectAlarm(sidecarId sidecar.Id, reason sidecar.ListenersAlarmReason) {
	self.t.Helper()
	select {
	case event := <-self.events:
		if event.Kind != sidecar.SidecarEventListenersAlarm || event.SidecarId == nil || *event.SidecarId != sidecarId ||
			event.Outcome != string(reason) || event.RepoId == nil || *event.RepoId != self.files.repoId ||
			event.Path != sidecar.ListenersFilePath(sidecarId) {
			self.t.Fatalf("the alarm: %+v", event)
		}
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		self.t.Fatalf("no %s alarm", reason)
	}
}

// No alarm was raised.
func (self *testListenersViewWorld) expectNoAlarm() {
	self.t.Helper()
	select {
	case event := <-self.events:
		self.t.Fatalf("an alarm: %+v", event)
	default:
	}
}

// §26.8's merge: this device first, then its person's other devices, each member's, then the tagged sidecars, each by
// client name; each with its age and the config's address, never a file's; this device's entries from its own list,
// its own view beside them; a device with no list waits.
func TestListenersViewMergesTheListsInGroups(t *testing.T) {
	world := newTestListenersViewWorld(t)
	start := world.clock.Now()
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId, world.file(world.laptop, start, 0, testListenersViewSocket(5432, "postgres")))
	world.files.write(world.desktop.SidecarId, world.desktop.SidecarId, world.file(world.desktop, start.Add(-10*time.Minute), 0, testListenersViewSocket(8080, "node")))
	world.files.write(world.server.SidecarId, world.server.SidecarId, world.file(world.server, start.Add(-time.Minute), 0, testListenersViewSocket(443, "nginx")))
	// a file at this device's own path is not what this device shows
	world.files.write(world.phone.SidecarId, world.phone.SidecarId, world.file(world.phone, start, 0, testListenersViewSocket(1, "stale")))
	world.own = &sidecar.ListenersOwnList{
		File: &protocol.ListenersFile{Entries: []*protocol.ListenersEntry{testListenersViewSocket(3000, "vite")}},
		Own: []*protocol.ListenersEntry{{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port: 9222, Bind: "127.0.0.1", Desc: "chrome", OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK}},
		Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE,
	}
	world.clock.Advance(time.Minute)
	view := world.list()
	if !view.RepoStands || !view.At.Equal(start.Add(time.Minute)) {
		t.Fatalf("the view: %+v", view)
	}
	names := []string{}
	for _, deviceView := range view.Devices {
		names = append(names, deviceView.ClientName)
	}
	if !slices.Equal(names, []string{"phone", "laptop", "desktop", "nowhere", "server"}) {
		t.Fatalf("the order %v", names)
	}
	groups := []sidecar.ListenersDeviceGroup{}
	for _, deviceView := range view.Devices {
		groups = append(groups, deviceView.Group)
	}
	if !slices.Equal(groups, []sidecar.ListenersDeviceGroup{sidecar.ListenersGroupThisDevice, sidecar.ListenersGroupOwn, sidecar.ListenersGroupMember,
		sidecar.ListenersGroupMember, sidecar.ListenersGroupTagged}) {
		t.Fatalf("the groups %v", groups)
	}

	phone := testListenersDeviceIn(t, view, world.phone)
	if !phone.Listed || phone.Withheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE || len(phone.Entries) != 2 ||
		phone.Entries[0].Entry.GetPort() != 3000 || phone.Entries[0].Badge.Kind != sidecar.ListenersBadgeListed ||
		phone.Entries[1].Entry.GetPort() != 9222 || phone.Entries[1].Badge.Kind != sidecar.ListenersBadgeThisDeviceOnly || !phone.Entries[1].Badge.MapIt ||
		phone.Entries[1].Endpoint != "127.0.0.1:9222" {
		t.Fatalf("this device: %+v", phone)
	}
	// a file's times are written to the minute
	laptop := testListenersDeviceIn(t, view, world.laptop)
	if laptop.Age != view.At.Sub(start.Truncate(time.Minute)) || laptop.Address != world.laptop.Address || len(laptop.Entries) != 1 ||
		laptop.Entries[0].Endpoint != "100.64.0.3:5432" || laptop.Entries[0].Named != "laptop.net.ur.example:5432" {
		t.Fatalf("the laptop: %+v", laptop)
	}
	if desktop := testListenersDeviceIn(t, view, world.desktop); desktop.Age != view.At.Sub(start.Add(-10*time.Minute).Truncate(time.Minute)) ||
		desktop.Entries[0].Endpoint != "100.64.0.4:8080" {
		t.Fatalf("the desktop: %+v", desktop)
	}
	nowhere := testListenersDeviceIn(t, view, world.nowhere)
	if nowhere.Listed || nowhere.Badge.Kind != sidecar.ListenersBadgeWaiting || nowhere.Badge.Waiting != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED ||
		!nowhere.Updated.IsZero() {
		t.Fatalf("a device with no list: %+v", nowhere)
	}
	world.expectNoAlarm()
}

// A withheld file lists nothing, and its device waits naming the act: the person's acknowledgment, the desktop's own
// confirmation, the network's acknowledgment; a hidden device and one the listeners block leaves out list nothing and
// wait for nothing.
func TestListenersViewWaitingNamesItsCause(t *testing.T) {
	world := newTestListenersViewWorld(t)
	start := world.clock.Now()
	cases := []struct {
		device   *sidecar.ListenersViewDevice
		withheld protocol.ListenersWithheld
		waiting  bool
	}{
		{device: world.laptop, withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE, waiting: true},
		{device: world.desktop, withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE, waiting: true},
		{device: world.server, withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK, waiting: true},
		{device: world.nowhere, withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN},
	}
	for _, c := range cases {
		world.files.write(c.device.SidecarId, c.device.SidecarId, world.file(c.device, start, c.withheld))
	}
	view := world.list()
	for _, c := range cases {
		deviceView := testListenersDeviceIn(t, view, c.device)
		if !deviceView.Listed || deviceView.Withheld != c.withheld || len(deviceView.Entries) != 0 {
			t.Errorf("%s: %+v", c.device.ClientName, deviceView)
		}
		if c.waiting && (deviceView.Badge.Kind != sidecar.ListenersBadgeWaiting || deviceView.Badge.Waiting != c.withheld) {
			t.Errorf("%s waits: %+v", c.device.ClientName, deviceView.Badge)
		}
		if !c.waiting && deviceView.Badge.Kind != "" {
			t.Errorf("%s: %+v", c.device.ClientName, deviceView.Badge)
		}
	}
}

// The log names the listeners repo some seconds before its filer has formed its key: the list of a device asked in
// between shows the network's devices as waiting for their first list, as before the repo is filed, and theirs once the
// key is there. A read refused for anything else, for a newer key than this device holds, or for the first once lists were
// taken, ends in its error.
func TestListenersViewBeforeTheReposFirstKey(t *testing.T) {
	world := newTestListenersViewWorld(t)
	refuse := func(err error) {
		world.files.stateLock.Lock()
		defer world.files.stateLock.Unlock()
		world.files.refused = err
	}
	keyMissing := fmt.Errorf("%w: %w", sidecar.ErrGkmUnavailable, sidecar.ErrGkmKeyMissing)
	noKey := fmt.Errorf("%w: %w", sidecar.ErrListenersRepoNoKey, keyMissing)
	for _, err := range []error{errors.New("the store is gone"), keyMissing} {
		refuse(err)
		if view, listErr := world.viewer.List(t.Context()); !errors.Is(listErr, err) {
			t.Fatalf("a read that ended in %q reads as a repo with no file: %+v, %v", err, view, listErr)
		}
	}
	refuse(noKey)
	view := world.list()
	if deviceView := testListenersDeviceIn(t, view, world.laptop); view.RepoStands || deviceView.Listed ||
		deviceView.Badge.Kind != sidecar.ListenersBadgeWaiting {
		t.Fatalf("before the first key: stands %t, %+v", view.RepoStands, deviceView)
	}
	refuse(nil)
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId,
		world.file(world.laptop, world.clock.Now(), protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN))
	if view := world.list(); !view.RepoStands || !testListenersDeviceIn(t, view, world.laptop).Listed {
		t.Fatalf("with the key: stands %t", view.RepoStands)
	}
	refuse(noKey)
	if _, err := world.viewer.List(t.Context()); !errors.Is(err, sidecar.ErrGkmKeyMissing) {
		t.Fatalf("a key that went missing after lists were taken: %v", err)
	}
}

// §26.6's writers and admins rows: a version at another sidecar's path, a file whose writer no longer stands, a file
// its readers refuse and an admin's delete of a standing sidecar's file are each ignored and alarmed once, the last
// list taken standing through the delete; the owner's own removal ends its list without an alarm.
func TestListenersViewIgnoresAndAlarmsWhatNoWriterMayWrite(t *testing.T) {
	world := newTestListenersViewWorld(t)
	start := world.clock.Now()
	laptopFile := world.file(world.laptop, start, 0, testListenersViewSocket(5432, "postgres"))

	// the laptop's path, written by the desktop
	world.files.write(world.laptop.SidecarId, world.desktop.SidecarId, laptopFile)
	if laptop := testListenersDeviceIn(t, world.list(), world.laptop); laptop.Listed {
		t.Fatalf("another's version taken: %+v", laptop)
	}
	world.expectAlarm(world.laptop.SidecarId, sidecar.ListenersAlarmSigner)
	world.list()
	world.expectNoAlarm()

	// the laptop's own version is taken
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId, laptopFile)
	if laptop := testListenersDeviceIn(t, world.list(), world.laptop); !laptop.Listed || len(laptop.Entries) != 1 {
		t.Fatalf("the laptop's own: %+v", laptop)
	}
	// an admin's delete of it while the laptop stands
	world.files.remove(world.laptop.SidecarId, world.desktop.SidecarId)
	if laptop := testListenersDeviceIn(t, world.list(), world.laptop); !laptop.Listed || len(laptop.Entries) != 1 {
		t.Fatalf("after an admin's delete of a live file: %+v", laptop)
	}
	world.expectAlarm(world.laptop.SidecarId, sidecar.ListenersAlarmDelete)
	// the laptop's own removal ends its list
	world.files.remove(world.laptop.SidecarId, world.laptop.SidecarId)
	if laptop := testListenersDeviceIn(t, world.list(), world.laptop); laptop.Listed {
		t.Fatalf("after its own removal: %+v", laptop)
	}
	world.expectNoAlarm()

	// a file whose writer no longer stands: a revoked sidecar, which the config no longer lists
	revoked := sidecar.NewId()
	world.files.write(revoked, revoked, world.file(&sidecar.ListenersViewDevice{SidecarId: revoked}, start, 0))
	world.list()
	world.expectAlarm(revoked, sidecar.ListenersAlarmWriter)
	// a suspended one
	func() {
		world.network.stateLock.Lock()
		defer world.network.stateLock.Unlock()
		world.desktop.Suspended = true
	}()
	world.files.write(world.desktop.SidecarId, world.desktop.SidecarId, world.file(world.desktop, start, 0))
	if desktop := testListenersDeviceIn(t, world.list(), world.desktop); desktop.Listed || !desktop.Suspended || desktop.Badge.Kind != "" {
		t.Fatalf("a suspended writer's file taken: %+v", desktop)
	}
	world.expectAlarm(world.desktop.SidecarId, sidecar.ListenersAlarmWriter)
	// a file the readers refuse: its path's sidecar named in it is another's
	world.files.write(world.server.SidecarId, world.server.SidecarId, world.file(world.laptop, start, 0))
	if server := testListenersDeviceIn(t, world.list(), world.server); server.Listed {
		t.Fatalf("a refused file taken: %+v", server)
	}
	world.expectAlarm(world.server.SidecarId, sidecar.ListenersAlarmFile)
	world.list()
	world.expectNoAlarm()
}

// A list older than OfflineAge reads offline, every entry with it, until a live answer as young stands for it.
func TestListenersViewOfflineAfterThirtyMinutes(t *testing.T) {
	world := newTestListenersViewWorld(t)
	// a file's times are written to the minute
	updated := world.clock.Now().Truncate(time.Minute)
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId, world.file(world.laptop, updated, 0, testListenersViewSocket(5432, "postgres")))
	world.clock.AdvanceTo(updated.Add(world.settings.OfflineAge))
	if laptop := testListenersDeviceIn(t, world.list(), world.laptop); laptop.Badge.Kind == sidecar.ListenersBadgeOffline ||
		laptop.Entries[0].Badge.Kind == sidecar.ListenersBadgeOffline {
		t.Fatalf("offline at its age: %+v", laptop)
	}
	world.clock.Advance(time.Second)
	laptop := testListenersDeviceIn(t, world.list(), world.laptop)
	if laptop.Badge.Kind != sidecar.ListenersBadgeOffline || laptop.Entries[0].Badge.Kind != sidecar.ListenersBadgeOffline {
		t.Fatalf("past its age: %+v", laptop)
	}
	// a live answer stands for it
	answer := &protocol.ListenersResult{File: world.file(world.laptop, world.clock.Now(), 0, testListenersViewSocket(5432, "postgres"))}
	if err := world.viewer.TakeLive(world.laptop.SidecarId, answer); err != nil {
		t.Fatal(err)
	}
	if laptop := testListenersDeviceIn(t, world.list(), world.laptop); laptop.Badge.Kind == sidecar.ListenersBadgeOffline || time.Minute <= laptop.Age {
		t.Fatalf("after a live answer: %+v", laptop)
	}
	// one for another host is refused
	if err := world.viewer.TakeLive(world.desktop.SidecarId, answer); !errors.Is(err, sidecar.ErrListenersFileInvalid) {
		t.Fatalf("another's answer: %v", err)
	}
}

// With no reach function installed no entry another device lists reads reachable; a host with no address reads no
// address, and with no way into the overlay every overlay entry reads not from here.
func TestListenersViewNoReachableWithoutTheHooksCode(t *testing.T) {
	world := newTestListenersViewWorld(t)
	start := world.clock.Now()
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId, world.file(world.laptop, start, 0, testListenersViewSocket(5432, "postgres")))
	world.files.write(world.nowhere.SidecarId, world.nowhere.SidecarId, world.file(world.nowhere, start, 0, testListenersViewSocket(8080, "node")))
	view := world.list()
	if badge := testListenersDeviceIn(t, view, world.laptop).Entries[0].Badge; badge.Kind != sidecar.ListenersBadgeBlocked || badge.Fix != sidecar.ListenersFixUnevaluated {
		t.Fatalf("no reach function: %+v", badge)
	}
	if badge := testListenersDeviceIn(t, view, world.nowhere).Entries[0].Badge; badge.Kind != sidecar.ListenersBadgeNoAddress {
		t.Fatalf("no address: %+v", badge)
	}
	// a reach function that would admit, with no compiled state for the host, admits nothing either
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.reach = func(query *sidecar.ListenersReachQuery) sidecar.ListenersReach {
			return sidecar.ListenersReach{Verdict: sidecar.ListenersReachAllowAll}
		}
	}()
	if badge := testListenersDeviceIn(t, world.list(), world.laptop).Entries[0].Badge; badge.Kind != sidecar.ListenersBadgeBlocked {
		t.Fatalf("no host state: %+v", badge)
	}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.overlay = false
	}()
	if badge := testListenersDeviceIn(t, world.list(), world.laptop).Entries[0].Badge; badge.Kind != sidecar.ListenersBadgeNotFromHere {
		t.Fatalf("no overlay: %+v", badge)
	}
}

// Open leases s/ while a view is open, calling every open view at a change, and releases it with the last; a lease the
// repo was not there for is taken at the next List.
func TestListenersViewLeasesWhileOpen(t *testing.T) {
	world := newTestListenersViewWorld(t)
	func() {
		world.files.stateLock.Lock()
		defer world.files.stateLock.Unlock()
		world.files.absent = true
	}()
	changes := make(chan struct{}, 16)
	closeFirst, err := world.viewer.Open(func() { changes <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	if view := world.list(); view.RepoStands {
		t.Fatal("a repo before one stands")
	}
	func() {
		world.files.stateLock.Lock()
		defer world.files.stateLock.Unlock()
		world.files.absent = false
	}()
	world.list()
	closeSecond, err := world.viewer.Open(func() { changes <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId, world.file(world.laptop, world.clock.Now(), 0))
	for range 2 {
		select {
		case <-changes:
		case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
			t.Fatal("no change called")
		}
	}
	closeFirst()
	closeFirst()
	closeSecond()
	world.files.stateLock.Lock()
	defer world.files.stateLock.Unlock()
	if world.files.leases != 1 || world.files.releases != 1 || world.files.changed != nil {
		t.Fatalf("leases %d, releases %d", world.files.leases, world.files.releases)
	}
}

// The component's viewer (ListenersComponent.Viewer): this device's entries come from its own list, before the gate
// withholds its file, beside its own view, never from its file; the bound host's reach function and overlay reach the
// badges, and with no host bound the device shows its file as any other's.
func TestListenersComponentViewerShowsItsOwnList(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{
		desktop: true,
		ack:     testListenersPersonAck,
		sockets: []*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres"), testListenersProgramSocket("127.0.0.1", 6379, "redis-server")},
	})
	viewer, err := world.component.Viewer()
	if err != nil {
		t.Fatal(err)
	}
	view, err := viewer.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Devices) != 1 {
		t.Fatalf("the devices %+v", view.Devices)
	}
	this := view.Devices[0]
	if this.Group != sidecar.ListenersGroupThisDevice || !this.Listed || this.Withheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE ||
		len(this.Entries) != 2 || this.Entries[0].Entry.GetPort() != 5432 || this.Entries[0].Badge.Kind != sidecar.ListenersBadgeListed ||
		this.Entries[0].Endpoint != "100.64.0.9:5432" || this.Entries[1].Entry.GetPort() != 6379 ||
		this.Entries[1].Badge.Kind != sidecar.ListenersBadgeThisDeviceOnly {
		t.Fatalf("this device: %+v", this)
	}
	// with no host bound, this device's view is its file's: none here
	world.unbind()
	view, err = viewer.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if this := view.Devices[0]; this.Listed || len(this.Entries) != 0 || this.Badge.Kind != sidecar.ListenersBadgeWaiting {
		t.Fatalf("unbound: %+v", this)
	}
}

// The component's close ends the lease an open view holds and refuses a later view.
func TestListenersComponentCloseEndsTheViewersLease(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	viewer, err := world.component.Viewer()
	if err != nil {
		t.Fatal(err)
	}
	closeView, err := viewer.Open(func() {})
	if err != nil {
		t.Fatal(err)
	}
	world.component.Close()
	closeView()
	func() {
		world.viewFiles.stateLock.Lock()
		defer world.viewFiles.stateLock.Unlock()
		if world.viewFiles.leases != 1 || world.viewFiles.releases != 1 || world.viewFiles.changed != nil {
			t.Fatalf("leases %d, releases %d", world.viewFiles.leases, world.viewFiles.releases)
		}
	}()
	if _, err := viewer.Open(func() {}); !errors.Is(err, sidecar.ErrComputeComponentUnavailable) {
		t.Fatalf("a view after the close: %v", err)
	}
}

// A listing whose caller leaves ends at once, also while it waits behind another one that has no answer yet.
func TestListenersViewListEndsWithItsCallerBehindAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newTestListenersViewWorld(t)
		world.network.held = make(chan struct{})
		list := func(ctx context.Context) chan error {
			ended := make(chan error, 1)
			go func() {
				_, err := world.viewer.List(ctx)
				ended <- err
			}()
			// it stands where only the network or its turn lets it go on
			synctest.Wait()
			return ended
		}
		first := list(t.Context())
		ctx, cancel := context.WithCancel(t.Context())
		second := list(ctx)
		cancel()
		synctest.Wait()
		select {
		case err := <-second:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("the listing whose caller left ended in %v", err)
			}
		default:
			t.Error("a listing whose caller left waits on behind another")
		}
		close(world.network.held)
		if err := <-first; err != nil {
			t.Errorf("the listing before it: %v", err)
		}
	})
}
