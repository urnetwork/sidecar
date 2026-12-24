//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A browser's view of the network's lists (listeners_view_alone.go), over the test network's real log: it judges each
// entry for its viewer, and writes and asks for nothing, where a host bound to the same component files the network's
// listeners repo.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Where a component writes its file: into the network's log first, as listenersSidecarFiles does, where no listeners repo
// stands yet.
type testListenersLogFiles struct {
	filer *testListenersRepoFiler
	// takes a wake after each write, where it holds none yet
	wrote chan struct{}

	stateLock  sync.Mutex
	writeCount int
	fileErr    error
}

func (self *testListenersLogFiles) WriteListenersFile(ctx context.Context, data []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writeCount += 1
	_, self.fileErr = FileListenersRepo(ctx, self.filer.args())
	select {
	case self.wrote <- struct{}{}:
	default:
	}
	return self.fileErr
}

func (self *testListenersLogFiles) count() (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.writeCount, self.fileErr
}

// A person who has not acknowledged listeners:publish, or has.
type testListenersPersonAcks struct {
	stands bool
}

func (self *testListenersPersonAcks) Publish(ctx context.Context) (*ListenersAck, error) {
	return &ListenersAck{Stands: self.stands}, nil
}

func (self *testListenersPersonAcks) PublishVerdict(ctx context.Context) (*ComputeDisclosureVerdict, error) {
	return &ComputeDisclosureVerdict{Id: ListenersDisclosureId, Version: 3, Asks: true, Scope: ComputeDisclosureScopePerson, Covered: self.stands}, nil
}

type testListenersOpenNetwork struct{}

func (testListenersOpenNetwork) Publishes(now time.Time) (bool, error) {
	return true, nil
}

// The subnet world's viewer in a component that could write to the log of an Owner's device, a config writer that finds
// no listeners repo and files one, a millisecond after it has a list to write. realTime passes for a test that writes; the lists it reads are the fixed clock's.
func newTestListenersAloneWorld(t *testing.T, acks ListenersAcknowledgments, realTime bool) (*testListenersSubnetWorld, *ListenersComponent, *testListenersLogFiles, *testConfigTeam) {
	t.Helper()
	world := newTestListenersSubnetWorld(t)
	file := &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: world.peer.Bytes(), Updated: world.now.UnixMilli(), Entries: []*protocol.ListenersEntry{
		{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 5432, Bind: "0.0.0.0"},
		{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 8080, Bind: "0.0.0.0"},
	}}
	data, err := MarshalListenersFile(file, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.read = &ListenersFileRead{SidecarId: world.peer, Signer: world.peer, Version: 1, Data: data}
	team := newTestConfigTeam(t)
	testListenersFeatureOn(t, team.testConfigNet)
	files := &testListenersLogFiles{filer: &testListenersRepoFiler{net: team.testConfigNet, device: team.owner}, wrote: make(chan struct{}, 1)}
	settings := DefaultListenersSettings()
	settings.PublishDelay = time.Millisecond
	clock := Clock(world)
	if realTime {
		clock = RealClock{}
	}
	component, err := NewListenersComponent(&ListenersComponentArgs{
		SidecarId:       func() (Id, bool) { return world.viewer, true },
		Settings:        settings,
		Clock:           clock,
		Acknowledgments: acks,
		Network:         testListenersOpenNetwork{},
		Files:           files,
		ViewNetwork:     &listenersAppNetwork{view: world, follower: func() *SidecarConfigFollower { return world.follower }},
		ViewFiles:       world,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	return world, component, files, team
}

// Admits port 5432 alone.
func testListenersAloneReach(query *ListenersReachQuery) ListenersReach {
	if query.Port == 5432 {
		return ListenersReach{Verdict: ListenersReachListenersRule}
	}
	return ListenersReach{Verdict: ListenersReachBlocked}
}

func TestListenersViewAloneWritesNothingToTheLog(t *testing.T) {
	ctx := context.Background()
	world, component, files, team := newTestListenersAloneWorld(t, &testListenersPersonAcks{}, false)
	if !ListenersRepoDue(team.log.State(), team.owner.sidecarId) {
		t.Fatal("this device would file nothing in any case")
	}
	entryCount := team.n
	end, err := component.ViewAlone(testListenersAloneReach)
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := component.Viewer()
	if err != nil {
		t.Fatal(err)
	}
	closeView, err := viewer.Open(func() {})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		answer, err := component.AppList(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		badges := map[uint32]string{}
		for _, device := range answer.Devices {
			if device.Sidecar == world.peer.String() {
				for _, entry := range device.Entries {
					badges[entry.Port] = entry.Badge
				}
			}
		}
		if len(badges) != 2 || badges[5432] != "reachable" || badges[8080] != "blocked" {
			t.Fatalf("what the rules let this viewer reach: %v", badges)
		}
		if err := component.AppRefresh(ctx, ""); err != nil {
			t.Fatal(err)
		}
		for _, moment := range []ListenersPromptMoment{ListenersPromptStart, ListenersPromptOpen} {
			if request, err := component.DisclosurePrompt(ctx, moment); err != nil || request != nil {
				t.Fatalf("asked to publish at %s: %v, %v", moment, request, err)
			}
		}
		component.Changed()
	}
	if status := component.Status(); status.Bound {
		t.Fatal("a view alone bound a host")
	}
	if _, err := component.Bind(&ListenersHost{}); !errors.Is(err, ErrListenersBound) {
		t.Fatalf("a host beside a view alone: %v", err)
	}
	if _, err := component.ViewAlone(nil); !errors.Is(err, ErrListenersBound) {
		t.Fatalf("a second view alone: %v", err)
	}
	closeView()
	end()
	if _, err := component.AppList(ctx, nil); !errors.Is(err, ErrListenersViewOver) {
		t.Fatalf("a list after the view: %v", err)
	}
	if count, _ := files.count(); count != 0 || team.n != entryCount || len(testListenersRepos(team.log.State())) != 0 {
		t.Fatalf("%d writes and %d entries in the log", count, team.n-entryCount)
	}
	// with no view alone the person is asked as before
	if request, err := component.DisclosurePrompt(ctx, ListenersPromptOpen); err != nil || request == nil {
		t.Fatalf("after the view: %v, %v", request, err)
	}
}

// The same component with a host bound does write: its first list files the repo in the log.
func TestListenersHostWritesWhereAViewAloneDoesNot(t *testing.T) {
	_, component, files, team := newTestListenersAloneWorld(t, &testListenersPersonAcks{stands: true}, true)
	entryCount := team.n
	unbind, err := component.Bind(&ListenersHost{})
	if err != nil {
		t.Fatal(err)
	}
	defer unbind()
	if _, err := component.ViewAlone(nil); !errors.Is(err, ErrListenersBound) {
		t.Fatalf("a view alone beside a host: %v", err)
	}
	select {
	case <-files.wrote:
	case <-time.After(30 * time.Second):
		t.Fatalf("a bound host wrote nothing: %+v", component.Status())
	}
	if count, err := files.count(); count == 0 || err != nil || team.n == entryCount || len(testListenersRepos(team.log.State())) != 1 {
		t.Fatalf("%d writes, %v, and %d entries in the log", count, err, team.n-entryCount)
	}
}

// A page that still shows the list hears when the view ends, and reads that it is over instead of the list it has: at
// the end itself, at the component's close, and where the end comes while it reads. Another view shows the list again.
func TestListenersViewAloneEndIsToldToAnOpenView(t *testing.T) {
	ctx := context.Background()
	open := func(t *testing.T, component *ListenersComponent) (chan error, func()) {
		viewer, err := component.Viewer()
		if err != nil {
			t.Fatal(err)
		}
		reads := make(chan error, 16)
		closeView, err := viewer.Open(func() {
			_, err := component.AppList(ctx, nil)
			reads <- err
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := component.AppList(ctx, nil); err != nil {
			t.Fatalf("the list while the view stands: %v", err)
		}
		// a device's answer or file may have told it already
		for {
			select {
			case <-reads:
				continue
			default:
			}
			return reads, closeView
		}
	}
	over := func(t *testing.T, reads chan error) {
		timeout := time.After(30 * time.Second)
		for {
			select {
			case err := <-reads:
				if errors.Is(err, ErrListenersViewOver) {
					return
				}
			case <-timeout:
				t.Fatal("the open view still shows the last list")
			}
		}
	}

	_, component, _, _ := newTestListenersAloneWorld(t, &testListenersPersonAcks{}, false)
	end, err := component.ViewAlone(testListenersAloneReach)
	if err != nil {
		t.Fatal(err)
	}
	reads, closeView := open(t, component)
	end()
	over(t, reads)
	end()
	if _, err := component.ViewAlone(testListenersAloneReach); err != nil {
		t.Fatalf("another view: %v", err)
	}
	if _, err := component.AppList(ctx, nil); err != nil {
		t.Fatalf("another view's list: %v", err)
	}
	closeView()

	reads, _ = open(t, component)
	component.Close()
	over(t, reads)
	if _, err := component.AppList(ctx, nil); !errors.Is(err, ErrListenersViewOver) {
		t.Fatalf("a list after the close: %v", err)
	}
}
