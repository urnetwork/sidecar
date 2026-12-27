//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What the publisher's writer over a Sidecar knows to be missing before it writes (listenersSidecarFiles.FileWaits).

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The core of a network's owner's device with its evs client, whose store answers every request, and the log its config
// client holds, which a test takes away and gives back.
type testListenersWaitDevice struct {
	core   *Sidecar
	net    *testConfigNet
	config *ConfigClient
	client *EvsClient
	files  *listenersSidecarFiles

	stateLock sync.Mutex
	// each request to the store, its method and its last part, no id
	requests []string
}

func newTestListenersWaitDevice(t *testing.T) *testListenersWaitDevice {
	t.Helper()
	search := newTestSessionMemberSearch(t)
	testListenersFeatureOn(t, search.net)
	replica := search.core.memberReplica.(*MemberReplica)
	device := &testListenersWaitDevice{core: search.core, net: search.net, config: replica.follower.client}
	device.core.clock = newEvsTestClock()
	device.core.setAuthority(&ConfigAuthority{client: device.config})
	client, err := NewEvsClient(&EvsClientArgs{
		NetworkId: device.net.networkId, EvsUrl: "https://evs.example", ServiceToken: (&evsTestTokens{}).token,
		Transport: &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			route := request.Method + " repo"
			if strings.HasSuffix(request.URL.Path, "/activate") {
				route = "activate"
			}
			device.stateLock.Lock()
			defer device.stateLock.Unlock()
			device.requests = append(device.requests, route)
		})},
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			return nil, errors.New("no signer in this test")
		},
		Identity: device.core.currentIdentity,
		Config: func() GkmAuthView {
			if state := device.config.State(); state != nil {
				return state
			}
			return nil
		},
		Gkm: &evsTestGkm{}, Store: newEvsTestStore(t),
		FileStatement: func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
			create := body.(*protocol.RepoCreate)
			create.Header = device.net.header()
			return device.net.post(device.net.owner, signedType, create).Refusal
		},
		Clock: device.core.clock, Log: NewNoopLogger(), Settings: DefaultEvsSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	replica.evs, device.client = client, client
	device.files = &listenersSidecarFiles{sidecar: device.core}
	return device
}

// The requests the store has had.
func (self *testListenersWaitDevice) asked() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

// Counts the warnings a publisher logs.
type testListenersWaitLog struct {
	Logger

	stateLock sync.Mutex
	warnings  []string
}

func (self *testListenersWaitLog) Warningf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.warnings = append(self.warnings, format)
}

// In a network owner's device's first second, before its config client holds a verified state, no write begins, so the
// network's listeners repo is not a failed try's minute late. It is then filed, placed and activated once, and not again
// at the tries that follow.
func TestListenersRepoIsFiledOnceTheStateIsVerified(t *testing.T) {
	device := newTestListenersWaitDevice(t)
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(30*time.Second))
	defer cancel()
	settings, clock, log := DefaultListenersSettings(), newSupportLogTestClock(), &testListenersWaitLog{Logger: NewNoopLogger()}
	sidecarId := device.net.owner.sidecarId
	configLog := device.config.configLog.Load()
	device.config.configLog.Store(nil)
	publisher := newListenersPublisher(ctx, &listenersPublisherArgs{
		build: func(now time.Time) *listenersPublication {
			publication := newListenersPublication(&protocol.ListenersFile{V: ListenersFileVersion, Sidecar: sidecarId.Bytes()}, nil, nil, time.Time{})
			publication.ready = true
			return publication
		},
		writer: device.files, settings: settings, clock: clock, log: log, supportLog: SupportLogOrNone(nil),
	})
	defer publisher.Close()
	// moves the clock and waits for the passes that see it, and for the write they begin
	advance := func(timeout time.Duration) {
		t.Helper()
		clock.advance(timeout)
		for range 2 {
			for range 2 {
				if _, err := publisher.Rebuilt(ctx, publisher.Rebuild(false)); err != nil {
					t.Fatal(err)
				}
			}
			if ended := publisher.LastWriteEnded(); ended != nil {
				select {
				case <-ended:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
		}
	}
	expect := func(when string, writes uint64, requests ...string) {
		t.Helper()
		if counts := publisher.Counts(); counts.Writes != writes || !slices.Equal(device.asked(), requests) {
			t.Fatalf("%s: %d writes begun, want %d; the store was asked %q, want %q", when, counts.Writes, writes, device.asked(), requests)
		}
	}

	// the first build is made at the clock's start, so the list is due at the delay's end
	advance(0)
	advance(settings.PublishDelay)
	expect("with no verified state", 0)
	device.config.configLog.Store(configLog)
	advance(settings.PublishDelay)
	if asked := device.asked(); len(asked) < 2 || !slices.Equal(asked[:2], []string{"PUT repo", "activate"}) {
		t.Fatalf("the repo's filing asked the store %q", asked)
	}
	if repo := device.config.State().ListenersRepo(); repo == nil || !listenersRepoCreatedBy(repo, sidecarId) {
		t.Fatalf("the network's listeners repo: %v", repo)
	}
	for range 10 {
		advance(settings.PublishMinInterval)
	}
	filings := 0
	for _, request := range device.asked() {
		if request == "PUT repo" {
			filings += 1
		}
	}
	if filings != 1 {
		t.Errorf("ten minutes later the repo was filed %d times", filings)
	}
}

// A device that files no repo waits until its network's stands, and one that may
// not write its list there waits for the right.
func TestListenersFileWaitsForTheRepoAndTheRightToWriteIt(t *testing.T) {
	device := newTestListenersWaitDevice(t)
	reader := device.net.device("listeners reader", device.net.ownerMemberId)
	writer := device.net.device("listeners writer", device.net.ownerMemberId)
	device.net.admitDevice(device.net.owner, reader, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	device.net.admitDevice(device.net.owner, writer, 0)
	// the core as another of the network's devices
	as := func(other testConfigDevice) {
		device.core.stateLock.Lock()
		defer device.core.stateLock.Unlock()
		identity := device.core.identity.clone()
		identity.SidecarId, identity.IdentityPublicKey = other.sidecarId, other.publicKey()
		device.core.identity = identity
		replica := device.core.memberReplica.(*MemberReplica)
		replica.identity = *identity
	}
	as(reader)
	if err := device.files.FileWaits(); !errors.Is(err, ErrListenersRepoNoState) {
		t.Errorf("a device that files nothing, before the repo: %v", err)
	}
	filer := &testListenersRepoFiler{net: device.net, device: device.net.owner}
	if _, err := FileListenersRepo(t.Context(), filer.args()); err != nil {
		t.Fatal(err)
	}
	if err := device.files.FileWaits(); !errors.Is(err, ErrListenersRepoNoRight) {
		t.Errorf("a read-only device: %v", err)
	}
	as(writer)
	if err := device.files.FileWaits(); err != nil {
		t.Errorf("a device that may write: %v", err)
	}
	if asked := device.asked(); len(asked) != 0 {
		t.Errorf("a look asked the store %q", asked)
	}
}
