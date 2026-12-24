//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The native ConfigClient follows an actual local-store transport on synthetic
// signed logs. Drive each follow synchronously to observe exact page lifetimes.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Serve the ordinary holder wire format, with optional whole-page test changes.
type storageFollowerTestPages struct {
	t          *testing.T
	world      *testConfigClientWorld
	scratch    *testConfigClientStore
	projection *sidecarConfigFollowerProjection

	stateLock sync.Mutex
	edit      func(*ConfigProjection)
	truncate  bool
}

// The next response edits run on a fresh projection under the handler lock.
func (self *storageFollowerTestPages) serve(edit func(*ConfigProjection), truncate bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.edit, self.truncate = edit, truncate
}

// A second request for the log must never overlap scratch from the earlier page, including a multi-page start. The device
// asks how its store stands at times of its own, beside a page it still reads, and this holder says nothing of that.
func (self *storageFollowerTestPages) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path == StorageStatusRoute {
		http.Error(writer, "status", http.StatusBadRequest)
		return
	}
	self.checkReleased()
	after, err := strconv.ParseUint(request.URL.Query().Get("after"), 10, 64)
	if err != nil {
		http.Error(writer, "after", http.StatusBadRequest)
		return
	}
	page, err := self.world.projection.ReadConfigProjection(request.Context(), after)
	if err != nil {
		http.Error(writer, "projection", http.StatusInternalServerError)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.edit != nil {
		self.edit(page)
	}
	buffer := &bytes.Buffer{}
	if err := writeConfigLogProjection(buffer, page); err != nil {
		self.t.Error(err)
		return
	}
	if self.truncate {
		buffer.Truncate(len(bytes.TrimSpace(buffer.Bytes())) - 1)
	}
	_, _ = writer.Write(buffer.Bytes())
}

// Check both the wire decoder's temporary spans and the finished index and content.
func (self *storageFollowerTestPages) checkReleased() {
	if files, err := self.scratch.List(""); err != nil || len(files) != 0 {
		self.t.Errorf("previous page left %d scratch files, %v", len(files), err)
	}
}

// The test network's store is reached over the device's selected remote handle.
func newStorageFollowerTestPages(t *testing.T) *storageFollowerTestPages {
	t.Helper()
	pages := &storageFollowerTestPages{t: t, world: newTestConfigClientWorld(t), scratch: newTestConfigClientStore()}
	genesis := bridge.GenesisChain(pages.world.net.signedGenesis)
	holder := newStorageCurrentRemoteTestHolder(t, pages)
	holder.genesis = genesis[:]
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	ready := make(chan struct{})
	close(ready)
	pages.projection = &sidecarConfigFollowerProjection{
		follower: &SidecarConfigFollower{sidecar: device}, source: device.RefreshCurrentStore(),
		genesisChain: genesis, kept: ready, scratch: pages.scratch,
	}
	t.Cleanup(pages.checkReleased)
	return pages
}

// The usual follower fields, with no background follow so the test can force each ordering.
func (self *storageFollowerTestPages) client() *ConfigClient {
	settings := DefaultConfigClientSettings()
	settings.RetainFullTail = true
	return &ConfigClient{
		ctx: self.t.Context(), settings: settings, logSettings: testConfigLogSettings(), log: NewNoopLogger(), clock: self.world.clock,
		args: &ConfigClientArgs{NetworkId: self.world.net.networkId, GenesisChain: self.projection.genesisChain,
			Projection: self.projection, Heads: self.world.heads, Store: self.world.store},
		callbacks: NewCallbackList[SidecarAuthorityEntryFunction](), position: NewMonitorValue[uint64](0),
		stopped: NewMonitorValue[*ConfigForkError](nil), verifiedHeads: map[[sha256.Size]byte]*configVerifiedHead{},
	}
}

// Count the real config head checks that run with the locally staged page open.
type storageFollowerTestHeads struct {
	ConfigHeadReader
	scratch SidecarStore
	staged  int
}

// Head verification still takes the ordinary config repo and its exact checks.
func (self *storageFollowerTestHeads) ReadConfigHead(ctx context.Context, version uint64, digest []byte) (*ConfigHead, error) {
	files, err := self.scratch.List(blobDirectory)
	if err != nil {
		return nil, err
	}
	if len(files) > 0 {
		self.staged += 1
	}
	return self.ConfigHeadReader.ReadConfigHead(ctx, version, digest)
}

// Keep the real head checks on both sides of a multi-page start, release
// each page before the next read, and retain exact bytes for an offline restart.
func TestStorageFollowerStagesOnePageThroughTheFloor(t *testing.T) {
	pages := newStorageFollowerTestPages(t)
	world := pages.world
	world.joinedNetwork()
	world.projection.pageCount = 1
	client := pages.client()
	floor := world.net.log.Pin()
	client.floor = floor
	heads := &storageFollowerTestHeads{ConfigHeadReader: world.heads, scratch: pages.scratch}
	client.args.Heads = heads
	var selection uint64
	client.args.noteStoreState = func(_ *ConfigClient, state *ConfigState, selected uint64) {
		if !proto.Equal(state.Pin(), floor) {
			t.Error("a page below the floor became authoritative")
		}
		selection = selected
	}
	if err := client.follow(t.Context()); err != nil {
		t.Fatal(err)
	}
	if heads.staged != 2 {
		t.Errorf("got %d head checks against staged pages, want both", heads.staged)
	}
	if selection == 0 || selection != pages.projection.follower.sidecar.CurrentStore().selection {
		t.Fatalf("lost the selected holder at the start, selection %d", selection)
	}
	pages.checkReleased()
	testConfigStatesEqual(t, client.State(), world.net.log.State())
	if !reflect.DeepEqual(client.Log().Retained(), world.net.log.Retained()) {
		t.Fatal("the follower did not keep the exact signed entries and rows")
	}
	restarted := pages.client()
	if err := restarted.restoreFromStore(); err != nil {
		t.Fatal(err)
	}
	testConfigStatesEqual(t, restarted.State(), client.State())
	if !proto.Equal(restarted.floorPin(), client.Pin()) {
		t.Fatal("offline restart lost the saved floor")
	}
}

// A scratch write failure fails the read before it exposes a pin. The same
// device can still use the public slice API, and retry the private follow.
func TestStorageFollowerRetriesFailedPageStaging(t *testing.T) {
	pages := newStorageFollowerTestPages(t)
	client := pages.client()
	pages.scratch.failCommitCount = 1
	legacy, err := pages.projection.ReadConfigProjection(t.Context(), 0)
	if err != nil || len(legacy.Entries) != 1 || len(legacy.Rows) != 1 {
		t.Fatalf("public slice reader changed, %v", err)
	}
	if err := client.follow(t.Context()); !errors.Is(err, ErrSidecarApiReply) ||
		client.State() != nil || client.floorPin() != nil || client.Fork() != nil || pages.world.store.document(t) != nil {
		t.Fatalf("scratch failure must leave the log unpublished, got %v", err)
	}
	pages.checkReleased()
	if err := client.follow(t.Context()); err != nil {
		t.Fatal(err)
	}
	testConfigStatesEqual(t, client.State(), pages.world.net.log.State())
}

// Full framing and all referenced rows precede application. An overlapping
// retry applies its new suffix once, saving it before delivering callbacks.
func TestStorageFollowerChecksTheCompletePageBeforeApplying(t *testing.T) {
	pages := newStorageFollowerTestPages(t)
	client := pages.client()
	if err := client.follow(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := client.State()
	world := pages.world
	net := world.net
	net.consentedMember("local member")
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.publish()
	var callbacks []uint64
	defer client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		if doc := world.store.document(t); doc == nil || doc.Pin == nil || doc.Pin.N != net.n {
			t.Error("callback ran before the page was saved")
		}
		callbacks = append(callbacks, entry.Pin.GetVersion())
	})()
	for _, step := range []struct {
		edit     func(*ConfigProjection)
		truncate bool
		want     error
	}{
		{truncate: true, want: ErrSidecarApiReply},
		{edit: func(p *ConfigProjection) { p.Rows = nil }, want: ErrConfigRowsUnavailable},
		{edit: func(p *ConfigProjection) { p.Rows = nil; p.Entries = append(p.Entries, []byte{0xff}) }, want: ErrConfigRunRefused},
	} {
		pages.serve(step.edit, step.truncate)
		if err := client.follow(t.Context()); !errors.Is(err, step.want) || client.State() != before ||
			client.Fork() != nil || !proto.Equal(client.floorPin(), before.Pin()) || len(callbacks) != 0 {
			t.Fatalf("incomplete page changed the log or returned %v, want %v", err, step.want)
		}
		pages.checkReleased()
	}
	pages.serve(func(p *ConfigProjection) {
		p.SignedGenesis = net.signedGenesis
		p.Entries = append([][]byte{net.entries[0]}, p.Entries...)
	}, false)
	if err := client.follow(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(callbacks, []uint64{2, 3, 4}) {
		t.Fatalf("overlap delivered callbacks %v", callbacks)
	}
	testConfigStatesEqual(t, client.State(), net.log.State())
	testConfigStatesEqual(t, before, net.statesAt[1])
}

// A joining client gives only the rows pass to the key client, then verifies
// each head again on the way to the same floor. A separate retained start
// reads the newest available base and reapplies its tail.
func TestStorageFollowerReplaysJoiningAndRetainedPages(t *testing.T) {
	pages := newStorageFollowerTestPages(t)
	world := pages.world
	world.joinedNetwork()
	world.projection.pageCount = 1
	client := pages.client()
	joiner := newTestConfigJoiner(false)
	heads := newTestConfigKeyedHeads(world.heads, joiner)
	client.args.Joiner, client.args.Heads = joiner, heads
	if err := client.follow(t.Context()); !errors.Is(err, ErrConfigHeadUnavailable) || client.State() != nil ||
		!proto.Equal(client.UnconfirmedPin(), world.net.log.Pin()) {
		t.Fatalf("rows-only pass crossed its publication boundary, %v", err)
	}
	pages.checkReleased()
	joiner.hold()
	if err := client.follow(t.Context()); err != nil || client.UnconfirmedPin() != nil {
		t.Fatalf("full follow did not replace the rows-only pass, %v", err)
	}
	testConfigStatesEqual(t, client.State(), world.net.log.State())
	opened, _ := heads.reads()
	if !slices.Equal(opened, []uint64{1, 2}) {
		t.Fatalf("full pass opened heads %v", opened)
	}
	net := world.net
	if verdict := net.fold(net.owner, net.n-1, 3); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.publish()
	world.projection.stateLock.Lock()
	world.projection.retainedFrom = net.log.State().RetentionPoint()
	world.projection.pageCount = len(net.entries)
	world.projection.stateLock.Unlock()
	if world.projection.retainedFrom <= 1 {
		t.Fatal("fixture did not cross retention")
	}
	retained := pages.client()
	if err := retained.follow(t.Context()); err != nil {
		t.Fatal(err)
	}
	testConfigStatesEqual(t, retained.State(), net.log.State())
}
