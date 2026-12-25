//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

// The last step of a store's removal against a naming of its indexer: one of the two stands, and the person whose
// naming does not is told at once.

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Answers what the store's log says to a naming at the moment the store says that it is taken back.
type storeRemovalTestLog struct {
	Logger
	said func()
}

// Tells the test as the store takes the removal back.
func (self *storeRemovalTestLog) Infof(format string, args ...any) {
	if strings.Contains(format, "taken back here") && self.said != nil {
		self.said()
	}
}

// While a removal's last step reads the log and ends the store on what it read, the log takes no naming of a store
// indexer: the person who names a device then is refused at once, instead of being told that it holds a store that is
// gone. Every other statement lands, a naming the log holds already answers as before, and a step that ends, done or
// not, leaves the log open to namings again.
func TestStoreRemovalsLastStepTakesNoNaming(t *testing.T) {
	net := newTestConfigNet(t)
	keeper, other := net.device("keeper", net.ownerMemberId), net.device("other", net.ownerMemberId)
	net.admitDevice(net.owner, keeper, 0)
	net.admitDevice(net.owner, other, 0)
	landed := net.sign(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(keeper))
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, landed)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	disk, err := NewStorageOsFs(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	log := &storeRemovalTestLog{Logger: NewNoopLogger()}
	service, err := OpenStorageService(&StorageServiceArgs{NetworkId: net.networkId, Fs: disk, Engines: storageServiceSupportTestEngines, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	cluster, err := service.Backend().BlobStore().Cluster(StorageMetadataClusterId)
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string, body []byte) {
		t.Helper()
		if _, err := PutImmutable(t.Context(), cluster, key, body, nil); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
	for rowsSha256, rows := range net.source.rows {
		put(ConfigRowsKey(net.networkId, rowsSha256[:]), rows)
	}
	for i, entry := range net.entries {
		put(ConfigEntryKey(net.networkId, uint64(i+1)), entry)
	}
	// what the store's log answers a device's post; it checks no statement twice, so none lands here
	check := func(statement proto.Message, signedType bridge.SignedType) error {
		t.Helper()
		signed := net.sign(net.owner, signedType, statement)
		return service.sequencer.hooks.CheckStatement(t.Context(), net.networkId, net.log.State(), signed, ConfigVerdict{}, net.timeMs)
	}
	naming := func() error { return check(net.storeIndexerSet(other), bridge.SignedType_SIGNED_INDEXER_SET) }
	if err := naming(); err != nil {
		t.Fatalf("with no removal at its end: %v", err)
	}

	sidecar, _, _ := newActTestSidecar(t)
	component := newTestStorageComponent(t, sidecar, false)
	component.service = service
	t.Cleanup(func() {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		component.service = nil
	})
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	held := 0
	log.said = func() {
		log.said = nil
		held += 1
		if err := naming(); !errors.Is(err, ErrConfigRule) {
			t.Errorf("a naming beside the removal's last step: %v", err)
		}
		if _, err := service.sequencer.AppendStatement(t.Context(), net.networkId, landed); err != nil {
			t.Errorf("a naming the log holds already: %v", err)
		}
		retire := net.storeIndexerSet(keeper)
		retire.Store, retire.Retire = false, true
		if err := check(retire, bridge.SignedType_SIGNED_INDEXER_SET); err != nil {
			t.Errorf("the end of a designation: %v", err)
		}
		if err := check(&protocol.RepoCreate{RepoId: NewId().Bytes()}, bridge.SignedType_SIGNED_REPO_CREATE); err != nil {
			t.Errorf("a repo: %v", err)
		}
	}
	keeps := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &keeper.sidecarId}
	if err := sidecar.keepStoreRemoval(t.Context(), keeps, 1); err == nil || held != 1 {
		t.Fatalf("the last step held the log %d times and ended %v", held, err)
	}
	if err := naming(); err != nil {
		t.Errorf("after a last step that did not end: %v", err)
	}
}

// A naming and the end of the designation before it are two statements: from the first on the removal is given up, though
// the device it kept the store at still is the store indexer.
func TestStoreRemovalIsGivenUpAtANamingsFirstHalf(t *testing.T) {
	net := newTestConfigNet(t)
	before, keeper, other := net.device("before", net.ownerMemberId), net.device("keeper", net.ownerMemberId), net.device("other", net.ownerMemberId)
	for _, device := range []testConfigDevice{before, keeper, other} {
		net.admitDevice(net.owner, device, 0)
	}
	name := func(device testConfigDevice) uint64 {
		return net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(device)).Pin.GetVersion()
	}
	name(before)
	namedAt := name(keeper)
	retire := net.storeIndexerSet(before)
	retire.Store, retire.Retire = false, true
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retire)
	if storeNamedSince(net.log.State(), namedAt) {
		t.Fatal("the removal's own naming gives it up")
	}
	name(other)
	if indexer, ok := net.log.State().StoreIndexer(); !ok || indexer.SidecarId != keeper.sidecarId || indexer.At != namedAt {
		t.Fatalf("the store indexer between the two is %+v", indexer)
	}
	if !storeNamedSince(net.log.State(), namedAt) {
		t.Error("the removal goes on past a naming of another device")
	}
}
