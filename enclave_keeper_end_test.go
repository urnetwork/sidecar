//go:build !ios_extension && !sidecar_http && !js

// How this device's appointment as an enclave's keeper ends with what it rested on (§11.7), over a real signed network
// and the member's vault in memory.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network's state as the device verified it, which shows a designation until its retirement is read back.
type testEnclaveKeepingAuthority struct {
	*testActAuthority
	net *testEnclaveNet
}

// The net's state now.
func (self *testEnclaveKeepingAuthority) configVerifiedState() *ConfigState {
	return self.net.log.State()
}

// The indexers the log names, those retired and not read back among them.
func (self *testEnclaveKeepingAuthority) IndexerDesignations(sidecarId Id) []SidecarIndexerDesignation {
	designations := []SidecarIndexerDesignation{}
	for _, indexer := range self.net.log.State().Indexers() {
		if indexer.SidecarId == sidecarId {
			designations = append(designations, SidecarIndexerDesignation{Scope: indexer.Scope})
		}
	}
	return designations
}

// The vault whose next moved writes find that another write landed first, and that can be away.
type testEnclaveKeepingVault struct {
	*testEnclaveDirectory
	moved int
}

// Refuses as many writes as another write is to land before, then takes them.
func (self *testEnclaveKeepingVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if 0 < self.moved {
		self.moved--
		return nil, ErrEvsPathMoved
	}
	return self.testEnclaveDirectory.WritePaths(ctx, args)
}

// A member's device in a signed network, with the settings of the member's enclaves.
type testEnclaveKeeping struct {
	*testEnclaveAdmitWorld
	store *EnclaveSettingsStore
	vault *testEnclaveKeepingVault
	away  bool
	// as each enclave's settings were first written, by name
	files map[string]*EnclaveSettingsFile
}

// An enclave admitted, its settings in a vault, on a device whose authority and vault the test turns.
func newTestEnclaveKeeping(t *testing.T) *testEnclaveKeeping {
	t.Helper()
	test := &testEnclaveKeeping{testEnclaveAdmitWorld: newTestEnclaveAdmitWorld(t, false, 0), files: map[string]*EnclaveSettingsFile{}}
	t.Cleanup(test.sidecar.InstallAuthority(&testEnclaveKeepingAuthority{testActAuthority: newTestActAuthority(), net: test.net}))
	member := newTestEnclaveStoreWorld()
	deviceId := test.device.sidecarId
	member.authority.members[deviceId], member.authority.consented[deviceId] = member.member, true
	member.vault.writer = deviceId
	store, directory := testEnclaveDirectoryStore(t, member, deviceId)
	test.store, test.vault = store, &testEnclaveKeepingVault{testEnclaveDirectory: directory}
	store.args.Vault = func(id Id) MemberHarnessConfigVault {
		if test.away || id != member.vaultId {
			return nil
		}
		return test.vault
	}
	test.sidecar.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		testAreasEntry(sidecarModelsComponentName, &sidecarModels{enclaves: store}),
	}})
	return test
}

// The settings of one enclave with keeper, written at the network's newest position.
func (self *testEnclaveKeeping) enclave(t *testing.T, name string, keeper *Id) {
	t.Helper()
	file := &EnclaveSettingsFile{
		Version: enclaveSettingsVersion, EnclaveId: testConfigId("the enclave " + name), Name: name, Role: "agents",
		Shape: "cpu-4", Harness: []byte(`{"agents":2}`), Keeper: keeper,
	}
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	self.vault.put(path, self.device.sidecarId, data)
	self.vault.paths[path][0].authPosition = self.net.log.State().Pin().GetVersion()
	self.vault.listing.Entries = append(self.vault.listing.Entries, &EvsListEntry{
		Name: []byte(strings.TrimPrefix(path, enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE,
	})
	self.files[name] = file
}

// Only the enclaves named have changed since they were written, and only by losing their keeper.
func (self *testEnclaveKeeping) checkEnded(t *testing.T, when string, ended ...string) {
	t.Helper()
	for name, file := range self.files {
		want := *file
		if slices.Contains(ended, name) {
			want.Keeper = nil
		}
		expected, err := MarshalEnclaveSettingsFile(&want, DefaultEnclaveSettings())
		if err != nil {
			t.Fatal(err)
		}
		versions := self.vault.paths[EnclaveSettingsPath(file.EnclaveId)]
		if !bytes.Equal(versions[len(versions)-1].data, expected) {
			t.Fatalf("%s the settings of %s: %s", when, name, versions[len(versions)-1].data)
		}
	}
	if len(self.vault.written) != len(ended) {
		t.Fatalf("%s %d writes for %d ends", when, len(self.vault.written), len(ended))
	}
}

// Designates the world's device at scope, or retires that.
func (self *testEnclaveKeeping) designate(scope protocol.IndexerScope, retire bool) {
	self.net.mustPost(self.net.sponsorDevice, bridge.SignedType_SIGNED_INDEXER_SET, self.net.indexerSet(self.device, scope, retire))
}

// Each act that retires a designation ends the appointments that rested on it: `ur indexer rm`, the uninstall's retire
// of them all, and a store that moves off this device. Another device's appointment and an enclave without one stay.
func TestEnclaveKeepingEndsWithItsDesignation(t *testing.T) {
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	for name, act := range map[string]func(test *testEnclaveKeeping) error{
		"one scope": func(test *testEnclaveKeeping) error {
			test.designate(scope, false)
			return test.sidecar.RetireIndexerScope(t.Context(), scope, SidecarActConfirmed, nil)
		},
		"every scope": func(test *testEnclaveKeeping) error {
			test.designate(scope, false)
			retired, err := test.sidecar.RetireIndexer(t.Context())
			if retired != 1 {
				t.Errorf("%d designations retired", retired)
			}
			return err
		},
		"the store's": func(test *testEnclaveKeeping) error {
			return test.sidecar.retireStoreIndexer(t.Context(), test.net.log.State(), test.sidecar.currentIdentity())
		},
	} {
		test := newTestEnclaveKeeping(t)
		other := testConfigId("the member's desktop")
		test.enclave(t, "build", &test.device.sidecarId)
		test.enclave(t, "studio", &test.device.sidecarId)
		test.enclave(t, "archive", &other)
		test.enclave(t, "scratch", nil)
		if err := act(test); err != nil || len(test.delta.postsSoFar()) != 1 {
			t.Fatalf("%s: %d posts, %v", name, len(test.delta.postsSoFar()), err)
		}
		test.checkEnded(t, name, "build", "studio")
	}
}

// A device that stays always on without the designation goes on keeping: by its daemon's unit, running or only
// installed, or by a designation at another scope. Where that can't be read nothing ends either.
func TestEnclaveKeepingStaysWithWhatHolds(t *testing.T) {
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	installed := func(answer bool, err error) func(test *testEnclaveKeeping) {
		return func(test *testEnclaveKeeping) {
			test.store.settings.UnitInstalled = func() (bool, error) { return answer, err }
		}
	}
	for name, holds := range map[string]func(test *testEnclaveKeeping){
		"its unit runs the daemon": func(test *testEnclaveKeeping) { test.store.settings.AlwaysOn = true },
		"its unit is installed":    installed(true, nil),
		"its unit can't be read":   installed(false, errors.New("no such view")),
	} {
		test := newTestEnclaveKeeping(t)
		holds(test)
		test.designate(scope, false)
		test.enclave(t, "build", &test.device.sidecarId)
		if err := test.sidecar.RetireIndexerScope(t.Context(), scope, SidecarActConfirmed, nil); err != nil {
			t.Fatal(name, err)
		}
		test.checkEnded(t, name)
	}

	test := newTestEnclaveKeeping(t)
	installed(false, nil)(test)
	test.designate(scope, false)
	test.enclave(t, "build", &test.device.sidecarId)
	// the act is at a scope this device was never designated at
	pins := []*bridge.AuthPin{test.net.log.State().Pin()}
	test.sidecar.endRetiredEnclaveKeeping(t.Context(), pins, protocol.IndexerScope_INDEXER_SCOPE_NETWORK)
	test.checkEnded(t, "with the member's designation standing")
	test.sidecar.endRetiredEnclaveKeeping(t.Context(), pins, scope)
	test.checkEnded(t, "with nothing standing and no unit", "build")
}

// An enclave's own steps write its settings too. The end is made again on what one of them left, for a bounded number
// of tries, and one that never lands is answered as left, with why.
func TestEnclaveKeepingEndsBetweenTheEnclavesSteps(t *testing.T) {
	test := newTestEnclaveKeeping(t)
	test.enclave(t, "build", &test.device.sidecarId)
	test.enclave(t, "studio", &test.device.sidecarId)
	settings, err := test.sidecar.EnclaveKeeperSettings()
	if err != nil {
		t.Fatal(err)
	}
	kept, err := settings.kept(t.Context())
	if err != nil || len(kept) != 2 || kept[0].Name != "build" || kept[1].Name != "studio" || kept[0].NetworkId != test.net.log.State().NetworkId() {
		t.Fatal("the enclaves this device keeps", kept, err)
	}
	test.vault.moved = test.store.settings.KeeperEndTryCount
	left, reason := settings.endKept(t.Context(), kept, 0)
	if len(left) != 1 || left[0] != kept[0] || !errors.Is(reason, ErrEnclaveSettingsConflict) {
		t.Fatal("every try found another write", left, reason)
	}
	test.checkEnded(t, "after the first end never landed", "studio")
	test.vault.moved = test.store.settings.KeeperEndTryCount - 1
	if left, reason := settings.endKept(t.Context(), kept, 0); len(left) != 0 || reason != nil {
		t.Fatal("the last try landed", left, reason)
	}
	test.checkEnded(t, "after the last try landed", "build", "studio")
}

// The end of a retirement takes back nothing that a person did after it: they named this device an indexer again and
// appointed it on another device, which the end's own read of the settings then finds.
func TestEnclaveKeepingLeavesAnAppointmentMadeAfterTheRetirement(t *testing.T) {
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	test := newTestEnclaveKeeping(t)
	test.designate(scope, false)
	test.enclave(t, "build", &test.device.sidecarId)
	test.enclave(t, "studio", &test.device.sidecarId)
	// the log takes the retirement at the world's next position, and the appointment is written one later
	retiredAt := uint64(101)
	studio := EnclaveSettingsPath(test.files["studio"].EnclaveId)
	// the same settings written again at position: a version that was written never changes, so a reader keeps what it read
	appointedAt := func(position uint64) {
		versions := test.vault.paths[studio]
		test.vault.put(studio, test.device.sidecarId, versions[len(versions)-1].data)
		versions = test.vault.paths[studio]
		versions[len(versions)-1].authPosition = position
	}
	appointedAt(retiredAt + 1)
	if err := test.sidecar.RetireIndexerScope(t.Context(), scope, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	test.checkEnded(t, "with one appointed after the retirement", "build")
	// one written by a device that knew of the retirement and of nothing later rests on nothing
	appointedAt(retiredAt)
	test.sidecar.endRetiredEnclaveKeeping(t.Context(), []*bridge.AuthPin{nil}, scope)
	test.checkEnded(t, "with no position of a retirement", "build")
	test.sidecar.endRetiredEnclaveKeeping(t.Context(), []*bridge.AuthPin{{Version: retiredAt}, nil}, scope)
	test.checkEnded(t, "with one appointed at the retirement", "build", "studio")
}

// A keeper that was removed from the network keeps nothing (§11.7): each device reads that from the network's log, with
// nothing written, and the next write of the settings, whatever it is for, takes the name out.
func TestEnclaveSettingsLoseARemovedKeeper(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Keeper = &world.laptop
	named, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	unnamed := *file
	unnamed.Keeper = nil
	cleared, err := MarshalEnclaveSettingsFile(&unnamed, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	directory.save(t, world.phone, file.EnclaveId, file.Name)
	directory.put(path, world.phone, named)
	card := func() *EnclaveSummary {
		cards, err := store.summaries(t.Context(), "", "en", nil, nil, nil)
		if err != nil || len(cards) != 1 {
			t.Fatal(cards, err)
		}
		return cards[0]
	}
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil || read.File.Keeper == nil || *read.File.Keeper != world.laptop {
		t.Fatal("a standing keeper", read, err)
	}
	if card := card(); card.Keeper == nil || card.KeeperHint != "" {
		t.Fatalf("a standing keeper's card says %q", card.KeeperHint)
	}

	world.authority.removedAt = map[Id]uint64{world.laptop: 7}
	late, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := MarshalEnclaveSettingsFile(late.File, world.settings); err != nil || !bytes.Equal(data, cleared) {
		t.Fatalf("a removed keeper's settings read as %s, %v", data, err)
	}
	if card := card(); card.Keeper != nil || !strings.Contains(card.KeeperHint, "To appoint one") {
		t.Fatalf("a removed keeper's card names %v and says %q", card.Keeper, card.KeeperHint)
	}
	if len(directory.written) != 0 {
		t.Fatalf("%d writes for a read", len(directory.written))
	}
	// a launch that began before the removal writes the file it has
	written, err := store.Write(t.Context(), read, read.File)
	if err != nil || written.File.Keeper != nil || read.File.Keeper == nil {
		t.Fatal("the write of a file that names it", written, err)
	}
	if versions := directory.paths[path]; !bytes.Equal(versions[len(versions)-1].data, cleared) {
		t.Fatalf("the settings after a write: %s", versions[len(versions)-1].data)
	}
}

// A suspended keeper keeps nothing until somebody restores it, so its enclave's card names it still and says so.
func TestEnclaveSummarySaysWhenItsKeeperIsSuspended(t *testing.T) {
	test := newTestEnclaveKeeping(t)
	test.enclave(t, "build", &test.device.sidecarId)
	for _, suspended := range []bool{false, true} {
		if suspended {
			test.net.mustPost(test.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
				Header: test.net.header(), Subject: test.device.sidecarId.Bytes(), SuspendId: aclTestSuspendId("the keeper"),
			})
		}
		acl, err := test.net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		cards, err := test.store.summaries(t.Context(), "", "en", nil, nil, acl)
		if err != nil || len(cards) != 1 {
			t.Fatal(cards, err)
		}
		hint := cards[0].KeeperHint
		if cards[0].Keeper == nil || strings.Contains(hint, "is suspended") != suspended ||
			strings.Contains(hint, "`ur enclave keeper build <device>`") != suspended {
			t.Fatalf("suspended %t: the card names %v and says %q", suspended, cards[0].Keeper, hint)
		}
	}
}
