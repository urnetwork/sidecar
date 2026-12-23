//go:build !ios_extension && !sidecar_http

// Name lookup uses the sponsor's saved files, even before a first admission or after a stop.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The in-memory settings vault with separate directory and history heads for a concurrent edit.
type testEnclaveDirectory struct {
	*testEnclaveVault
	listing *EvsListing
	head    uint64
	// How often the directory was listed, and what a push does between a listing and the reads after it.
	lists  int
	pushed func()
}

// A fresh read of the dedicated directory on main.
func (self *testEnclaveDirectory) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if args.Path != "enclaves" || !args.Fresh || args.RefId != nil || args.RefName != nil {
		return nil, errors.New("wrong enclave directory read")
	}
	self.lists++
	listing := *self.listing
	if self.pushed != nil {
		self.pushed()
	}
	return &listing, nil
}

// The selected version and its writer still come from the vault.
func (self *testEnclaveDirectory) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.testEnclaveVault.History(ctx, args)
	if err == nil {
		history.HeadVersion = self.head
	}
	return history, err
}

// Two devices of the member see the same directory. A tagged or enclave device cannot resolve a name.
func testEnclaveDirectoryStore(t *testing.T, world *testEnclaveStoreWorld, deviceId Id) (*EnclaveSettingsStore, *testEnclaveDirectory) {
	t.Helper()
	store := world.storeOf(t, deviceId)
	directory := &testEnclaveDirectory{testEnclaveVault: world.vault, listing: &EvsListing{HeadVersion: 9}, head: 9}
	store.args.Vault = func(id Id) MemberHarnessConfigVault {
		if id != world.vaultId {
			return nil
		}
		return directory
	}
	return store, directory
}

// Saves a file whose incarnation list is empty and lists the path. No live device is needed.
func (self *testEnclaveDirectory) save(t *testing.T, writer Id, id Id, name string) {
	t.Helper()
	file := &EnclaveSettingsFile{Version: enclaveSettingsVersion, EnclaveId: id, Name: name, Role: "agents"}
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(id)
	self.put(path, writer, data)
	self.listing.Entries = append(self.listing.Entries, &EvsListEntry{
		Name: []byte(strings.TrimPrefix(path, enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE,
	})
}

// Only the last authorized setting counts. A removed name disappears and duplicates are ambiguous.
func TestEnclaveDirectoryResolvesTheSavedName(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	first, second := testConfigId("stopped"), testConfigId("new")
	directory.save(t, world.laptop, first, "studio")
	directory.put(EnclaveSettingsPath(first), world.enclave, []byte("not the member's settings"))
	directory.listing.Entries = append(directory.listing.Entries,
		&EvsListEntry{Name: []byte("notes.json"), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE},
		&EvsListEntry{Name: []byte(first.String() + ".json"), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
	if got, err := store.ResolveName(ctx, "studio"); err != nil || got != first || len(world.alarms) != 1 {
		t.Fatalf("the laptop's file: id %s, %d alarms, %v", got, len(world.alarms), err)
	}
	for _, name := range []string{"", "  ", "Studio", first.String()} {
		if id, err := store.ResolveName(ctx, name); !errors.Is(err, ErrEnclaveNameMissing) || id != (Id{}) {
			t.Fatalf("unknown name %q: %s, %v", name, id, err)
		}
	}
	directory.save(t, world.phone, second, "studio")
	if got, err := store.ResolveName(ctx, "studio"); !errors.Is(err, ErrEnclaveNameAmbiguous) || got != (Id{}) {
		t.Fatalf("duplicate name: %s, %v", got, err)
	}
	directory.put(EnclaveSettingsPath(first), world.phone, nil)
	if got, err := store.ResolveName(ctx, "studio"); err != nil || got != second || len(world.alarms) != 1 {
		t.Fatalf("after removal: %s, %v", got, err)
	}
}

// A stale listing or a mixed head cannot select an id. The same applies to an unauthorized reader.
func TestEnclaveDirectoryRequiresOneHeadAndTheMemberDevice(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	directory.save(t, world.phone, testConfigId("stopped"), "studio")
	directory.head++
	if id, err := store.ResolveName(ctx, "studio"); id != (Id{}) || !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatalf("changed directory: %s, %v", id, err)
	}
	directory.head--
	directory.listing.Offline = &EvsOfflineRead{}
	if id, err := store.ResolveName(ctx, "studio"); id != (Id{}) || !errors.Is(err, ErrEnclaveSettingsUnavailable) {
		t.Fatalf("offline directory: %s, %v", id, err)
	}
	for _, device := range []Id{world.tagged, world.enclave, world.other} {
		refused, _ := testEnclaveDirectoryStore(t, world, device)
		if id, err := refused.ResolveName(ctx, "studio"); id != (Id{}) || err == nil || errors.Is(err, ErrEnclaveNameMissing) {
			t.Fatalf("a different device %s: %s, %v", device, id, err)
		}
	}
}

// A push that lands while a lookup reads the directory moves its head: the lookup reads it again and answers from what
// the push left, and one under which every reading moved is refused.
func TestEnclaveDirectoryReadsAgainPastAPush(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	first, second := testConfigId("stopped"), testConfigId("new")
	directory.save(t, world.phone, first, "studio")
	directory.pushed = func() {
		directory.pushed = nil
		directory.put(EnclaveSettingsPath(first), world.laptop, nil)
		directory.save(t, world.laptop, second, "studio")
		directory.head++
		directory.listing.HeadVersion++
	}
	if id, err := store.ResolveName(ctx, "studio"); err != nil || id != second || directory.lists != 2 {
		t.Fatalf("one push: %s after %d listings, %v", id, directory.lists, err)
	}
	directory.lists = 0
	directory.pushed = func() {
		directory.head++
		directory.listing.HeadVersion++
	}
	if id, err := store.ResolveName(ctx, "studio"); id != (Id{}) || !errors.Is(err, ErrEnclaveSettingsConflict) ||
		directory.lists != store.settings.SettingsWalkMaxCount {
		t.Fatalf("a push under every reading: %s after %d listings, %v", id, directory.lists, err)
	}
}

// A reader knows an enclave by its tags alone: they find the member's own file of it, whatever others stand beside it.
func TestEnclaveDirectoryReadsTheTaggedEnclave(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	first, second := testConfigId("first tagged"), testConfigId("second tagged")
	directory.save(t, world.laptop, first, "build1")
	directory.save(t, world.laptop, second, "build2")
	enclave := &AgentsEnclave{TagIds: []Id{EnclaveTagAtom(), EnclaveIdTagAtom(second)}, SponsorId: world.member}
	if read, err := store.readTagged(ctx, enclave); err != nil || read.EnclaveId != second || read.File == nil || read.File.Name != "build2" {
		t.Fatalf("the second enclave's file: %+v, %v", read, err)
	}
	for name, unknown := range map[string]*AgentsEnclave{
		"none":            nil,
		"another member":  {TagIds: enclave.TagIds, SponsorId: testConfigId("another member")},
		"no file of ours": {TagIds: []Id{EnclaveTagAtom(), EnclaveIdTagAtom(testConfigId("a third"))}, SponsorId: world.member},
	} {
		if read, err := store.readTagged(ctx, unknown); !errors.Is(err, ErrEnclaveNameMissing) {
			t.Errorf("%s: %+v, %v", name, read, err)
		}
	}
}
