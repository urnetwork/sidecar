//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The personal import service of a device whose record is a real one, for the vault's own tests
// (program_import_vault_test.go): what the person's other devices write reaches it as it looks.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// The rooms this device keeps, each with what its record says, and why some did not read.
type importVaultRooms struct {
	programImportProvisionSource
	image     *programImportImage
	records   []*programImportRoomRecord
	unread    error
	abandoned []Id
	sweeps    int
}

// See programImportProvisionSource.
func (self *importVaultRooms) importImage() *programImportImage { return self.image }

// See programImportKeptRooms.
func (self *importVaultRooms) importRooms() ([]*programImportRoomRecord, error) {
	return self.records, self.unread
}

// See programImportKeptRooms.
func (self *importVaultRooms) importStop(ctx context.Context, enclaveId Id) error { return ctx.Err() }

// See programImportKeptRooms.
func (self *importVaultRooms) importAbandon(ctx context.Context, enclaveId Id) error {
	self.abandoned = append(self.abandoned, enclaveId)
	return ctx.Err()
}

// See programImportKeptRooms.
func (self *importVaultRooms) importSweep() error {
	self.sweeps++
	return nil
}

// The service of store's own device, whose enrolled provider is rooms. Its waits end at once.
func newImportVaultOwner(t *testing.T, store *ProgramStore, rooms *importVaultRooms) *programImportOwner {
	t.Helper()
	member := newImportTestMember(t)
	member.records.networkId, member.records.record = member.networkId, store.record
	member.clock = &importPauseClock{}
	rooms.image = &programImportImage{root: ProgramSha256{1}, skills: []string{}}
	host := &EnclaveProvisioner{EnclaveProvisionSource: rooms, device: member}
	launcher := &EnclaveLauncher{device: member, host: host}
	live := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}, programIdRefusedStarts: map[Id]*programImportRefusedStart{}}
	member.compute.Store(newSidecarComputeComponents(member, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(enclaveClientComponentName, func(*Sidecar) (*EnclaveClient, error) { return &EnclaveClient{launch: launcher}, nil }, nil),
		newSidecarComputeRegistration(programImportLiveComponent, func(*Sidecar) (*programImportLiveRegistry, error) { return live, nil }, nil),
	}))
	scope, err := store.readableVaultScope()
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	owner := &programImportOwner{member: member, store: store, scope: scope, networkId: *member.networkId, deviceId: store.record.writer.sidecarId, settings: settings, live: live,
		provider: &programImportProvider{programImportLiveProvider: rooms, programImportRuntimeProvider: rooms, source: rooms, launcher: launcher, host: host, image: rooms.image}}
	settings.ImportHost, settings.importStore = owner, owner
	if err := owner.current(t.Context()); err != nil {
		t.Fatal(err)
	}
	return owner
}

// When another device's write reaches this one beside a read of the person's programs, which asks for their rights twice
// once its own sync is over.
const (
	// As the read is checked, which crosses it.
	importVaultCrossed = 1 + iota
	// As the read is answered, so what comes next goes by another record.
	importVaultMoved
)

// Calls write at that point of each read of the person's programs for which moves says so, and has this device sync it.
// The caller calls the function it answers when it is done.
func moveImportVault(t *testing.T, owner *programImportOwner, at int, looks bool, moves func() bool, write func()) func() {
	t.Helper()
	return besideImportVault(t, owner, at, looks, moves, func() {
		write()
		if err := owner.store.record.Reader().Sync(t.Context(), owner.scope.vaultId); err != nil {
			t.Error(err)
		}
	})
}

// Calls beside at that point of each read for which moves says so, as moveImportVault does. With looks a read that asks
// the store for nothing, as most of a page's do, is one too.
func besideImportVault(t *testing.T, owner *programImportOwner, at int, looks bool, moves func() bool, beside func()) func() {
	t.Helper()
	reader, writer := owner.store.record.Reader(), owner.store.record.writer
	log := reader.readLog(owner.scope.vaultId)
	readSync := func() uint64 {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		return log.readSyncNumber
	}
	bind := func(auth func() RecordAuthView) {
		writer.stateLock.Lock()
		defer writer.stateLock.Unlock()
		writer.authFunc = auth
	}
	_, _, auth := writer.binding()
	synced, asks := readSync(), importVaultMoved
	bind(func() RecordAuthView {
		if !log.syncLock.TryLock() {
			// the sync's own, with which each read begins, also one that goes by what its page read before
			if looks {
				asks = 0
			}
			return auth()
		}
		log.syncLock.Unlock()
		if number := readSync(); number != synced {
			synced, asks = number, 0
		}
		if asks++; asks == at && moves() {
			beside()
			synced, asks = readSync(), at
		}
		return auth()
	})
	return func() { bind(auth) }
}

// BindImportFixture takes a Get's last step for the import ref names, on store's own device, and answers how many of its
// looks began again. Until moves of them did, write moves the record under each. This device has no receipt of the
// import, so a look whose record stands still ends there.
func BindImportFixture(t *testing.T, store *ProgramStore, ref *ProgramImportReference, moves int, write func()) (int, error) {
	t.Helper()
	owner, rereads := newImportVaultOwner(t, store, &importVaultRooms{}), 0
	owner.settings.importReread = func(error) { rereads++ }
	defer moveImportVault(t, owner, importVaultMoved, false, func() bool { return rereads < moves }, write)()
	err := owner.bindImportRuntime(t.Context(), ref)
	return rereads, err
}

// CrossImportReadsFixture answers how many reads of the person's programs one act on their imports made, where write
// crosses each read that crossed says, by its number from 1. The act is the page of what is installed, whose rows it
// answers, or with a ref a Get's last step.
func CrossImportReadsFixture(t *testing.T, store *ProgramStore, ref *ProgramImportReference, crossed func(read int) bool, write func()) (int, int, error) {
	t.Helper()
	owner, reads := newImportVaultOwner(t, store, &importVaultRooms{}), 0
	defer moveImportVault(t, owner, importVaultCrossed, true, func() bool { reads++; return crossed(reads) }, write)()
	if ref != nil {
		err := owner.bindImportRuntime(t.Context(), ref)
		return 0, reads, err
	}
	rows, err := owner.settings.InstalledPacks(t.Context(), "")
	return len(rows), reads, err
}

// ImportPageSyncsFixture answers how often the page of what is installed, on store's own device, asked the store for the
// person's record.
func ImportPageSyncsFixture(t *testing.T, store *ProgramStore) (int, error) {
	t.Helper()
	owner := newImportVaultOwner(t, store, &importVaultRooms{})
	reader, writer := owner.store.record.Reader(), owner.store.record.writer
	log := reader.readLog(owner.scope.vaultId)
	readSync := func() uint64 {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		return log.readSyncNumber
	}
	bind := func(auth func() RecordAuthView) {
		writer.stateLock.Lock()
		defer writer.stateLock.Unlock()
		writer.authFunc = auth
	}
	_, _, auth := writer.binding()
	// a read of the programs asks for their rights once its sync is over
	synced, syncs := readSync(), 0
	bind(func() RecordAuthView {
		if number := readSync(); number != synced {
			synced = number
			syncs++
		}
		return auth()
	})
	defer bind(auth)
	rows, err := owner.settings.InstalledPacks(t.Context(), "")
	if err == nil && len(rows) != 1 {
		t.Errorf("the page shows %d imports", len(rows))
	}
	return syncs, err
}

// CrossProgramReadsFixture answers how many reads of the person's programs act made on store's own device, where write
// crosses each read that crossed says, by its number from 1.
func CrossProgramReadsFixture(t *testing.T, store *ProgramStore, crossed func(read int) bool, write func(), act func()) int {
	t.Helper()
	scope, err := store.readableVaultScope()
	if err != nil {
		t.Fatal(err)
	}
	owner, reads := &programImportOwner{store: store, scope: scope}, 0
	defer moveImportVault(t, owner, importVaultCrossed, false, func() bool { reads++; return crossed(reads) }, write)()
	act()
	return reads
}

// CutProgramReadFixture calls cut, a read of the vault that ends unfinished, as soon as act's first sync of it on store's
// own device is over, and answers whether it did.
func CutProgramReadFixture(t *testing.T, store *ProgramStore, cut func(), act func()) bool {
	t.Helper()
	scope, err := store.readableVaultScope()
	if err != nil {
		t.Fatal(err)
	}
	owner, done := &programImportOwner{store: store, scope: scope}, false
	defer besideImportVault(t, owner, importVaultCrossed, false, func() bool { return !done }, func() { done = true; cut() })()
	act()
	return done
}

// CutImportInstallationFixture proves the installation of the import at programId, which this device holds a receipt of,
// and calls cut, a read of the vault that ends unfinished, as soon as the person's programs are read for it. It answers
// whether it did, and why the installation is not proved.
func CutImportInstallationFixture(t *testing.T, store *ProgramStore, programId Id, cut func()) (bool, error) {
	t.Helper()
	owner, done := newImportVaultOwner(t, store, &importVaultRooms{}), false
	version, err := store.Get(t.Context(), programId)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := importReceiptFor(owner.member.LocalStore(), owner.networkId, owner.deviceId, owner.scope, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.save(ProgramSha256{1}, NewId()); err != nil {
		t.Fatal(err)
	}
	defer besideImportVault(t, owner, importVaultMoved, false, func() bool { return !done }, func() { done = true; cut() })()
	install, err := owner.installation(t.Context(), version.EntryId, Id{}, ProgramSha256{})
	if err == nil && (install.receipt.installedEntryId != version.EntryId || len(install.enclaveIds) != 1) {
		t.Errorf("the installation: %+v", install)
	}
	return done, err
}

// CheckImportRecoveryFixture takes up what was left on store's own device, where one room's record does not read.
func CheckImportRecoveryFixture(t *testing.T, store *ProgramStore) {
	t.Helper()
	unread := errors.New("a room's record that does not read")
	rooms := &importVaultRooms{unread: unread}
	owner := newImportVaultOwner(t, store, rooms)
	cutOff := &programImportRoomRecord{MemberId: owner.scope.memberId, VaultId: owner.scope.vaultId, EnclaveId: NewId()}
	rooms.records = []*programImportRoomRecord{cutOff}
	if err := owner.recoverImports(t.Context(), nil, time.Minute); !errors.Is(err, unread) || !slices.Equal(rooms.abandoned, []Id{cutOff.EnclaveId}) || rooms.sweeps != 1 {
		t.Fatalf("the setup that was cut off beside it: %v undone, %d sweeps, %v", rooms.abandoned, rooms.sweeps, err)
	}

	rooms.records, rooms.abandoned = nil, nil
	if err := owner.recoverImports(t.Context(), nil, time.Minute); !errors.Is(err, unread) || rooms.abandoned != nil {
		t.Fatalf("with no other room: %v, %v", rooms.abandoned, err)
	}
}
