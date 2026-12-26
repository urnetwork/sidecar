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

// BindImportFixture takes a Get's last step for the import ref names, on store's own device, and answers how many of its
// looks began again. Until moves of them did, write is called and synced at the last check of each read of the person's
// programs, so what the look goes by next is another record. This device has no receipt of the import, so a look whose
// record stands still ends there.
func BindImportFixture(t *testing.T, store *ProgramStore, ref *ProgramImportReference, moves int, write func()) (int, error) {
	t.Helper()
	owner, rereads := newImportVaultOwner(t, store, &importVaultRooms{}), 0
	owner.settings.importReread = func(error) { rereads++ }
	reader, writer := store.record.Reader(), store.record.writer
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
	defer bind(auth)
	// A read asks for the person's rights twice once its sync is over: for what it read, then for what it answers.
	synced, asks := readSync(), 2
	bind(func() RecordAuthView {
		if !log.syncLock.TryLock() {
			// the sync's own
			return auth()
		}
		log.syncLock.Unlock()
		if number := readSync(); number != synced {
			synced, asks = number, 0
		}
		if asks++; asks == 2 && rereads < moves {
			write()
			if err := reader.Sync(t.Context(), owner.scope.vaultId); err != nil {
				t.Error(err)
			}
			synced = readSync()
		}
		return auth()
	})
	err := owner.bindImportRuntime(t.Context(), ref)
	return rereads, err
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
