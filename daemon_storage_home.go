//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The storage's moves that the person chooses (storage_home.go) over the daemon's socket: home from our servers to this
// computer, and to another device of theirs. Such a move is one of storage.migrations' rows with its direction, and
// storage.migrate, storage.pause and storage.resume take it by its id. The methods here are what no other migration has:
//
//	storage.look_home     {direction}: what would move, a pending migration that nothing records, with the devices that
//	                      can take it, and what is in the way; neither where nothing is to move that way
//	storage.cancel_move   Confirm: {migration}, takes a move back that has changed nothing yet, with what was copied
//
// storage.migrate names the device that takes the storage by its id in destination. The person unlocks this computer
// before that yes, as before a move to our servers; a computer that can't ask begins it without.

package sidecar

import (
	"context"
	"errors"
)

// The methods.
const (
	DaemonMethodStorageLookHome   = "storage.look_home"
	DaemonMethodStorageCancelMove = "storage.cancel_move"
)

// storage.look_home's params.
type DaemonStorageLookHomeParams struct {
	Network string `json:"network,omitempty"`
	// A StorageHomeDirection.
	Direction string `json:"direction"`
}

// A device that can take the storage.
type DaemonStoragePlace struct {
	ClientId Id     `json:"client_id"`
	Name     string `json:"name,omitempty"`
	This     bool   `json:"this,omitempty"`
	Phone    bool   `json:"phone,omitempty"`
	Browser  bool   `json:"browser,omitempty"`
	Enclave  bool   `json:"enclave,omitempty"`
	// When a storage in that enclave closes for good, in unix milliseconds, 0 where its computer renews itself. The yes names
	// it (DaemonStorageMigrateParams).
	EndsMs int64 `json:"ends_ms,omitempty"`
	// Our servers, by way of this device: ClientId is StorageHomeServersId.
	Servers bool `json:"servers,omitempty"`
	// The move makes it an admin of what only the person's other devices administer, for good.
	JoinsAdmins bool `json:"joins_admins,omitempty"`
	// Whose folders stay where the storage is now, until a device of theirs has moved them.
	Stays []*StorageStaysMember `json:"stays,omitempty"`
	// Why it can't be chosen now, "" for it can.
	Blocked string `json:"blocked,omitempty"`
	// When it was last heard from, in unix milliseconds, 0 for not known.
	HeardAtMs int64 `json:"heard_at_ms,omitempty"`
}

// storage.look_home's reply.
type DaemonStorageLookHomeReply struct {
	Migration *DaemonStorageMigration `json:"migration,omitempty"`
	Places    []*DaemonStoragePlace   `json:"places,omitempty"`
	// What is in the way (StorageHomeBlocked, StorageMoveBlocked), and the device that is about.
	Blocked       string                `json:"blocked,omitempty"`
	BlockedName   string                `json:"blocked_name,omitempty"`
	NeedByteCount int64                 `json:"need_byte_count,omitempty"`
	NeedsSecond   bool                  `json:"needs_second,omitempty"`
	Refusal       *DaemonStorageRefusal `json:"refusal,omitempty"`
	// What was deleted and can't be restored any more once the storage has moved.
	DeletedRepoIds []Id `json:"deleted_repo_ids,omitempty"`
}

// The daemon's methods for the moves only a person chooses, such as looking at and starting a move home.
func (self *daemonStorageJobs) homeMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodStorageLookHome,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageLookHomeParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return self.lookHome(ctx, call.Sidecar, StorageHomeDirection(params.Direction))
			},
		},
		{
			Name:    DaemonMethodStorageCancelMove,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageMigrationParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if _, err := storageJobEngine(call.Sidecar); err != nil {
					return nil, err
				}
				migrationId, err := ParseId(params.Migration)
				if err != nil {
					return nil, errDaemonStorageParams
				}
				return self.homeReply(call.Sidecar, nil, call.Sidecar.StorageMoves().Cancel(ctx, migrationId, daemonStorageOrigin(call)))
			},
		},
	}
}

// storage.look_home.
func (self *daemonStorageJobs) lookHome(ctx context.Context, running *Sidecar, direction StorageHomeDirection) (*DaemonStorageLookHomeReply, error) {
	switch direction {
	case StorageHomeFromServers, StorageHomeToDevice, StorageHomeToEnclave:
	default:
		return nil, errDaemonStorageParams
	}
	if _, err := storageJobEngine(running); err != nil {
		return nil, err
	}
	look, err := running.StorageMoves().LookFor(ctx, direction)
	if err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageLookHomeReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	if look == nil {
		return &DaemonStorageLookHomeReply{}, nil
	}
	reply := &DaemonStorageLookHomeReply{
		Blocked: look.Blocked, BlockedName: look.BlockedName, NeedByteCount: look.NeedByteCount, NeedsSecond: look.NeedsSecond,
		DeletedRepoIds: look.DeletedRepoIds,
	}
	reply.Migration = newDaemonStorageMigration(&StorageMigrationJobState{Migration: &SidecarMigration{
		MigrationId: look.MigrationId, State: SidecarMigrationPending, Source: look.Source, Repos: StorageMovingRepos(look.Repos),
		ByteCount: look.ByteCount, RoomByteCount: -1, Estimate: look.Estimate, Whole: true,
	}}, daemonStorageDriver(running))
	reply.Migration.Direction, reply.Migration.RepoCount = string(look.Direction), len(reply.Migration.Repos)
	reply.Migration.StaysDeleteTime = running.StorageStaysDeleteTime(look.Source)
	for _, place := range look.Places {
		row := &DaemonStoragePlace{
			ClientId: place.ClientId, Name: place.Name, This: place.This, Phone: place.Phone, Browser: place.Browser,
			Enclave: place.Enclave, EndsMs: place.EndsMs, Servers: place.Servers, JoinsAdmins: place.JoinsAdmins, Stays: place.Stays, Blocked: place.Blocked,
		}
		if !place.HeardAt.IsZero() {
			row.HeardAtMs = place.HeardAt.UnixMilli()
		}
		reply.Places = append(reply.Places, row)
	}
	return reply, nil
}

// storage.migrate of such a move: the yes to what was looked at and to the device named, or going on with one.
func (self *daemonStorageJobs) homeOn(ctx context.Context, call *DaemonCall, moves *StorageMoves, migrationId Id, named string, endsMs int64) (*DaemonStorageMigrateReply, error) {
	origin := daemonStorageOrigin(call)
	migration, err := moves.Resume(migrationId, origin)
	if !errors.Is(err, ErrStorageMigrationUnknown) {
		return self.homeReply(call.Sidecar, migration, err)
	}
	placeId := Id{}
	if named != "" {
		if placeId, err = ParseId(named); err != nil {
			return nil, errDaemonStorageParams
		}
	}
	err = call.askPerson(ctx, &PersonUnlockPrompt{Purpose: PersonUnlockStorageHome, Network: call.promptNetwork()})
	if refusal := (*PersonUnlockRefusal)(nil); errors.As(err, &refusal) && refusal.Reason.Unavailable() {
		call.Sidecar.log.Infof("[storage]a move begins without an unlock, which this computer can't ask for: %s", refusal.Reason)
		err = nil
	}
	if err == nil {
		migration, err = moves.StartAt(ctx, migrationId, StorageHomeYes{PlaceId: placeId, EndsMs: endsMs}, origin, daemonStorageMoveCheck(ctx, call))
	}
	return self.homeReply(call.Sidecar, migration, err)
}

// An act's reply, the runner's own knowledge with it.
func (self *daemonStorageJobs) homeReply(running *Sidecar, migration *SidecarMigration, err error) (*DaemonStorageMigrateReply, error) {
	if err == nil && migration == nil {
		// taken back: no record is left to show
		return &DaemonStorageMigrateReply{}, nil
	}
	state, err := self.answer(running, migration, err)
	reply, err := daemonStorageMigrateReply(running, state, err)
	if err == nil && reply.Migration != nil {
		self.showHome(running, migration, reply.Migration)
	}
	return reply, err
}

// Fills what the runner knows of migration where it is such a move; every other stays as it is.
func (self *daemonStorageJobs) showHome(running *Sidecar, migration *SidecarMigration, wire *DaemonStorageMigration) {
	if migration == nil || migration.Home == nil {
		return
	}
	view := running.StorageMoves().View(migration.MigrationId)
	repoCount, byteCount := migration.HomeProgress()
	wire.Direction, wire.Phase, wire.CanCancel = string(migration.Home.Direction), string(migration.Home.Stage), migration.HomeCancels()
	wire.WaitsFor, wire.Running, wire.Stays = string(view.WaitsFor), view.Active, running.StorageStays(migration)
	wire.StaysDeleteTime, wire.RepoCount = running.StorageStaysDeleteTime(migration.Source), len(migration.MovingRepos())
	wire.FinishedRepoCount, wire.FinishedByteCount = int(repoCount), byteCount
	wire.InApp, wire.ThenUp, wire.StoppedCode = self.inApp, migration.Home.ThenUp, StorageEnclaveStopped(migration)
}
