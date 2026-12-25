//go:build !ios_extension && !sidecar_http

// A move to a Team's hosted storage over the daemon's socket (owner decision 1322). It is one of storage.migrations'
// rows, of the reason upgrade, and storage.migrate, storage.pause and storage.resume take it by its id; the runner is
// the Sidecar's own (storage_move_run.go), which goes on by itself. The two methods here are what no other migration
// has:
//
//	storage.look_for_team   what would move, a pending migration at log_step offer that nothing records, or what is in
//	                        the way; neither where the storage is with our servers already
//	storage.go_on_without   Confirm: {migration}, going on without the device that did the moving (owner decision 1292)
//
// A move that another device makes is a row too, with its holder, the holder's name in source.name and no repos: our
// servers know counts alone.

package sidecar

import (
	"context"
	"errors"
)

// The methods.
const (
	DaemonMethodStorageLookForTeam = "storage.look_for_team"
	DaemonMethodStorageGoOnWithout = "storage.go_on_without"
)

// storage.look_for_team's reply.
type DaemonStorageLookForTeamReply struct {
	Migration *DaemonStorageMigration `json:"migration,omitempty"`
	// What is in the way (StorageMoveBlocked), and the device that is about.
	Blocked     string `json:"blocked,omitempty"`
	BlockedName string `json:"blocked_name,omitempty"`
	// The space that is missing here (blocked room), 0 for not known.
	NeedByteCount int64 `json:"need_byte_count,omitempty"`
	// What the person reads before the yes: the devices whose own storage stays there, the paired devices that get full
	// access, and that another admin has to approve it too.
	Stay        []string              `json:"stay,omitempty"`
	LetIn       []StorageTeamDevice   `json:"let_in,omitempty"`
	NeedsSecond bool                  `json:"needs_second,omitempty"`
	Refusal     *DaemonStorageRefusal `json:"refusal,omitempty"`
}

// The two methods, beside DaemonStorageMigrateMethods.
func (self *daemonStorageJobs) moveMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodStorageLookForTeam,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonStorageParams(call, &DaemonStorageMigrationsParams{}); err != nil {
					return nil, err
				}
				return self.lookForTeam(ctx, call.Sidecar)
			},
		},
		{
			Name:    DaemonMethodStorageGoOnWithout,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageMigrationParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return self.goOnWithout(ctx, call.Sidecar, params, daemonStorageOrigin(call))
			},
		},
	}
}

// storage.look_for_team.
func (self *daemonStorageJobs) lookForTeam(ctx context.Context, running *Sidecar) (*DaemonStorageLookForTeamReply, error) {
	if _, err := daemonStorageEngine(running); err != nil {
		return nil, err
	}
	look, err := running.StorageMoves().Look(ctx)
	if err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageLookForTeamReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	if look == nil {
		return &DaemonStorageLookForTeamReply{}, nil
	}
	reply := &DaemonStorageLookForTeamReply{
		Blocked: look.Blocked, BlockedName: look.BlockedName, NeedByteCount: look.NeedByteCount,
		Stay: look.Stay, LetIn: look.LetIn, NeedsSecond: look.NeedsSecond,
	}
	if look.Blocked == "" || 0 < look.ByteCount {
		reply.Migration = self.offerOf(running, look)
	}
	return reply, nil
}

// What would move as the migration that it becomes with the person's yes.
func (self *daemonStorageJobs) offerOf(running *Sidecar, look *StorageTeamLook) *DaemonStorageMigration {
	wire := newDaemonStorageMigration(&SidecarMigration{
		MigrationId: look.MigrationId, Reason: SidecarMigrationUpgrade, State: SidecarMigrationPending, Source: look.Source,
		Destinations: []StorageStoreRef{{Mode: StorageModeHosted}}, Repos: look.Repos,
		ByteCount: look.ByteCount, RoomByteCount: -1, Estimate: look.Estimate, Whole: true,
	}, daemonStorageDriver(running), nil)
	wire.LogStep, wire.RepoCount = StorageMoveOffer, len(look.Repos)
	wire.MonthNanoUsd, wire.InApp = look.MonthNanoUsd, self.inApp
	return wire
}

// storage.go_on_without: the answer is the move as it stands after, where our servers list it already.
func (self *daemonStorageJobs) goOnWithout(ctx context.Context, running *Sidecar, params *DaemonStorageMigrationParams, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	if _, err := daemonStorageEngine(running); err != nil {
		return nil, err
	}
	migrationId, err := ParseId(params.Migration)
	if err != nil {
		return nil, errDaemonStorageParams
	}
	if err := running.StorageMoves().GoOnWithout(ctx, migrationId, origin); err != nil {
		return self.moveReply(running, nil, err)
	}
	reply := &DaemonStorageMigrateReply{}
	for _, wire := range daemonStorageMovesElsewhere(ctx, running) {
		if wire.MigrationId == migrationId {
			reply.Migration = wire
		}
	}
	return reply, nil
}

// storage.migrate of a move to a Team's storage: the yes to what was looked at, or going on with a paused or failed one.
// Only the hosted store may be named.
func (self *daemonStorageJobs) migrateMove(ctx context.Context, running *Sidecar, moves *StorageMoves, migrationId Id, named string, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	if named != "" && named != DaemonStorageDestinationHosted {
		return nil, errDaemonStorageParams
	}
	migration, err := moves.Resume(migrationId, origin)
	if errors.Is(err, ErrStorageMigrationUnknown) {
		migration, err = moves.Start(ctx, migrationId, origin)
	}
	return self.moveReply(running, migration, err)
}

// An act's reply, the runner's own knowledge with it.
func (self *daemonStorageJobs) moveReply(running *Sidecar, migration *SidecarMigration, err error) (*DaemonStorageMigrateReply, error) {
	reply, err := self.migrateReply(running, migration, err)
	if err == nil && reply.Migration != nil {
		self.showMove(running, reply.Migration)
	}
	return reply, err
}

// Fills what the runner knows of a move to a Team's storage; every other migration stays as it is.
func (self *daemonStorageJobs) showMove(running *Sidecar, wire *DaemonStorageMigration) {
	if moves := running.StorageMoves(); wire.Reason == string(SidecarMigrationUpgrade) && moves.Holds(wire.MigrationId) {
		view := moves.View(wire.MigrationId)
		wire.WaitsFor, wire.NeedNanoUsd, wire.Running = string(view.WaitsFor), view.NeedNanoUsd, view.Active
		wire.InApp = self.inApp
	}
}

// The moves that other devices of the network make, as our servers have them.
func daemonStorageMovesElsewhere(ctx context.Context, running *Sidecar) []*DaemonStorageMigration {
	now := running.clock.Now()
	wires := []*DaemonStorageMigration{}
	moves, files := running.StorageMoves().Elsewhere(ctx)
	for _, move := range moves {
		state, logStep, waitsFor := move.Shown(now, files)
		clientId := move.ClientId
		wires = append(wires, &DaemonStorageMigration{
			MigrationId: move.MigrationId, Reason: string(SidecarMigrationUpgrade), State: string(state),
			Source:      DaemonStorageStore{Mode: string(StorageModeNetwork), Name: move.DeviceName},
			Choices:     []DaemonStorageStore{},
			Destination: &DaemonStorageStore{Mode: string(StorageModeHosted)},
			Repos:       []*DaemonStorageMigrationRepo{},
			ByteCount:   move.ByteCount, RoomByteCount: -1,
			FinishedRepoCount: int(move.MovedRepoCount), FinishedByteCount: move.MovedByteCount,
			Holder: &clientId, HolderPhone: move.Phone,
			LogStep: logStep, WaitsFor: string(waitsFor), RepoCount: int(move.RepoCount),
			HeardAtMs: move.HeardAtMs, Lost: move.Lost, LostChanges: move.LostChanges,
		})
	}
	return wires
}

// Whether a move to a Team's storage is under way in one of this daemon's networks, which keeps it from idling out. An
// update may restart the daemon in the middle: the move goes on from its record.
func (self *Daemon) storageMoveOpen() bool {
	for _, running := range self.runningSidecars() {
		if running != nil && running.migrationEnrollment() != nil && running.StorageMoves().Open() {
			return true
		}
	}
	return false
}
