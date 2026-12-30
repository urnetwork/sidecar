//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// A move to a Team's hosted storage over the daemon's socket (owner decision 1322). It is one of storage.migrations'
// rows, of the reason upgrade, and storage.migrate, storage.pause and storage.resume take it by its id; the runner is
// the Sidecar's own (storage_move_run.go), which goes on by itself. The methods here are what no other migration
// has:
//
//	storage.look_for_team   what would move, a pending migration at log_step offer that nothing records, or what is in
//	                        the way; neither where the storage is with our servers already
//	storage.go_on_without   Confirm: {migration}, going on without the device that did the moving (owner decision 1292)
//	storage.answer_removed_device   Confirm: {migration, remove}, the answer to waits_for removed_device
//	storage.pause_session   Confirm: {migration}, ends the answer of the session that waits_for session names
//	storage.approve_second  Confirm: {migration, reader_names, depositing_names}, the person's yes at the stage ask, on their
//	                        second device, to bring in what it stores (owner decision 1357), with the names that they
//	                        read. Where the migration names others by now, the answer is the migration, which still asks
//
// A confirmation is any program's to send. So the person unlocks this computer before the yes to a move, the second
// device's own yes and going on without a device, as a phone asks for its lock. A computer that can't ask begins a move
// without it, as it does a network, unless the yes gives another device full access. That and the other two it refuses
// (StorageRefusalNoUnlock).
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
	DaemonMethodStorageLookForTeam   = "storage.look_for_team"
	DaemonMethodStorageGoOnWithout   = "storage.go_on_without"
	DaemonMethodStorageAnswerRemoved = "storage.answer_removed_device"
	DaemonMethodStoragePauseSession  = "storage.pause_session"
	DaemonMethodStorageApproveSecond = "storage.approve_second"
)

// storage.go_on_without's params.
type DaemonStorageGoOnWithoutParams struct {
	Network   string `json:"network,omitempty"`
	Migration string `json:"migration"`
	// The repos that the person goes on without too, of those that the reply before named in left.
	Leave []Id `json:"leave,omitempty"`
}

// A repo that the device that is gone brought and that can't be kept.
type DaemonStorageLeft struct {
	RepoId Id `json:"repo_id"`
	// Only that device could read it. Else it stays closed with the hosted store.
	Keyless bool `json:"keyless,omitempty"`
}

// A computer that may have the keys of what the device that is gone brought. It has to be on for a few minutes, or be
// removed from the network, before going on without that device gives anything up.
type DaemonStorageTurnOn struct {
	SidecarId Id `json:"sidecar_id"`
	// "" where nobody here knows its name.
	Name  string `json:"name"`
	Phone bool   `json:"phone,omitempty"`
	// When our servers last heard from it, in unix milliseconds, 0 for not known.
	HeardAtMs int64 `json:"heard_at,omitempty"`
}

// storage.approve_second's params.
type DaemonStorageApproveSecondParams struct {
	Network   string `json:"network,omitempty"`
	Migration string `json:"migration"`
	// The migration's own, as the person read them beside the question.
	ReaderNames     []string `json:"reader_names,omitempty"`
	DepositingNames []string `json:"depositing_names,omitempty"`
}

// storage.answer_removed_device's params.
type DaemonStorageAnswerRemovedParams struct {
	Network   string `json:"network,omitempty"`
	Migration string `json:"migration"`
	// The device leaves the network too; false leaves it in.
	Remove bool `json:"remove"`
}

// storage.look_for_team's reply.
type DaemonStorageLookForTeamReply struct {
	Migration *DaemonStorageMigration `json:"migration,omitempty"`
	// What is in the way (StorageMoveBlocked), and the device that is about.
	Blocked     string `json:"blocked,omitempty"`
	BlockedName string `json:"blocked_name,omitempty"`
	// The space that is missing here (blocked room), 0 for not known.
	NeedByteCount int64 `json:"need_byte_count,omitempty"`
	// Another admin has to approve the move too.
	NeedsSecond bool                  `json:"needs_second,omitempty"`
	Refusal     *DaemonStorageRefusal `json:"refusal,omitempty"`
}

// The methods, beside DaemonStorageMigrateMethods.
func (self *daemonStorageJobs) moveMethods() []*DaemonMethod {
	return append(self.homeMethods(), []*DaemonMethod{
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
				params := &DaemonStorageGoOnWithoutParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return self.goOnWithout(ctx, call, params)
			},
		},
		{
			Name:    DaemonMethodStorageApproveSecond,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageApproveSecondParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return self.approveSecond(ctx, call, params)
			},
		},
		{
			Name:    DaemonMethodStoragePauseSession,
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
				migration, err := call.Sidecar.StorageMoves().PauseSession(ctx, migrationId, daemonStorageOrigin(call))
				return self.moveReply(call.Sidecar, migration, err)
			},
		},
		{
			Name:    DaemonMethodStorageAnswerRemoved,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageAnswerRemovedParams{}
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
				migration, err := call.Sidecar.StorageMoves().AnswerRemovedDevice(ctx, migrationId, params.Remove, daemonStorageOrigin(call), daemonStorageMoveCheck(ctx, call))
				return self.moveReply(call.Sidecar, migration, err)
			},
		},
	}...)
}

// storage.look_for_team.
func (self *daemonStorageJobs) lookForTeam(ctx context.Context, running *Sidecar) (*DaemonStorageLookForTeamReply, error) {
	if _, err := storageJobEngine(running); err != nil {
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
		Blocked: look.Blocked, BlockedName: look.BlockedName, NeedByteCount: look.NeedByteCount, NeedsSecond: look.NeedsSecond,
	}
	if look.Blocked == "" || 0 < look.ByteCount {
		reply.Migration = self.offerOf(running, look)
	}
	return reply, nil
}

// What would move as the migration that it becomes with the person's yes.
func (self *daemonStorageJobs) offerOf(running *Sidecar, look *StorageTeamLook) *DaemonStorageMigration {
	wire := newDaemonStorageMigration(&StorageMigrationJobState{Migration: &SidecarMigration{
		MigrationId: look.MigrationId, Reason: SidecarMigrationUpgrade, State: SidecarMigrationPending, Source: look.Source,
		Destinations: []StorageStoreRef{{Mode: StorageModeHosted}}, Repos: StorageMovingRepos(look.Repos),
		ByteCount: look.ByteCount, RoomByteCount: -1, Estimate: look.Estimate, Whole: true,
	}}, daemonStorageDriver(running))
	wire.LogStep, wire.RepoCount = StorageMoveOffer, len(wire.Repos)
	wire.IncludedByteCount, wire.MonthNanoUsd = look.IncludedByteCount, look.MonthNanoUsd
	wire.InApp, wire.Devices, wire.Stays = self.inApp, look.Devices(), look.Stays
	wire.JoinsAdmins = look.JoinsAdmins()
	return wire
}

// storage.go_on_without: the answer is the move as our servers said it last, and what they say next comes as an event.
func (self *daemonStorageJobs) goOnWithout(ctx context.Context, call *DaemonCall, params *DaemonStorageGoOnWithoutParams) (*DaemonStorageMigrateReply, error) {
	running := call.Sidecar
	if _, err := storageJobEngine(running); err != nil {
		return nil, err
	}
	migrationId, err := ParseId(params.Migration)
	if err != nil {
		return nil, errDaemonStorageParams
	}
	moves := running.StorageMoves()
	device := "another device of yours"
	for _, move := range moves.Elsewhere().Moves {
		if move.MigrationId == migrationId && mailSecretLine(move.DeviceName) != "" {
			device = move.DeviceName
		}
	}
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockStorageMoveWithout, Device: device}
	leave := running.storageLeaveOf(params.Leave)
	if len(leave.repoIds) != 0 {
		// the prompt counts all that this call may give up, whatever sent it, and no more than that is passed on
		prompt.Purpose = PersonUnlockStorageMoveLeave
		prompt.setFolders(leave.trashNames, len(leave.repoIds)-len(leave.trashNames))
	}
	if err := call.askPerson(ctx, prompt); err != nil {
		return self.moveReply(running, nil, err)
	}
	if err := moves.GoOnWithout(ctx, migrationId, daemonStorageOrigin(call), daemonStorageMoveCheck(ctx, call), leave.repoIds...); err != nil {
		reply, replyErr := self.moveReply(running, nil, err)
		var holders *StorageMoveHoldersError
		if replyErr == nil && errors.As(err, &holders) {
			for _, device := range holders.Devices {
				reply.TurnOn = append(reply.TurnOn, &DaemonStorageTurnOn{SidecarId: device.SidecarId, Name: device.DeviceName, Phone: device.Phone, HeardAtMs: device.HeardAtMs})
			}
		}
		var left *StorageMoveLeftError
		if replyErr == nil && errors.As(err, &left) {
			for _, repoId := range left.RepoIds {
				reply.Left = append(reply.Left, &DaemonStorageLeft{RepoId: repoId})
			}
			for _, repoId := range left.KeylessIds {
				reply.Left = append(reply.Left, &DaemonStorageLeft{RepoId: repoId, Keyless: true})
			}
		}
		return reply, replyErr
	}
	return &DaemonStorageMigrateReply{Migration: daemonStorageMoveElsewhere(ctx, running)}, nil
}

// storage.approve_second.
func (self *daemonStorageJobs) approveSecond(ctx context.Context, call *DaemonCall, params *DaemonStorageApproveSecondParams) (*DaemonStorageMigrateReply, error) {
	if _, err := storageJobEngine(call.Sidecar); err != nil {
		return nil, err
	}
	migrationId, err := ParseId(params.Migration)
	if err != nil {
		return nil, errDaemonStorageParams
	}
	moves, names := call.Sidecar.StorageMoves(), StorageSecondNames{ReaderNames: params.ReaderNames, DepositingNames: params.DepositingNames}
	if moves.AsksWith(migrationId, names) {
		if err := call.askPerson(ctx, &PersonUnlockPrompt{Purpose: PersonUnlockStorageMove, Network: call.promptNetwork()}); err != nil {
			return self.moveReply(call.Sidecar, nil, err)
		}
	}
	migration, err := moves.ApproveSecond(ctx, migrationId, names, daemonStorageOrigin(call), daemonStorageMoveCheck(ctx, call))
	return self.moveReply(call.Sidecar, migration, err)
}

// The person's presence key where this computer's own authenticator holds it, nil for none.
func daemonStorageMoveCheck(ctx context.Context, call *DaemonCall) SidecarPresenceCheck {
	if call.daemon == nil {
		return nil
	}
	provider := call.daemon.PresenceProvider()
	if provider == nil {
		return nil
	}
	return newPresencePromptWithin(ctx, call.Sidecar, provider)
}

// storage.migrate of a move to a Team's storage: the yes to what was looked at, or going on with a paused or failed one.
// Only the hosted store may be named.
func (self *daemonStorageJobs) migrateMove(ctx context.Context, call *DaemonCall, params *DaemonStorageMigrateParams) (reply *DaemonStorageMigrateReply, held bool, err error) {
	if params.Migration == "" || params.Clash != "" || params.Choice != "" {
		return nil, false, nil
	}
	if _, err := storageJobEngine(call.Sidecar); err != nil {
		return nil, false, err
	}
	migrationId, err := ParseId(params.Migration)
	if err != nil {
		return nil, false, errDaemonStorageParams
	}
	if moves := call.Sidecar.StorageMoves(); moves.HoldsHome(migrationId) {
		reply, err := self.homeOn(ctx, call, moves, migrationId, params.Destination, params.EndsMs)
		return reply, true, err
	}
	moves := call.Sidecar.StorageMoves()
	if !moves.Holds(migrationId) {
		return nil, false, nil
	}
	if params.Destination != "" && params.Destination != DaemonStorageDestinationHosted {
		return nil, true, errDaemonStorageParams
	}
	reply, err = self.moveOn(ctx, call, moves, migrationId)
	return reply, true, err
}

// Goes on with a move that has begun, or begins the one that the person was shown, once they have unlocked.
func (self *daemonStorageJobs) moveOn(ctx context.Context, call *DaemonCall, moves *StorageMoves, migrationId Id) (*DaemonStorageMigrateReply, error) {
	origin := daemonStorageOrigin(call)
	migration, err := moves.Resume(migrationId, origin)
	if !errors.Is(err, ErrStorageMigrationUnknown) {
		return self.moveReply(call.Sidecar, migration, err)
	}
	err = call.askPerson(ctx, &PersonUnlockPrompt{Purpose: PersonUnlockStorageMove, Network: call.promptNetwork()})
	if refusal := (*PersonUnlockRefusal)(nil); errors.As(err, &refusal) && refusal.Reason.Unavailable() && !moves.LetsIn(migrationId) {
		call.Sidecar.log.Infof("[storage]a move begins without an unlock, which this computer can't ask for: %s", refusal.Reason)
		err = nil
	}
	if err == nil {
		// what the person was shown is what they said yes to: a look that changed meanwhile has another id
		migration, err = moves.Start(ctx, migrationId, origin, daemonStorageMoveCheck(ctx, call))
	}
	return self.moveReply(call.Sidecar, migration, err)
}

// An act's reply, the runner's own knowledge with it.
func (self *daemonStorageJobs) moveReply(running *Sidecar, migration *SidecarMigration, err error) (*DaemonStorageMigrateReply, error) {
	state, err := self.answer(running, migration, err)
	reply, err := daemonStorageMigrateReply(running, state, err)
	if err == nil && reply.Migration != nil {
		self.showMove(running, reply.Migration)
	}
	return reply, err
}

// Fills what the runner knows of a move to a Team's storage, and says whether wire is one; every other migration stays
// as it is.
func (self *daemonStorageJobs) showMove(running *Sidecar, wire *DaemonStorageMigration) bool {
	moves := running.StorageMoves()
	if wire.Reason != string(SidecarMigrationUpgrade) || !moves.Holds(wire.MigrationId) {
		return false
	}
	view := moves.View(wire.MigrationId)
	wire.WaitsFor, wire.WaitsForName = string(view.WaitsFor), view.WaitsForName
	wire.WaitsForCount, wire.ClosedName = view.WaitsForCount, view.ClosedName
	// the run stands for as long as something is left to clean here, which may be days after the move has ended for its person
	wire.NeedNanoUsd, wire.Running = view.NeedNanoUsd, view.Active && wire.State != string(SidecarMigrationDone)
	wire.LogStep, wire.Plan = view.LogStep(StorageMoveStage(wire.Stage)), moves.Plan()
	wire.InApp = self.inApp
	if engine := running.StorageMigrations(); engine != nil {
		if migration, err := engine.Get(wire.MigrationId); err == nil {
			wire.Stays = running.StorageStays(migration)
		}
	}
	return true
}

// The network's move where this device has no part in it, nil for none.
func daemonStorageMoveElsewhere(ctx context.Context, running *Sidecar) *DaemonStorageMigration {
	moves := running.StorageMoves()
	move := moves.ElsewhereShown()
	if move == nil {
		return nil
	}
	served := moves.Elsewhere()
	state, logStep, waitsFor := move.Shown(running.clock.Now(), served.Files)
	clientId := move.ClientId
	return &DaemonStorageMigration{
		MigrationId: move.MigrationId, Reason: string(SidecarMigrationUpgrade), State: string(state),
		Source:      DaemonStorageStore{Mode: string(StorageModeNetwork), Name: move.DeviceName},
		Choices:     []DaemonStorageStore{},
		Destination: &DaemonStorageStore{Mode: string(StorageModeHosted)},
		Repos:       []*DaemonStorageMigrationRepo{},
		ByteCount:   move.ByteCount, RoomByteCount: -1,
		FinishedRepoCount: int(move.MovedRepoCount), FinishedByteCount: move.MovedByteCount,
		Holder: &clientId, HolderPhone: move.Phone,
		LogStep: logStep, WaitsFor: string(waitsFor), RepoCount: int(move.RepoCount),
		HeardAtMs: move.HeardAtMs, Lost: move.Lost, LostChanges: move.LostChanges, SignOut: moves.LostSignOut(ctx, move), Plan: moves.Plan(),
		NeedNanoUsd: served.NeedNanoUsd, Devices: moves.Devices(ctx, nil),
	}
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
