//go:build !ios_extension && !sidecar_http

// What our servers know of a network's moves to its hosted storage and back home (owner decision 1322): the device that does the
// moving says how far it is, because nobody can ask a phone whose app is closed, and every other device and ur.io read
// it from our servers. Counts and sizes alone, no repo's name and no repo's id. A device says nothing before the person
// agreed to the move.
//
//	POST /network/storage/move   the moving device's report, at its start, as it moves, at a pause and at its end
//	GET  /network/storage/move   the network's moves, where its log is, and whether its files may be sent

package sidecar

import (
	"context"
	"slices"
	"time"
)

// Where the network's log is (StorageServedMoves.Log).
const (
	StorageServedLogDevices = "devices"
	StorageServedLogHosted  = "hosted"
)

// Whether the network's files may be sent to our servers (StorageServedMoves.Files).
const (
	// The plan that keeps them isn't paid.
	StorageServedFilesUnpaid = "unpaid"
	// The network's credit doesn't cover them.
	StorageServedFilesCredit = "credit"
	StorageServedFilesGo     = "go"
)

// A device's report of its move.
type StorageMoveReport struct {
	MigrationId Id `json:"migration_id"`
	// account, unpaid, moving, paused, failed or done.
	State    string          `json:"state"`
	WaitsFor StorageMoveWait `json:"waits_for"`
	// From our servers to the device, else from the device to them.
	Home           bool  `json:"home,omitempty"`
	RepoCount      int64 `json:"repo_count"`
	MovedRepoCount int64 `json:"moved_repo_count"`
	ByteCount      int64 `json:"byte_count"`
	MovedByteCount int64 `json:"moved_byte_count"`
}

// One move as our servers answer it: the last report, and whose it is.
type StorageServedMove struct {
	StorageMoveReport
	// The device that does the moving. SidecarId is the zero id where our servers don't say it. DeviceName is the account's
	// name for it, which has none for a computer that an auth key let in, or the network's own where a device reads it
	// (StorageServedMoves.named).
	SidecarId  Id     `json:"sidecar_id"`
	ClientId   Id     `json:"client_id"`
	DeviceName string `json:"device_name,omitempty"`
	Phone      bool   `json:"phone,omitempty"`
	// When it was last heard, in unix milliseconds.
	HeardAtMs int64 `json:"heard_at"`
	// It hasn't been heard for so long that the person may go on without it, and whether the network's log lacks what
	// it changed since.
	Lost        bool `json:"lost,omitempty"`
	LostChanges bool `json:"lost_changes,omitempty"`
}

// The move as every screen but the moving device's shows it: its state and step as a migration's, and what it waits
// for as somebody else can help with it. A device that isn't heard from, or has no connection to move over, is away.
// files is what the same answer says of the network's files.
func (self *StorageServedMove) Shown(now time.Time, files string) (state SidecarMigrationState, logStep string, waitsFor StorageMoveWait) {
	switch self.State {
	case string(SidecarMigrationPaused), string(SidecarMigrationFailed), string(SidecarMigrationDone):
		return SidecarMigrationState(self.State), "", StorageMoveWaitNone
	case StorageMoveUnpaid:
		if files == StorageServedFilesUnpaid || files == "" {
			// nothing waits for the device there
			return SidecarMigrationRunning, StorageMoveUnpaid, StorageMoveWaitNone
		}
		// paid since, which the device learns once it is up
	case StorageMoveAccount:
		logStep = StorageMoveAccount
	}
	waitsFor = self.WaitsFor
	switch {
	case waitsFor == StorageMoveWaitConnection, waitsFor == StorageMoveWaitUnmetered,
		storageMoveAwayInterval < now.Sub(time.UnixMilli(self.HeardAtMs)):
		waitsFor = StorageMoveWaitDevice
	}
	return SidecarMigrationRunning, logStep, waitsFor
}

// One device's part of a network's move (owner decision 1339): each device that holds a storage brings it in itself, and
// the person agrees once.
type StorageMoveDevice struct {
	// The zero id for this device.
	ClientId Id     `json:"client_id"`
	Name     string `json:"name,omitempty"`
	This     bool   `json:"this,omitempty"`
	Phone    bool   `json:"phone,omitempty"`
	// A StorageMoveDevice state.
	State    string          `json:"state"`
	WaitsFor StorageMoveWait `json:"waits_for,omitempty"`
	// What it holds, 0 for not known, and what of it has moved.
	ByteCount      int64 `json:"byte_count,omitempty"`
	MovedByteCount int64 `json:"moved_byte_count,omitempty"`
	// When our servers last heard of its part, in unix milliseconds.
	HeardAtMs int64 `json:"heard_at,omitempty"`
	// An offer alone: this paired device gets full access with the yes, and when it was paired.
	LetIn        bool  `json:"let_in,omitempty"`
	PairedMillis int64 `json:"paired_ms,omitempty"`
}

// Where a device's part is (StorageMoveDevice.State).
const (
	// It holds no storage of its own.
	StorageMoveDeviceNone = "none"
	// Its part hasn't begun, or waits for the payment.
	StorageMoveDeviceWaiting = "waiting"
	StorageMoveDeviceMoving  = "moving"
	StorageMoveDevicePaused  = "paused"
	StorageMoveDeviceFailed  = "failed"
	StorageMoveDeviceMoved   = "moved"
)

// A migration's state and stage as its device's part.
func storageMoveDeviceStateOf(state SidecarMigrationState, stage StorageMoveStage) string {
	switch {
	case state == SidecarMigrationDone, stage == StorageMoveStageCleaning:
		return StorageMoveDeviceMoved
	case state == SidecarMigrationFailed:
		return StorageMoveDeviceFailed
	case state == SidecarMigrationPaused:
		return StorageMoveDevicePaused
	case stage == StorageMoveStagePay, stage == StorageMoveStageWait, stage == StorageMoveStageAsk:
		return StorageMoveDeviceWaiting
	}
	return StorageMoveDeviceMoving
}

// One of the network's devices and when our servers last heard from it, in unix milliseconds: now where it's connected.
type StorageServedDevice struct {
	SidecarId  Id     `json:"sidecar_id"`
	ClientId   Id     `json:"client_id"`
	DeviceName string `json:"device_name,omitempty"`
	Phone      bool   `json:"phone,omitempty"`
	Browser    bool   `json:"browser,omitempty"`
	HeardAtMs  int64  `json:"heard_at"`
}

// GET /network/storage/move's body.
type StorageServedMoves struct {
	Moves []*StorageServedMove `json:"moves"`
	// Our servers' clock and when they last heard from each device, for an Owner's device alone, and only while a device's
	// storage has still to come or where they were asked (StorageMovesWithDevices). 0 and none where they don't say it.
	NowMs int64                  `json:"now,omitempty"`
	Heard []*StorageServedDevice `json:"devices,omitempty"`
	// A StorageServedLog.
	Log string `json:"log"`
	// Where the log is on a device: which, where our servers know it, as they do for a network of two devices.
	LogClientId   *Id    `json:"log_client_id,omitempty"`
	LogDeviceName string `json:"log_device_name,omitempty"`
	LogPhone      bool   `json:"log_phone,omitempty"`
	// A StorageServedFiles, and the credit that is missing.
	Files       string `json:"files"`
	NeedNanoUsd int64  `json:"need_nano_usd,omitempty"`
	// What the plan includes without credit (owner decision 1341), and what a decimal GB above it costs a month out of the
	// credit, 0 for nothing.
	IncludedByteCount int64 `json:"included_byte_count,omitempty"`
	MonthNanoUsdPerGb int64 `json:"month_nano_usd_per_gb,omitempty"`
}

// The answer with each device under the name that the network gives it, which nameOf answers, "" for none. The account's
// stays where the network has none: our servers can't read the names of a network's config.
func (self *StorageServedMoves) named(nameOf func(sidecarId Id) string) *StorageServedMoves {
	named := *self
	named.Moves, named.Heard = slices.Clone(self.Moves), slices.Clone(self.Heard)
	for i, move := range named.Moves {
		if move == nil {
			continue
		}
		if name := nameOf(move.SidecarId); name != "" && name != move.DeviceName {
			renamed := *move
			renamed.DeviceName, named.Moves[i] = name, &renamed
		}
	}
	for i, device := range named.Heard {
		if device == nil {
			continue
		}
		if name := nameOf(device.SidecarId); name != "" && name != device.DeviceName {
			renamed := *device
			renamed.DeviceName, named.Heard[i] = name, &renamed
		}
	}
	return &named
}

// The part that a page shows on a device that has none in the move: the one that asks for something first, then one that
// goes on, then the last that ended; nil for none.
func (self *StorageServedMoves) Shown() *StorageServedMove {
	rank := func(move *StorageServedMove) int {
		switch {
		case move.Lost:
			return 0
		case move.State == string(SidecarMigrationDone):
			return 3
		case move.State == string(SidecarMigrationFailed), move.State == string(SidecarMigrationPaused):
			return 1
		}
		return 2
	}
	var shown *StorageServedMove
	for _, move := range self.Moves {
		if move != nil && (shown == nil || rank(move) < rank(shown) ||
			move.State == string(SidecarMigrationDone) && rank(move) == rank(shown) && shown.HeardAtMs < move.HeardAtMs) {
			shown = move
		}
	}
	return shown
}

// The devices whose part has begun.
func (self *StorageServedMoves) Devices(now time.Time) []*StorageMoveDevice {
	devices := []*StorageMoveDevice{}
	for _, move := range self.Moves {
		if move == nil {
			continue
		}
		state, logStep, waitsFor := move.Shown(now, self.Files)
		stage := StorageMoveStageFiles
		if logStep == StorageMoveUnpaid {
			stage = StorageMoveStagePay
		}
		devices = append(devices, &StorageMoveDevice{
			ClientId: move.ClientId, Name: move.DeviceName, Phone: move.Phone,
			State: storageMoveDeviceStateOf(state, stage), WaitsFor: waitsFor,
			ByteCount: move.ByteCount, MovedByteCount: move.MovedByteCount, HeardAtMs: move.HeardAtMs,
		})
	}
	return devices
}

// Our servers' route of a network's moves.
const storageServedMovePath = "/network/storage/move"

// The network's moves as our servers have them.
func (self *SidecarApi) StorageMoves(ctx context.Context) (*StorageServedMoves, error) {
	return self.storageMoves(ctx, "")
}

// StorageMoves with when each device was last heard, for a device of the account holder's.
func (self *SidecarApi) StorageMovesWithDevices(ctx context.Context) (*StorageServedMoves, error) {
	return self.storageMoves(ctx, "?devices=all")
}

// What our servers know of the network's moves, by query.
func (self *SidecarApi) storageMoves(ctx context.Context, query string) (*StorageServedMoves, error) {
	reply := &StorageServedMoves{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     "GET " + storageServedMovePath,
		operation: "storage_moves",
		method:    "GET",
		url:       self.settings.ApiUrl + storageServedMovePath + query,
		bearer:    true,
	}, nil, reply)
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// Says how far this device's move is.
func (self *SidecarApi) ReportStorageMove(ctx context.Context, report *StorageMoveReport) error {
	return self.sendJson(ctx, &sidecarApiRequest{
		route:     "POST " + storageServedMovePath,
		operation: "storage_move_report",
		method:    "POST",
		url:       self.settings.ApiUrl + storageServedMovePath,
		bearer:    true,
	}, report, nil)
}

// What byteCount costs a month at a price of a decimal GB, 0 for nothing.
func StorageMonthNanoUsd(byteCount int64, nanoUsdPerGb int64) int64 {
	if byteCount <= 0 || nanoUsdPerGb <= 0 {
		return 0
	}
	return int64(float64(byteCount) / 1e9 * float64(nanoUsdPerGb))
}
