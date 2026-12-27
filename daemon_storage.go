//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's storage methods (§5.8's storage.*; D-CORE-22; owner decision 816), what `ur storage` sends and what a
// remote-mode app's Storage() reaches:
//
//	storage.status  plain: §5.4's SidecarStorageState as JSON, the holder's disk figures included, and owner_device:
//	                this device is an Owner's (Sidecar.StorageOwnerDevice), which a remote app's migration bar reads for
//	                its Owner lines (QD-1877)
//	storage.cache   plain, at once, since a cache only evicts clean content: {cache: bytes|none|default, byte_count},
//	                kept in storage.state over Storage.CacheByteCount
//	storage.keep    plain, at once: {repo_id, keep: on|off}, whether this device's cache keeps a repo offline
//	                (Sidecar.SetStorageKeepOffline), and with no keep, whether it does: the reply's kept_offline
//	storage.cap     Confirm: {cap: bytes|none, byte_count}, kept in storage.state over Storage.CapByteCount and set on
//	                the store this device holds at once. A cap refuses the network's writes, so it runs only from a
//	                control call the person confirmed on /dev/tty or in an app's UI, never from hook or mcp mode
//	                (D-CORE-13), and only on the store's holder: elsewhere STORAGE_NOT_DRIVER, and on a hosted
//	                network STORAGE_REFUSED
//	storage.format2 Confirm: {format2: on|off, purge, drop}, storage format 2 in the store this device holds and the
//	                deletions it runs, kept in storage.state and in force at once (storage_format2.go). The person who
//	                holds the store is its operator, so it runs and refuses as storage.cap does
//
// The storage refusals are answers, not rpc errors: a reply carries {refusal: {code, message}} and nothing else, with
// section 3's STORAGE_ codes. A params error, a locked sidecar and a storage.state that reads Failed are the rpc's.
// storage.migrations, export, import, migrate, pause, resume, pair and unpair are storage-daemon-migrate's and the
// pairing tracks'. The acts themselves, their codes and their refusals are storage_acts.go's, which a phone's sidecar
// links too, and so is the act an app's backup switch runs (SetStorageBackup), which has no daemon method: only a
// phone holds that switch.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"
)

// The methods.
const (
	DaemonMethodStorageStatus = "storage.status"
	DaemonMethodStorageCache  = "storage.cache"
	DaemonMethodStorageKeep   = "storage.keep"
	DaemonMethodStorageCap    = "storage.cap"

	DaemonMethodStorageFormat2 = "storage.format2"
)

// What storage.format2's format2 says.
const (
	DaemonStorageFormat2On  = "on"
	DaemonStorageFormat2Off = "off"
)

// What storage.keep's keep says.
const (
	DaemonStorageKeepOn  = "on"
	DaemonStorageKeepOff = "off"
)

// A storage refusal as a reply carries it.
type DaemonStorageRefusal struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// §5.4's SidecarStorageState as the methods and events carry it, its times in unix milliseconds.
type DaemonStorageState struct {
	Mode           string `json:"mode"`
	Holder         string `json:"holder,omitempty"`
	HolderId       *Id    `json:"holder_id,omitempty"`
	HolderThis     bool   `json:"holder_this,omitempty"`
	HolderEnclave  bool   `json:"holder_enclave,omitempty"`
	HolderProvider string `json:"holder_provider,omitempty"`
	HolderEndMs    int64  `json:"holder_end_ms,omitempty"`
	HolderCloud    string `json:"holder_cloud,omitempty"`
	HolderAccount  string `json:"holder_account,omitempty"`
	GraceKind      string `json:"grace_kind,omitempty"`
	GraceReason    string `json:"grace_reason,omitempty"`
	GraceEndMs     int64  `json:"grace_end_ms,omitempty"`
	GraceWarningMs int64  `json:"grace_warning_ms,omitempty"`
	Clearable      bool   `json:"clearable,omitempty"`
	Backup         bool   `json:"backup,omitempty"`
	BackupRecovery bool   `json:"backup_recovery,omitempty"`
	StoreBytes     int64  `json:"store_bytes,omitempty"`
	CapBytes       int64  `json:"cap_bytes,omitempty"`
	DiskBytes      int64  `json:"disk_bytes,omitempty"`
	FreeBytes      int64  `json:"free_bytes,omitempty"`
	Full           bool   `json:"full,omitempty"`
	Format2        bool   `json:"format2,omitempty"`
	Format2Purge   bool   `json:"format2_purge,omitempty"`
	Format2Drop    bool   `json:"format2_drop,omitempty"`
	CacheBytes     int64  `json:"cache_bytes,omitempty"`
	CacheCapBytes  int64  `json:"cache_cap_bytes,omitempty"`
	Queued         int    `json:"queued,omitempty"`
	Left           int    `json:"left,omitempty"`
	// queued changes that ended refused, and the newest of them (SidecarStorageState.Refused)
	Refused     int    `json:"refused,omitempty"`
	RefusedRepo string `json:"refused_repo,omitempty"`
	RefusedPath string `json:"refused_path,omitempty"`
	RefusedCode string `json:"refused_code,omitempty"`
	MovingRepo  string `json:"moving_repo,omitempty"`
	MovingWait  string `json:"moving_wait,omitempty"`
	// an import's loss: when its export was taken, and what later versions this device keeps aside and what it no longer
	// holds (SidecarStorageState.ImportExport)
	ImportExportMs  int64  `json:"import_export_ms,omitempty"`
	ImportKept      int    `json:"import_kept,omitempty"`
	ImportUnkept    int    `json:"import_unkept,omitempty"`
	NotOpen         string `json:"not_open,omitempty"`
	HolderReachable bool   `json:"holder_reachable,omitempty"`
	// nobody asked the holder since this device started (SidecarStorageState.HolderUnasked)
	HolderUnasked  bool   `json:"holder_unasked,omitempty"`
	MigrationBytes int64  `json:"migration_bytes,omitempty"`
	Migrations     int    `json:"migrations,omitempty"`
	Migration      string `json:"migration,omitempty"`
	Paired         int    `json:"paired,omitempty"`
	PairingPending bool   `json:"pairing_pending,omitempty"`
	Restored       string `json:"restored,omitempty"`
	RestoredMs     int64  `json:"restored_export_ms,omitempty"`
	JoinStage      string `json:"join_stage,omitempty"`
	JoinHolder     string `json:"join_holder,omitempty"`
	JoinHolderKind string `json:"join_holder_kind,omitempty"`
	JoinOpens      bool   `json:"join_opens,omitempty"`
	JoinStays      bool   `json:"join_stays,omitempty"`
	CopiesOffered  bool   `json:"copies_offered,omitempty"`
	Copies         int    `json:"copies,omitempty"`
}

// A time in unix milliseconds, 0 for none.
func daemonStorageMs(at time.Time) int64 {
	if at.IsZero() {
		return 0
	}
	return at.UnixMilli()
}

// state as the methods and events carry it; nil for nil.
func NewDaemonStorageState(state *SidecarStorageState) *DaemonStorageState {
	if state == nil {
		return nil
	}
	wire := &DaemonStorageState{
		Mode:            state.Mode,
		Holder:          state.Holder,
		HolderThis:      state.HolderThis,
		HolderEnclave:   state.HolderEnclave,
		HolderProvider:  state.HolderProvider,
		HolderEndMs:     daemonStorageMs(state.HolderEnd),
		HolderCloud:     state.HolderCloud,
		HolderAccount:   state.HolderAccount,
		GraceKind:       state.GraceKind,
		GraceReason:     state.GraceReason,
		GraceEndMs:      daemonStorageMs(state.GraceEnd),
		GraceWarningMs:  daemonStorageMs(state.GraceWarning),
		Clearable:       state.Clearable,
		Backup:          state.Backup,
		BackupRecovery:  state.BackupRecovery,
		StoreBytes:      state.StoreBytes,
		CapBytes:        state.CapBytes,
		DiskBytes:       state.DiskBytes,
		FreeBytes:       state.FreeBytes,
		Full:            state.Full,
		Format2:         state.Format2,
		Format2Purge:    state.Format2Purge,
		Format2Drop:     state.Format2Drop,
		CacheBytes:      state.CacheBytes,
		CacheCapBytes:   state.CacheCapBytes,
		Queued:          state.Queued,
		Left:            state.Left,
		Refused:         state.Refused,
		RefusedRepo:     state.RefusedRepo,
		RefusedPath:     state.RefusedPath,
		RefusedCode:     state.RefusedCode,
		ImportExportMs:  daemonStorageMs(state.ImportExport),
		ImportKept:      state.ImportKept,
		ImportUnkept:    state.ImportUnkept,
		MovingRepo:      state.MovingRepo,
		MovingWait:      state.MovingWait,
		NotOpen:         state.NotOpen,
		HolderReachable: state.HolderReachable,
		HolderUnasked:   state.HolderUnasked,
		MigrationBytes:  state.MigrationBytes,
		Migrations:      state.Migrations,
		Migration:       state.Migration,
		Paired:          state.Paired,
		PairingPending:  state.PairingPending,
		Restored:        state.Restored,
		RestoredMs:      daemonStorageMs(state.RestoredExport),
		JoinStage:       string(state.JoinStage),
		JoinHolder:      state.JoinHolder,
		JoinHolderKind:  state.JoinHolderKind,
		JoinOpens:       state.JoinOpens,
		JoinStays:       state.JoinStays,
		CopiesOffered:   state.CopiesOffered,
		Copies:          state.Copies,
	}
	if state.HolderId != nil {
		holderId := *state.HolderId
		wire.HolderId = &holderId
	}
	return wire
}

// storage.status's params.
type DaemonStorageStatusParams struct {
	Network string `json:"network,omitempty"`
}

// storage.cache's params.
type DaemonStorageCacheParams struct {
	Network string `json:"network,omitempty"`
	// bytes, none or default.
	Cache string `json:"cache"`
	// bytes: the cap, positive.
	ByteCount int64 `json:"byte_count,omitempty"`
}

// storage.keep's params.
type DaemonStorageKeepParams struct {
	Network string `json:"network,omitempty"`
	RepoId  Id     `json:"repo_id"`
	// on or off, or "" to ask alone.
	Keep string `json:"keep,omitempty"`
}

// storage.cap's params.
type DaemonStorageCapParams struct {
	Network string `json:"network,omitempty"`
	// bytes or none.
	Cap string `json:"cap"`
	// bytes: the cap, positive.
	ByteCount int64 `json:"byte_count,omitempty"`
}

// storage.format2's params: the whole choice, so a deletion it does not name goes back to observing.
type DaemonStorageFormat2Params struct {
	Network string `json:"network,omitempty"`
	// on or off.
	Format2 string `json:"format2"`
	// on alone: delete a versionless path's replaced content, and dropped history.
	Purge bool `json:"purge,omitempty"`
	Drop  bool `json:"drop,omitempty"`
}

// Each storage method's reply: the state after the call, or a refusal.
type DaemonStorageReply struct {
	Storage *DaemonStorageState   `json:"storage,omitempty"`
	Refusal *DaemonStorageRefusal `json:"refusal,omitempty"`
	// storage.status alone: this device is an Owner's (Sidecar.StorageOwnerDevice; QD-1877). It grants nothing.
	OwnerDevice bool `json:"owner_device,omitempty"`
	// storage.keep alone: this device keeps the repo offline.
	KeptOffline bool `json:"kept_offline,omitempty"`
}

// Params that are not a storage method's, as a choice the acts do not take is (storage_acts.go). The text names nothing
// they held.
var errDaemonStorageParams = ErrStorageChoice

// A call's params into params, refusing a field it does not know; none is an empty object.
func decodeDaemonStorageParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(params); err != nil {
		return errDaemonStorageParams
	}
	return nil
}

// A reply for err: a refusal as its answer, nil for any other error, which is the rpc's.
func daemonStorageRefusal(err error) *DaemonStorageReply {
	var refusal *StorageRefusalError
	if errors.As(err, &refusal) {
		return &DaemonStorageReply{Refusal: &DaemonStorageRefusal{Code: refusal.Code, Message: refusal.Message}}
	}
	return nil
}

// The daemon's storage methods; the daemon's composition registers them with RegisterMethod.
func DaemonStorageMethods(daemon *Daemon) []*DaemonMethod {
	status := func(running *Sidecar) (any, error) {
		return &DaemonStorageReply{Storage: NewDaemonStorageState(running.StorageStatus())}, nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodStorageStatus,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonStorageParams(call, &DaemonStorageStatusParams{}); err != nil {
					return nil, err
				}
				return &DaemonStorageReply{
					Storage: NewDaemonStorageState(call.Sidecar.StorageStatus()), OwnerDevice: call.Sidecar.StorageOwnerDevice(),
				}, nil
			},
		},
		{
			Name:    DaemonMethodStorageCache,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageCacheParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if err := call.Sidecar.SetStorageCache(params.Cache, params.ByteCount); err != nil {
					if reply := daemonStorageRefusal(err); reply != nil {
						return reply, nil
					}
					return nil, err
				}
				return status(call.Sidecar)
			},
		},
		{
			Name:    DaemonMethodStorageKeep,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageKeepParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if params.RepoId == (Id{}) {
					return nil, errDaemonStorageParams
				}
				var err error
				switch params.Keep {
				case DaemonStorageKeepOn, DaemonStorageKeepOff:
					err = call.Sidecar.SetStorageKeepOffline(params.RepoId, params.Keep == DaemonStorageKeepOn)
				case "":
				default:
					return nil, errDaemonStorageParams
				}
				kept := false
				if err == nil {
					kept, err = call.Sidecar.StorageKeepsOffline(params.RepoId)
				}
				if err != nil {
					if reply := daemonStorageRefusal(err); reply != nil {
						return reply, nil
					}
					return nil, err
				}
				return &DaemonStorageReply{Storage: NewDaemonStorageState(call.Sidecar.StorageStatus()), KeptOffline: kept}, nil
			},
		},
		{
			Name:    DaemonMethodStorageCap,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageCapParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				// Confirm let only a confirmed control call here; the origin says so to the act, which checks it again
				origin := SidecarActUnconfirmed
				if call.Confirmed {
					origin = SidecarActConfirmed
				}
				if err := call.Sidecar.SetStorageCap(params.Cap, params.ByteCount, origin); err != nil {
					if reply := daemonStorageRefusal(err); reply != nil {
						return reply, nil
					}
					return nil, err
				}
				return status(call.Sidecar)
			},
		},
		{
			Name:    DaemonMethodStorageFormat2,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageFormat2Params{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if params.Format2 != DaemonStorageFormat2On && params.Format2 != DaemonStorageFormat2Off {
					return nil, errDaemonStorageParams
				}
				// as storage.cap: Confirm let only a confirmed control call here, and the act checks the origin again
				origin := SidecarActUnconfirmed
				if call.Confirmed {
					origin = SidecarActConfirmed
				}
				format2 := StorageFormat2{On: params.Format2 == DaemonStorageFormat2On, Purge: params.Purge, Drop: params.Drop}
				if err := call.Sidecar.SetStorageFormat2(ctx, format2, origin); err != nil {
					if reply := daemonStorageRefusal(err); reply != nil {
						return reply, nil
					}
					return nil, err
				}
				return status(call.Sidecar)
			},
		},
	}
}
