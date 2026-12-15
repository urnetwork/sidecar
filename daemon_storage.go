//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's storage methods (§5.8's storage.*; D-CORE-22; owner decision 816), what `ur storage` sends and what a
// remote-mode app's Storage() reaches:
//
//	storage.status  plain: §5.4's SidecarStorageState as JSON, the holder's disk figures included
//	storage.cache   plain, at once, since a cache only evicts clean content: {cache: bytes|none|default, byte_count},
//	                kept in storage.state over Storage.CacheByteCount
//	storage.cap     Confirm: {cap: bytes|none, byte_count}, kept in storage.state over Storage.CapByteCount and set on
//	                the store this device holds at once. A cap refuses the network's writes, so it runs only from a
//	                control call the person confirmed on /dev/tty or in an app's UI, never from hook or mcp mode
//	                (D-CORE-13), and only on the store's holder: elsewhere STORAGE_NOT_DRIVER, and on a hosted
//	                network STORAGE_REFUSED
//
// The storage refusals are answers, not rpc errors: a reply carries {refusal: {code, message}} and nothing else, with
// section 3's STORAGE_ codes. A params error, a locked sidecar and a storage.state that reads Failed are the rpc's.
// storage.migrations, export, import, migrate, pause, resume, pair and unpair are storage-daemon-migrate's and the
// pairing tracks'.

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
	DaemonMethodStorageCap    = "storage.cap"
)

// The storage refusal codes (STORAGE-814.md section 3).
const (
	StorageRefusalRefused         = "STORAGE_REFUSED"
	StorageRefusalNotDriver       = "STORAGE_NOT_DRIVER"
	StorageRefusalClashOpen       = "STORAGE_CLASH_OPEN"
	StorageRefusalNoRoom          = "STORAGE_NO_ROOM"
	StorageRefusalExportInvalid   = "STORAGE_EXPORT_INVALID"
	StorageRefusalFolder          = "STORAGE_FOLDER"
	StorageRefusalPairOffline     = "STORAGE_PAIR_OFFLINE"
	StorageRefusalPairMismatch    = "STORAGE_PAIR_MISMATCH"
	daemonStorageChoiceBytes      = "bytes"
	daemonStorageChoiceNone       = "none"
	daemonStorageChoiceDefault    = "default"
	daemonStorageMaxByteCount     = int64(1) << 62
	daemonStorageRefusedHosted    = "a hosted network's storage is URnetwork's: there is no cap to set here"
	daemonStorageRefusedNotHolder = "only the device that holds the store sets its cap"
)

// A storage refusal as a reply carries it.
type DaemonStorageRefusal struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// A storage refusal as an error, for the root's own callers.
type StorageRefusalError struct {
	Code    string
	Message string
}

// The refusal's code and message.
func (self *StorageRefusalError) Error() string {
	if self.Message == "" {
		return self.Code
	}
	return self.Code + ": " + self.Message
}

// §5.4's SidecarStorageState as the methods and events carry it, its times in unix milliseconds.
type DaemonStorageState struct {
	Mode            string `json:"mode"`
	Holder          string `json:"holder,omitempty"`
	HolderId        *Id    `json:"holder_id,omitempty"`
	HolderThis      bool   `json:"holder_this,omitempty"`
	HolderEnclave   bool   `json:"holder_enclave,omitempty"`
	HolderProvider  string `json:"holder_provider,omitempty"`
	HolderEndMs     int64  `json:"holder_end_ms,omitempty"`
	HolderCloud     string `json:"holder_cloud,omitempty"`
	HolderAccount   string `json:"holder_account,omitempty"`
	GraceKind       string `json:"grace_kind,omitempty"`
	GraceEndMs      int64  `json:"grace_end_ms,omitempty"`
	GraceWarningMs  int64  `json:"grace_warning_ms,omitempty"`
	Clearable       bool   `json:"clearable,omitempty"`
	Backup          bool   `json:"backup,omitempty"`
	BackupRecovery  bool   `json:"backup_recovery,omitempty"`
	StoreBytes      int64  `json:"store_bytes,omitempty"`
	CapBytes        int64  `json:"cap_bytes,omitempty"`
	DiskBytes       int64  `json:"disk_bytes,omitempty"`
	FreeBytes       int64  `json:"free_bytes,omitempty"`
	Full            bool   `json:"full,omitempty"`
	CacheBytes      int64  `json:"cache_bytes,omitempty"`
	CacheCapBytes   int64  `json:"cache_cap_bytes,omitempty"`
	Queued          int    `json:"queued,omitempty"`
	HolderReachable bool   `json:"holder_reachable,omitempty"`
	MigrationBytes  int64  `json:"migration_bytes,omitempty"`
	Migrations      int    `json:"migrations,omitempty"`
	Migration       string `json:"migration,omitempty"`
	Paired          int    `json:"paired,omitempty"`
	PairingPending  bool   `json:"pairing_pending,omitempty"`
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
		CacheBytes:      state.CacheBytes,
		CacheCapBytes:   state.CacheCapBytes,
		Queued:          state.Queued,
		HolderReachable: state.HolderReachable,
		MigrationBytes:  state.MigrationBytes,
		Migrations:      state.Migrations,
		Migration:       state.Migration,
		Paired:          state.Paired,
		PairingPending:  state.PairingPending,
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

// storage.cap's params.
type DaemonStorageCapParams struct {
	Network string `json:"network,omitempty"`
	// bytes or none.
	Cap string `json:"cap"`
	// bytes: the cap, positive.
	ByteCount int64 `json:"byte_count,omitempty"`
}

// Each storage method's reply: the state after the call, or a refusal.
type DaemonStorageReply struct {
	Storage *DaemonStorageState   `json:"storage,omitempty"`
	Refusal *DaemonStorageRefusal `json:"refusal,omitempty"`
}

// Params that are not a storage method's. The text names nothing they held.
var errDaemonStorageParams = errors.New("the params are not a storage method's")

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

// A choice of bytes, none or (where allowed) default, with its count.
func checkDaemonStorageChoice(choice string, byteCount int64, allowDefault bool) error {
	switch choice {
	case daemonStorageChoiceBytes:
		if byteCount <= 0 || daemonStorageMaxByteCount < byteCount {
			return errDaemonStorageParams
		}
	case daemonStorageChoiceNone:
		if byteCount != 0 {
			return errDaemonStorageParams
		}
	case daemonStorageChoiceDefault:
		if !allowDefault || byteCount != 0 {
			return errDaemonStorageParams
		}
	default:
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

// Sets this device's cache cap: choice bytes, none or default (storage.cache), kept in storage.state, at once.
func (self *Sidecar) SetStorageCache(choice string, byteCount int64) error {
	if err := checkDaemonStorageChoice(choice, byteCount, true); err != nil {
		return err
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.Cache = choice
		record.CacheByteCount = byteCount
		if choice != daemonStorageChoiceBytes {
			record.CacheByteCount = 0
		}
	}); err != nil {
		return err
	}
	self.StorageChanged()
	return nil
}

// Sets the held store's cap: choice bytes or none (storage.cap), kept in storage.state and applied at once. A person's
// confirmed act alone: origin must be SidecarActConfirmed. Refused, as a *StorageRefusalError, on a hosted network and
// on a device that does not hold the store.
func (self *Sidecar) SetStorageCap(choice string, byteCount int64, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActRefused
	}
	if err := checkDaemonStorageChoice(choice, byteCount, false); err != nil {
		return err
	}
	state := self.StorageStatus()
	switch {
	case state.Mode == string(StorageModeHosted):
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: daemonStorageRefusedHosted}
	case !state.HolderThis:
		return &StorageRefusalError{Code: StorageRefusalNotDriver, Message: daemonStorageRefusedNotHolder}
	}
	if choice == daemonStorageChoiceNone {
		byteCount = 0
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.CapSet = true
		record.CapByteCount = byteCount
	}); err != nil {
		return err
	}
	if err := self.applyStorageCap(byteCount); err != nil {
		return err
	}
	self.StorageChanged()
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
				return status(call.Sidecar)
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
	}
}
