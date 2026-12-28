//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The daemon's methods for what a person wrote here while the store's holder was away and that didn't land
// (storage_conflicts.go), what `ur storage conflicts` sends and what an app linked to the daemon sends:
//
//	storage.conflicts       the person's: {network} answers each such change, a file, a message to send or a deposit, with why,
//	                        its version here, the store's where the file changed there too, and the choices there are
//	storage.conflicts.save  the person's: {queue_id, dir}, an absolute directory. What there is of the two versions as files
//	                        there; answers their paths, the version here first. Nothing changes in the network
//	storage.conflicts.take  the person's, confirmed: {queue_id, take, version}. take is one of the row's choices: mine, theirs or
//	                        both for a changed file, again or delete for a refused change. version is the store's version the
//	                        person was shown, left out for the last two, and for theirs where it couldn't be read. Gives up what
//	                        isn't taken
//
// An agent's shell gets none of them (daemon_method_rules.go): the first two carry what files say and are called, and the
// third gives up a version of a person's file. A refusal is an answer.

package sidecar

import (
	"context"
)

// The methods' names.
const (
	DaemonMethodStorageConflicts     = "storage.conflicts"
	DaemonMethodStorageConflictsSave = "storage.conflicts.save"
	DaemonMethodStorageConflictsTake = "storage.conflicts.take"
)

// storage.conflicts.save's and storage.conflicts.take's params.
type DaemonStorageConflictParams struct {
	Network string `json:"network,omitempty"`
	QueueId Id     `json:"queue_id"`
	// save: an absolute directory of this host's, which stands already
	Dir string `json:"dir,omitempty"`
	// take: mine, theirs, both, again or delete
	Take    string  `json:"take,omitempty"`
	Version *uint64 `json:"version,omitempty"`
}

// One change that didn't land, its times in unix milliseconds.
type DaemonStorageConflict struct {
	QueueId Id `json:"queue_id"`
	// file, mail or deposit (EvsUnsettledKind), the last two without a path
	Kind   string `json:"kind"`
	RepoId Id     `json:"repo_id"`
	Ref    string `json:"ref,omitempty"`
	Path   string `json:"path"`
	// why: changed, not_allowed, repository_gone, no_room, not_storable, failed, uncertain, content_lost or refused
	// (EvsUnsettledReason), and the store's or the queue's own code, for support
	Reason string `json:"reason"`
	Code   string `json:"code,omitempty"`
	// what storage.conflicts.take takes for it now, in the order to show them
	Choices []string `json:"choices"`
	// the version here, whether it can be read and saved as a file, and the agent it was made for
	Readable  bool  `json:"readable,omitempty"`
	MadeMs    int64 `json:"made_ms"`
	ByteCount int64 `json:"byte_count,omitempty"`
	Removed   bool  `json:"removed,omitempty"`
	AgentId   *Id   `json:"agent_id,omitempty"`
	// changed alone: the newest version in the store, null where it couldn't be read now
	Theirs *DaemonStorageConflictTheirs `json:"theirs"`
	// theirs is null because the holder is away, rather than for another reason
	HolderOffline bool `json:"holder_offline,omitempty"`
}

// The store's side of a DaemonStorageConflict.
type DaemonStorageConflictTheirs struct {
	Version         uint64 `json:"version"`
	Removed         bool   `json:"removed,omitempty"`
	TimeMs          int64  `json:"time_ms,omitempty"`
	SignerSidecarId *Id    `json:"signer_sidecar_id,omitempty"`
	Device          string `json:"device,omitempty"`
	// what is written over it replaces it for good
	Versionless bool `json:"versionless,omitempty"`
}

// Each method's reply: what it answers, or a refusal.
type DaemonStorageConflictsReply struct {
	Refusal *DaemonStorageRefusal `json:"refusal,omitempty"`
	// storage.conflicts
	Conflicts []*DaemonStorageConflict `json:"conflicts,omitempty"`
	// save: the files made, the version here first
	Files []string `json:"files,omitempty"`
	// take: the path written, "" for theirs and delete, and whether the write waits for the holder
	Path   string `json:"path,omitempty"`
	Queued bool   `json:"queued,omitempty"`
}

// conflict as storage.conflicts carries it.
func newDaemonStorageConflict(conflict *SidecarStorageConflict) *DaemonStorageConflict {
	wire := &DaemonStorageConflict{
		QueueId: conflict.QueueId, Kind: conflict.Kind, Readable: conflict.Readable, RepoId: conflict.RepoId, Ref: string(conflict.RefName), Path: conflict.Path,
		Reason: conflict.Reason, Code: conflict.Code, Choices: conflict.Choices,
		MadeMs: conflict.Made.UnixMilli(), ByteCount: conflict.Size, Removed: conflict.Removed, AgentId: conflict.AgentId,
	}
	if theirs := conflict.Theirs; theirs != nil {
		wire.Theirs = &DaemonStorageConflictTheirs{
			Version: theirs.Version, Removed: theirs.Removed, TimeMs: daemonStorageMs(theirs.Time), Device: conflict.TheirsDevice,
			Versionless: theirs.Versionless,
		}
		if theirs.SignerSidecarId != (Id{}) {
			signerId := theirs.SignerSidecarId
			wire.Theirs.SignerSidecarId = &signerId
		}
	} else {
		_, wire.HolderOffline = EvsHolderOfflineOf(conflict.TheirsErr)
	}
	return wire
}

// The three methods, each running act on the call's params; the daemon's composition registers them with
// DaemonStorageMethods.
func daemonStorageConflictMethods() []*DaemonMethod {
	method := func(name string, confirm bool, act func(ctx context.Context, call *DaemonCall, params *DaemonStorageConflictParams) (*DaemonStorageConflictsReply, error)) *DaemonMethod {
		return &DaemonMethod{
			Name:    name,
			Network: true,
			Confirm: confirm,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageConflictParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				reply, err := act(ctx, call, params)
				if err != nil {
					if refused := daemonStorageRefusal(err); refused != nil {
						return &DaemonStorageConflictsReply{Refusal: refused.Refusal}, nil
					}
					return nil, err
				}
				return reply, nil
			},
		}
	}
	return []*DaemonMethod{
		method(DaemonMethodStorageConflicts, false, func(ctx context.Context, call *DaemonCall, params *DaemonStorageConflictParams) (*DaemonStorageConflictsReply, error) {
			conflicts, err := call.Sidecar.StorageConflicts(ctx)
			if err != nil {
				return nil, err
			}
			reply := &DaemonStorageConflictsReply{}
			for _, conflict := range conflicts {
				reply.Conflicts = append(reply.Conflicts, newDaemonStorageConflict(conflict))
			}
			return reply, nil
		}),
		method(DaemonMethodStorageConflictsSave, false, func(ctx context.Context, call *DaemonCall, params *DaemonStorageConflictParams) (*DaemonStorageConflictsReply, error) {
			directory, err := daemonStorageDir(params.Dir)
			if err != nil {
				return nil, err
			}
			files, err := call.Sidecar.SaveStorageConflict(ctx, params.QueueId, directory)
			if err != nil {
				return nil, err
			}
			return &DaemonStorageConflictsReply{Files: files}, nil
		}),
		method(DaemonMethodStorageConflictsTake, true, func(ctx context.Context, call *DaemonCall, params *DaemonStorageConflictParams) (*DaemonStorageConflictsReply, error) {
			// Confirm let only a confirmed control call here; the act checks the origin again
			origin := SidecarActUnconfirmed
			if call.Confirmed {
				origin = SidecarActConfirmed
			}
			settled, err := call.Sidecar.SettleStorageConflict(ctx, params.QueueId, params.Take, params.Version, origin)
			if err != nil {
				return nil, err
			}
			return &DaemonStorageConflictsReply{Path: settled.Path, Queued: settled.Queued != nil}, nil
		}),
	}
}
