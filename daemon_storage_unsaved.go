//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's methods for the changes the store didn't take (storage_unsaved.go; owner decision 1458), what
// `ur storage unsaved` sends and an app that uses this daemon reaches:
//
//	storage.unsaved          the person's alone: {changes: [...], waiting}, the kept changes, and how many still wait
//	storage.unsaved.save     Confirm: {id, dir}, an absolute directory. A copy as a new file there: {path}
//	storage.unsaved.retry    Confirm: {id}. {path, beside, queued}
//	storage.unsaved.discard  Confirm: {id}. Its content leaves this device for good
//
// The list names files, and a copy is content that no read of a repo gives any more, so none of them answers an agent:
// what an agent hears of a change of its own is evs_repos' and evs_write's (mcp/tools_evs.go). A change that is no longer
// listed is a refusal, {refusal: {code: "UNSAVED_ABSENT"}}, as another window may have decided meanwhile, and so is one
// that has no such act.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
)

// The methods.
const (
	DaemonMethodStorageUnsaved        = "storage.unsaved"
	DaemonMethodStorageUnsavedSave    = "storage.unsaved.save"
	DaemonMethodStorageUnsavedRetry   = "storage.unsaved.retry"
	DaemonMethodStorageUnsavedDiscard = "storage.unsaved.discard"
)

// The refusals.
const (
	DaemonStorageUnsavedAbsent = "UNSAVED_ABSENT"
	DaemonStorageUnsavedAct    = "UNSAVED_ACT"
)

// The params of all four: the list takes the network alone, and only a copy a directory.
type DaemonStorageUnsavedParams struct {
	Network string `json:"network,omitempty"`
	Id      Id     `json:"id,omitzero"`
	Dir     string `json:"dir,omitempty"`
}

// One change, as EvsQueueKept has it, its times in unix milliseconds.
type DaemonStorageUnsavedChange struct {
	Id     Id     `json:"id"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	// The store's or the queue's code, for `ur` and a log.
	Code string `json:"code,omitempty"`
	Repo Id     `json:"repo"`
	// The ref in hex, "" for main.
	Ref       string `json:"ref,omitempty"`
	Path      string `json:"path,omitempty"`
	Remove    bool   `json:"remove,omitempty"`
	ByteCount int64  `json:"byte_count"`
	SidecarId *Id    `json:"sidecar_id,omitempty"`
	AgentId   *Id    `json:"agent_id,omitempty"`
	MadeMs    int64  `json:"made_ms"`
	EndedMs   int64  `json:"ended_ms"`
	CanSave   bool   `json:"can_save,omitempty"`
	// Reads there are recorded at the store, so no copy leaves this device (EvsQueueKept.SaveRecorded).
	SaveRecorded bool `json:"save_recorded,omitempty"`
	CanRetry     bool `json:"can_retry,omitempty"`
	RetryBeside  bool `json:"retry_beside,omitempty"`
}

// Every method's reply.
type DaemonStorageUnsavedReply struct {
	Refusal *DaemonStorageRefusal         `json:"refusal,omitempty"`
	Changes []*DaemonStorageUnsavedChange `json:"changes,omitempty"`
	// How many changes still wait for the store.
	Waiting int `json:"waiting,omitempty"`
	// Where the copy is, or where a try puts the file.
	Path   string `json:"path,omitempty"`
	Beside bool   `json:"beside,omitempty"`
	Queued bool   `json:"queued,omitempty"`
}

// kept as the wire has it.
func NewDaemonStorageUnsavedChange(kept *EvsQueueKept) *DaemonStorageUnsavedChange {
	return &DaemonStorageUnsavedChange{
		Id: kept.QueueId, Kind: string(kept.Kind), Reason: string(kept.Reason), Code: kept.Code, Repo: kept.RepoId,
		Ref: hex.EncodeToString(kept.RefName), Path: kept.Path, Remove: kept.Remove, ByteCount: kept.ByteCount,
		SidecarId: kept.SidecarId, AgentId: kept.AgentId, MadeMs: kept.MadeTime.UnixMilli(), EndedMs: kept.EndedTime.UnixMilli(),
		CanSave: kept.CanSave, SaveRecorded: kept.SaveRecorded, CanRetry: kept.CanRetry, RetryBeside: kept.RetryBeside,
	}
}

// The methods on a daemon's networks.
func DaemonStorageUnsavedMethods() []*DaemonMethod {
	act := func(name string, run func(ctx context.Context, running *Sidecar, params *DaemonStorageUnsavedParams, origin SidecarActOrigin) (*DaemonStorageUnsavedReply, error)) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonStorageUnsavedParams{}
			if err := decodeDaemonStorageParams(call, params); err != nil {
				return nil, err
			}
			if params.Id == (Id{}) || (params.Dir != "") != (name == DaemonMethodStorageUnsavedSave) {
				return nil, errDaemonStorageParams
			}
			reply, err := run(ctx, call.Sidecar, params, daemonStorageOrigin(call))
			switch {
			case errors.Is(err, ErrEvsQueueKeptAbsent):
				return &DaemonStorageUnsavedReply{Refusal: &DaemonStorageRefusal{Code: DaemonStorageUnsavedAbsent}}, nil
			case errors.Is(err, ErrEvsQueueKeptSave), errors.Is(err, ErrEvsQueueKeptRetry):
				return &DaemonStorageUnsavedReply{Refusal: &DaemonStorageRefusal{Code: DaemonStorageUnsavedAct}}, nil
			case err != nil:
				return nil, err
			}
			return reply, nil
		}}
	}
	return []*DaemonMethod{
		{Name: DaemonMethodStorageUnsaved, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := decodeDaemonStorageParams(call, &DaemonStorageStatusParams{}); err != nil {
				return nil, err
			}
			rows, err := call.Sidecar.UnsavedChanges()
			if err != nil {
				return nil, err
			}
			reply := &DaemonStorageUnsavedReply{Waiting: call.Sidecar.StorageStatus().Queued}
			for _, row := range rows {
				reply.Changes = append(reply.Changes, NewDaemonStorageUnsavedChange(row))
			}
			return reply, nil
		}},
		act(DaemonMethodStorageUnsavedSave, func(ctx context.Context, running *Sidecar, params *DaemonStorageUnsavedParams, origin SidecarActOrigin) (*DaemonStorageUnsavedReply, error) {
			dir, err := daemonStorageDir(params.Dir)
			if err != nil {
				return nil, err
			}
			path, err := running.SaveUnsavedChangeIn(ctx, params.Id, dir, origin)
			return &DaemonStorageUnsavedReply{Path: path}, err
		}),
		act(DaemonMethodStorageUnsavedRetry, func(ctx context.Context, running *Sidecar, params *DaemonStorageUnsavedParams, origin SidecarActOrigin) (*DaemonStorageUnsavedReply, error) {
			retried, err := running.RetryUnsavedChange(ctx, params.Id, origin)
			if err != nil {
				return nil, err
			}
			return &DaemonStorageUnsavedReply{Path: retried.Path, Beside: retried.Beside, Queued: retried.Queued}, nil
		}),
		act(DaemonMethodStorageUnsavedDiscard, func(ctx context.Context, running *Sidecar, params *DaemonStorageUnsavedParams, origin SidecarActOrigin) (*DaemonStorageUnsavedReply, error) {
			return &DaemonStorageUnsavedReply{}, running.DiscardUnsavedChange(params.Id, origin)
		}),
	}
}
