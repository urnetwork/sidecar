// The daemon's methods for an app's page of a repo's rules for folders (repo_folders.go; owner decisions 1593 and 1595):
// who may change files in which folders, the folders to pick from, and the person's acts on them. ur has the same as
// `ur evs rules` and `ur evs repair`. What the rules name are people and folders of the person's own network, so the reads
// are the person's alone; an agent learns what it may write from the write.

package cli

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodEvsFolders        = "evs.folders"
	urMethodEvsFoldersNames   = "evs.folders.names"
	urMethodEvsFoldersChange  = "evs.folders.change"
	urMethodEvsFoldersPutBack = "evs.folders.put_back"
	urMethodEvsFoldersReset   = "evs.folders.reset"
)

// The most folders that one listing answers.
const urEvsFoldersNamesMaxCount = 1000

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEvsFoldersMethods)
}

type urEvsFoldersParams struct {
	Network string     `json:"network,omitempty"`
	RepoId  sidecar.Id `json:"repo_id"`
	// evs.folders': whether evs is asked where the branches stand
	Branches bool `json:"branches,omitempty"`
	// evs.folders.names': whose folders, "" for the repo's top, and how many at most
	Path  string `json:"path,omitempty"`
	Limit int    `json:"limit,omitempty"`
	// evs.folders.change's (sidecar.RepoFoldersChangeArgs)
	Change  string     `json:"change,omitempty"`
	At      uint64     `json:"at,omitempty"`
	Subject sidecar.Id `json:"subject"`
	Folders []string   `json:"folders,omitempty"`
	// evs.folders.reset's
	RefId sidecar.Id `json:"ref_id"`
}

type urEvsFoldersNamesReply struct {
	Names []string `json:"names"`
	More  bool     `json:"more,omitempty"`
}

func urEvsFoldersMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(urEvsRulesTarget)
	if !ok {
		return nil
	}
	method := func(name string, confirm bool, handle func(ctx context.Context, call *sidecar.DaemonCall, params *urEvsFoldersParams) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{
			Name: name, Network: true, Confirm: confirm,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEvsFoldersParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if params.RepoId == (sidecar.Id{}) {
					return nil, errors.New("rules for folders are a repository's: name it")
				}
				return handle(ctx, call, params)
			},
		}
	}
	return []*sidecar.DaemonMethod{
		method(urMethodEvsFolders, false, func(ctx context.Context, call *sidecar.DaemonCall, params *urEvsFoldersParams) (any, error) {
			return call.Sidecar.RepoFolders(ctx, &sidecar.RepoFoldersArgs{RepoId: params.RepoId, Branches: params.Branches})
		}),
		method(urMethodEvsFoldersNames, false, func(ctx context.Context, call *sidecar.DaemonCall, params *urEvsFoldersParams) (any, error) {
			limit := params.Limit
			if limit <= 0 || urEvsFoldersNamesMaxCount < limit {
				limit = urEvsFoldersNamesMaxCount
			}
			names, more, err := call.Sidecar.RepoFolderNames(ctx, params.RepoId, params.Path, limit)
			if err != nil {
				return nil, err
			}
			return &urEvsFoldersNamesReply{Names: names, More: more}, nil
		}),
		method(urMethodEvsFoldersChange, true, func(ctx context.Context, call *sidecar.DaemonCall, params *urEvsFoldersParams) (any, error) {
			err := call.Sidecar.ChangeRepoFolders(ctx, &sidecar.RepoFoldersChangeArgs{
				RepoId: params.RepoId, Change: params.Change, At: params.At, Subject: params.Subject, Folders: params.Folders,
				Confirmed: call.Confirmed, Check: network.presenceCheck(ctx, call.Sidecar),
			})
			return struct{}{}, err
		}),
		method(urMethodEvsFoldersPutBack, true, func(ctx context.Context, call *sidecar.DaemonCall, params *urEvsFoldersParams) (any, error) {
			return call.Sidecar.PutBackRepoFolders(ctx, params.RepoId, call.Confirmed)
		}),
		method(urMethodEvsFoldersReset, true, func(ctx context.Context, call *sidecar.DaemonCall, params *urEvsFoldersParams) (any, error) {
			_, err := call.Sidecar.ResetRepoBranch(ctx, params.RepoId, params.RefId, call.Confirmed)
			return struct{}{}, err
		}),
	}
}
