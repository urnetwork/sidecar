//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for the old versions of a person's files (old_version_acts.go), for the desktop apps, each on its
// call's network:
//
//	old_versions.places   where this device may delete old versions
//	old_versions.files    the files there with old versions, the most room first
//	old_versions.folder   what is in a folder there, where the old versions weren't counted
//	old_versions.check    the server's dry run of what the person chose. It changes nothing
//	old_versions.delete   deletes what a check of this daemon showed. A Confirm method, with the name the person typed
//	old_versions.drops    the deletions that wait, run or are over
//	old_versions.stop     stops one that hasn't run. A Confirm method
//
// All are the person's alone (daemon_method_rules.go): an agent has evs_drop_preview and ur's own history.preview, which
// ask the guard of each path.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

var errDaemonOldVersionsParams = errors.New("old versions: this call's parameters can't be read")

// The daemon's old_versions methods.
func DaemonOldVersionMethods() []*DaemonMethod {
	method := func(name string, confirm bool, params func() any, act func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			read := params()
			if err := decodeDaemonSocketParams(call, read); err != nil {
				return nil, fmt.Errorf("%w: %w", errDaemonOldVersionsParams, err)
			}
			if call.Sidecar == nil {
				return nil, fmt.Errorf("%w: no network's sidecar", errDaemonOldVersionsParams)
			}
			reply := &DaemonOldVersionsReply{}
			if err := act(ctx, call, call.Sidecar.OldVersionActs(), read, reply); err != nil {
				if reply.Refusal = OldVersionsRefusalOf(err); reply.Refusal == "" {
					return nil, err
				}
			}
			return reply, nil
		}}
	}
	plain := func() any { return &DaemonOldVersionsParams{} }
	return []*DaemonMethod{
		method(DaemonMethodOldVersionsPlaces, false, plain,
			func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) (err error) {
				reply.Places, err = acts.Places(ctx)
				return err
			}),
		method(DaemonMethodOldVersionsFiles, false, plain,
			func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) (err error) {
				reply.Files, err = acts.Files(ctx, params.(*DaemonOldVersionsParams).RepoId)
				return err
			}),
		method(DaemonMethodOldVersionsFolder, false, plain,
			func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) (err error) {
				asked := params.(*DaemonOldVersionsParams)
				reply.Folder, err = acts.Folder(ctx, asked.RepoId, asked.Folder)
				return err
			}),
		method(DaemonMethodOldVersionsCheck, false, func() any { return &DaemonOldVersionsCheckParams{} },
			func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) (err error) {
				reply.Check, err = acts.Check(ctx, &params.(*DaemonOldVersionsCheckParams).OldVersionsCheckArgs)
				return err
			}),
		method(DaemonMethodOldVersionsDelete, true, func() any { return &DaemonOldVersionsDeleteParams{} },
			func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) (err error) {
				args := &params.(*DaemonOldVersionsDeleteParams).OldVersionsDeleteArgs
				args.Confirmed = call.Confirmed
				reply.Deleted, err = acts.Delete(ctx, args)
				return err
			}),
		method(DaemonMethodOldVersionsDrops, false, plain,
			func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) (err error) {
				reply.Drops, err = acts.Drops(ctx, params.(*DaemonOldVersionsParams).RepoId)
				return err
			}),
		method(DaemonMethodOldVersionsStop, true, plain,
			func(ctx context.Context, call *DaemonCall, acts *OldVersionActs, params any, reply *DaemonOldVersionsReply) error {
				asked := params.(*DaemonOldVersionsParams)
				return acts.Stop(ctx, asked.RepoId, asked.DropId, call.Confirmed)
			}),
	}
}
