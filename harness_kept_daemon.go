//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's methods for what it keeps of sessions whose work isn't saved (harness_kept.go), for ur and the desktop
// apps. All are the person's alone: a process under a harness is refused, since a folder's name and what is in it are of
// other sessions than its own.

package sidecar

import "context"

// The daemon methods for kept folders, which refuse calls from under a harness.
func keptDaemonMethods(source *harnessDaemonSource) []*DaemonMethod {
	method := func(name string, confirm bool, act func(ctx context.Context, harness *Harness, params *DaemonKeptParams, reply *DaemonKeptReply, origin SidecarActOrigin) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if confirm && !call.Confirmed || source.underHarness == nil || source.underHarness(ctx, call) {
				return nil, ErrHarnessPersonOnly
			}
			params := &DaemonKeptParams{}
			if err := harnessDaemonParams(call, params); err != nil {
				return nil, err
			}
			harness, err := source.harness(call)
			if err != nil {
				return nil, err
			}
			origin := SidecarActUnconfirmed
			if call.Confirmed {
				origin = SidecarActConfirmed
			}
			reply := &DaemonKeptReply{}
			if err := act(ctx, harness, params, reply, origin); err != nil {
				if reply.Refusal = HarnessKeptRefusalOf(err); reply.Refusal == nil {
					return nil, err
				}
			}
			return reply, nil
		}}
	}
	return []*DaemonMethod{
		method(DaemonMethodKeptList, false, func(ctx context.Context, harness *Harness, params *DaemonKeptParams, reply *DaemonKeptReply, origin SidecarActOrigin) (err error) {
			reply.Kept, err = harness.KeptFolders(ctx)
			return err
		}),
		method(DaemonMethodKeptCount, false, func(ctx context.Context, harness *Harness, params *DaemonKeptParams, reply *DaemonKeptReply, origin SidecarActOrigin) (err error) {
			reply.Count, err = harness.KeptFolderCount(ctx)
			return err
		}),
		method(DaemonMethodKeptDelete, true, func(ctx context.Context, harness *Harness, params *DaemonKeptParams, reply *DaemonKeptReply, origin SidecarActOrigin) error {
			return harness.DeleteKeptFolder(ctx, params.Id, origin)
		}),
		method(DaemonMethodKeptPush, false, func(ctx context.Context, harness *Harness, params *DaemonKeptParams, reply *DaemonKeptReply, origin SidecarActOrigin) (err error) {
			// reading what a push would do sends nothing, and the caller is no agent's
			reply.Push, err = harness.PrepareKeptPush(ctx, params.Id, params.Directory, SidecarActConfirmed)
			return err
		}),
		method(DaemonMethodKeptSend, true, func(ctx context.Context, harness *Harness, params *DaemonKeptParams, reply *DaemonKeptReply, origin SidecarActOrigin) (err error) {
			reply.Push, err = harness.SendKeptPush(ctx, params.Id, params.Directory, params.Digest, origin)
			return err
		}),
	}
}
