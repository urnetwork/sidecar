//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The editor is available to confirmed control clients alone.
package sidecar

import (
	"context"
	"encoding/json"
)

// A native host can keep a crash-recovery lease for its own copies.
var fileMakeCopy func(*Sidecar, context.Context, string, int) (*FileEditorResult, error)

// Whether a process of this computer ended, where the host can tell.
var fileProcessExited func(pid int) bool

// The app's picker and the terminal both use the same editor and save
// coordinator. No hook, agent or MCP command can claim a handle.
func DaemonFileEditorMethods(hosted func() []DaemonNetwork) []*DaemonMethod {
	var methods []*DaemonMethod
	for _, name := range []string{"files.card", "files.mentions", "files.open", "files.status", "files.draft", "files.save", "files.discard", "files.leave", "files.external", "files.written", "files.export", "files.disclose", "files.copy"} {
		methods = append(methods, &DaemonMethod{Name: name, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			// Another same-user process can set the confirmation bit. Verify
			// the actual peer against runs on every network this daemon hosts.
			if call == nil || !call.Confirmed || call.Hello == nil || call.Hello.Mode != DaemonModeControl ||
				harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
				return nil, ErrSidecarActRefused
			}
			var args FileEditorCall
			if err := json.Unmarshal(call.Params, &args); err != nil {
				return nil, errDaemonStorageParams
			}
			if pid := int(call.Hello.PeerPid); pid > 0 && fileProcessExited != nil {
				args.exited = func() bool { return fileProcessExited(pid) }
			}
			if name == "files.copy" {
				if fileMakeCopy == nil || call.Hello.PeerPid <= 0 {
					return nil, ErrSidecarActRefused
				}
				editor, err := fileMakeCopy(call.Sidecar, ctx, args.SessionId, int(call.Hello.PeerPid))
				if err == nil {
					call.Sidecar.fileOpenedIn(args.SessionId, args.OpenIn, args.exited)
				}
				return &FileEditorAnswer{Editor: editor}, err
			}
			return call.Sidecar.FileEditorCall(ctx, name, &args)
		}})
	}
	return methods
}
