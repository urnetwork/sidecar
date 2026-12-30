//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The two documented detached paths send a single task. Neither can
// recover live events. Completion still comes from the verified hook.

package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
)

// Supplied by the authenticated process owner. The receiver revalidates
// the same process and its executable before entering the documented API.
type AttachedSessionCommand interface {
	VerifiedPath(context.Context, ProcessIdentity, string) (string, error)
	Submit(context.Context, ProcessIdentity, string, []string) error
}

// Select the installed process's executable, never an entry from PATH.
// Targets are session IDs from the local binding. Send the reviewed text
// as one argument after the end of options, never as shell source.
func (self *AttachedHarnessHost) SubmitSession(ctx context.Context, relay *AttachedHarnessRelay, name, path string, owner AttachedSessionCommand) error {
	if relay == nil || owner == nil || !relay.Process.Known() || relay.Process.StartMillis <= 0 || !attachedModelToken(name) {
		return errAttachedSession
	}
	var binary string
	var args []string
	switch {
	case relay.Binary == "codex" && path == "queue":
		binary = "codex"
		args = []string{"queue", "--resume", name}
	case relay.Binary == "agy" && path == "sidecar":
		binary = "agentapi"
		args = []string{"send-message", name}
	default:
		return errAttachedSession
	}
	// Read the exact registration before inspecting the executable. An
	// unchanged label can belong to a later registration by the same peer.
	registration, ok := func() (Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		row := self.sessions[name]
		if row == nil || row.relay != relay || row.session.Path != path {
			return Id{}, false
		}
		return row.registration, true
	}()
	if !ok {
		return errAttachedStale
	}
	if pinned, ok := owner.(*attachedCodexQueueOwner); ok && pinned.registration != registration {
		return errAttachedStale
	}
	program, err := owner.VerifiedPath(ctx, relay.Process, binary)
	if err != nil || !filepath.IsAbs(program) || filepath.Clean(program) != program || strings.TrimSuffix(filepath.Base(program), ".exe") != binary {
		return errAttachedSession
	}
	route, err := self.Route(ctx, relay, name)
	if err != nil || route.Path != path || route.Session != name || route.Active != (AgentThreadId{}) {
		return errors.Join(errAttachedSession, err)
	}
	task, err := self.nextRegistered(ctx, relay, name, path, registration)
	if err != nil || task == nil {
		return err
	}
	route, err = self.Route(ctx, relay, name)
	if err != nil || route.Path != path || route.Active != task.Thread || ctx.Err() != nil {
		return errors.Join(errAttachedStale, err)
	}
	if err := owner.Submit(ctx, relay.Process, program, append(args, "--", task.Text)); err != nil {
		self.Complete(ctx, relay, name, path, task.Thread, "", "delivery_unknown", "")
		return errAttachedStale
	}
	return nil
}

// Check the original registration in the same critical section as Take.
// A delayed adapter pass cannot consume its replacement's reservation.
func (self *AttachedHarnessHost) nextRegistered(ctx context.Context, relay *AttachedHarnessRelay, name, path string, registration Id) (*AttachedDelivery, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if row := self.sessions[name]; row == nil || row.registration != registration {
		return nil, errAttachedStale
	}
	return self.nextWithLock(ctx, relay, name, path, true, nil)
}
