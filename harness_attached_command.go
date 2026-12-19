//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The two documented detached paths send a single task. Neither can
// recover live events. Completion still comes from the verified hook.

package sidecar

import (
	"context"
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
	program, err := owner.VerifiedPath(ctx, relay.Process, binary)
	if err != nil || !filepath.IsAbs(program) || filepath.Clean(program) != program || strings.TrimSuffix(filepath.Base(program), ".exe") != binary {
		return errAttachedSession
	}
	route, err := self.Route(ctx, relay, name)
	if err != nil || route.Path != path || route.Session != name || route.Active != (AgentThreadId{}) {
		return errAttachedSession
	}
	task, err := self.Next(ctx, relay, name, path, true)
	if err != nil || task == nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return owner.Submit(ctx, relay.Process, program, append(args, "--", task.Text))
}
