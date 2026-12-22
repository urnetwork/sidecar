// Who may update ur (DESIGN-COMPUTE §45.12, D-UPD-13; DESIGN §5.8): only the person, never an agent. An update, a
// rollback and --yes are refused to a caller with a harness process among its ancestors, as `ur install --yes` and
// `ur redact` are (§38.9), so an agent's shell can neither answer the question nor stand in for it.
//
// The rule is the daemon's, the one every other person-only method uses: its run store names each harness process its
// hooks reported, and the daemon reads the caller's ancestry from the pid the socket gives it, which the caller cannot
// set. ur update asks the instance's daemon through update.caller, without starting one; a daemon that answers
// decides. With no daemon answering (none runs, it runs another release, it hosts no network yet, or its keychain is
// locked, as after ten idle minutes, so its run store is shut) the process names decide: any ancestor named as a
// harness program in HarnessProcessNames is one. An ancestry that cannot be read refuses, the closed reading. --check
// and --dry-run change nothing and are never refused.

package main

import (
	"context"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The daemon method that says whether its caller has a harness process among its ancestors.
const urDaemonMethodUpdateCaller = "update.caller"

// update.caller's answer.
type urUpdateCallerResult struct {
	HarnessAncestor bool `json:"harness_ancestor"`
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urUpdateCallerMethods)
}

// update.caller on a target that hosts Sidecars; none on another. A caller the daemon cannot name is under a harness.
func urUpdateCallerMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urDaemonMethodUpdateCaller,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			pid := urCallPid(call)
			if pid <= 0 || call.Sidecar == nil {
				return &urUpdateCallerResult{HarnessAncestor: true}, nil
			}
			under, err := call.Sidecar.HarnessAncestorKnown(ctx, pid)
			if errors.Is(err, sidecar.ErrSidecarStoreLocked) {
				// the runs cannot be told, so nothing is answered and the process names decide
				return nil, err
			}
			return &urUpdateCallerResult{HarnessAncestor: err != nil || under}, nil
		},
	}}
}

// Whether a harness process is among this process's ancestors: the daemon's answer, else the process names.
func urUpdateUnderHarness(ctx context.Context, cli *urCli, settings *urUpdateSettings) (bool, error) {
	if under, answered := urUpdateDaemonSays(ctx, cli, settings); answered {
		return under, nil
	}
	ancestors, err := sidecar.ProcessAncestors(sidecar.SystemProcessTable(), cli.pid, settings.CallerAncestorDepthCount)
	if err != nil {
		return true, nil
	}
	return urUpdateHarnessNamed(ancestors, settings.HarnessProcessNames), nil
}

// The instance's daemon's answer to update.caller, and whether one answered. No daemon is started for it.
func urUpdateDaemonSays(ctx context.Context, cli *urCli, settings *urUpdateSettings) (bool, bool) {
	result := &urUpdateCallerResult{}
	answered := urUpdateDaemonRead(ctx, cli, settings, urDaemonMethodUpdateCaller, nil, result)
	return result.HarnessAncestor, answered
}

// Bounds the local dial, versioned hello and control read together. Never start a daemon for an update.
func urUpdateDaemonRead(ctx context.Context, cli *urCli, settings *urUpdateSettings, method string, params any, result any) bool {
	ctx, cancel := context.WithTimeout(ctx, settings.CallerTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return false
	}
	socketPath, err := cli.socketPath(cli.instance)
	if err != nil {
		return false
	}
	client, err := cli.dialDaemon(ctx, socketPath, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		return false
	}
	defer client.Close()
	return client.Call(ctx, method, params, false, result) == nil
}

// Whether any of ancestors past the first, the process's own entry, is named as a harness program: a name in names, or
// one of them followed by "-", as Codex's native binary is named per target.
func urUpdateHarnessNamed(ancestors []*sidecar.ProcessInfo, names []string) bool {
	for i := 1; i < len(ancestors); i += 1 {
		name := strings.TrimSuffix(strings.ToLower(ancestors[i].Name), ".exe")
		for _, harness := range names {
			if name == harness || strings.HasPrefix(name, harness+"-") {
				return true
			}
		}
	}
	return false
}
