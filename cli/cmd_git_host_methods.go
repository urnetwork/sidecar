// ur daemon's git host and repository methods (DESIGN-THIRD-PASS.md entry 6, §57; CO-191; DESIGN §11.11, owner decision
// 1176): the root's DaemonGitHostMethods (git_host_daemon_methods.go) and DaemonGitRepositoryMethods
// (git_repository_daemon_methods.go), which ur git-host, ur repo and the desktop apps call, registered with every other
// control method, with every one but the two reads refused to a caller that has a harness process among its ancestors:
// the hosts, keys and repositories an agent may use are the person's to say, a new repository is theirs to make, and an
// agent's shell that could dial a host to look at its key would reach past its own way out. The daemon reads the caller's ancestry from the peer's pid, which the caller
// can't set, and refuses a caller it can't name. ur native-host relays none of these.

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// What a guarded git host method answers a caller under a harness.
var errUrGitHostUnderHarness = errors.New("git hosts, SSH keys and repositories are set up by a person, never under a harness process (§57.2)")

// Whether the call's process has a harness process of its network's runs among its ancestors; true where the daemon
// can't name the caller or its network. A test replaces it.
var urGitHostUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool {
	pid := urCallPid(call)
	if pid <= 0 || call.Sidecar == nil {
		return true
	}
	return call.Sidecar.HarnessAncestor(ctx, pid)
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urGitHostMethods)
}

// The git host methods over target, the root's, guarded, where it hosts Sidecars; none for a target that hosts none.
func urGitHostMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return urGitHostGuardMethods(append(sidecar.DaemonGitHostMethods(), sidecar.DaemonGitRepositoryMethods()...))
}

// methods with all but the reads refused under a harness before their handlers run.
func urGitHostGuardMethods(methods []*sidecar.DaemonMethod) []*sidecar.DaemonMethod {
	guarded := []*sidecar.DaemonMethod{}
	for _, method := range methods {
		if method.Name == sidecar.DaemonMethodGitHostsShow || method.Name == sidecar.DaemonMethodGitRepositoriesList {
			guarded = append(guarded, method)
			continue
		}
		copied := *method
		handler := method.Handler
		copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if urGitHostUnderHarness(ctx, call) {
				return nil, errUrGitHostUnderHarness
			}
			return handler(ctx, call)
		}
		guarded = append(guarded, &copied)
	}
	return guarded
}
