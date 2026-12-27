// ur daemon's connections methods (DESIGN-COMPUTE §15.1, §15.3, §25.5; CONN-M13-10): the root's
// DaemonConnectionMethods (oauth_daemon_methods.go), which ur connect, ur connections, ur disconnect and a remote-mode
// app's Connections() call, registered with every other control method, with those that connect, end, replace or reroute
// one (urConnectionsGuardedMethods) refused to a caller that has a harness process among its ancestors: a connection is
// the person's to make, end, replace or reroute, at their own terminal or in an app, never an agent's (§25.5's Who), and
// what a removed device could still sign in to is not an agent's to hide. The daemon reads the caller's ancestry from the
// peer's pid, which the caller cannot set. A harness of any network this daemon hosts counts, whichever the call is for. A
// caller the daemon cannot name is refused too, the closed reading. ur native-host relays none of these.

package cli

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar"
)

// What a guarded connections method answers a caller under a harness.
var errUrConnectionsUnderHarness = errors.New("only a person connects, disconnects or reroutes a service, not a program that an agent started")

// The methods a harness's process may not call.
var urConnectionsGuardedMethods = []string{
	sidecar.DaemonMethodConnectionsConnectCheck,
	sidecar.DaemonMethodConnectionsConnect,
	sidecar.DaemonMethodConnectionsDisconnect,
	sidecar.DaemonMethodConnectionsLeave,
	sidecar.DaemonMethodConnectionsEgress,
	// a run would answer its own card
	sidecar.DaemonMethodConnectionsAnswer,
	// a run would put away the person's reminder that a lost device could read an account
	sidecar.DaemonMethodConnectionsReplaceDismiss,
}

// Whether the call's process has a harness process of its network's runs among its ancestors; true where the daemon
// cannot name the caller or its network. A test replaces it.
var urConnectionsUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool {
	pid := urCallPid(call)
	if pid <= 0 || call.Sidecar == nil {
		return true
	}
	return call.Sidecar.HarnessAncestor(ctx, pid)
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urConnectionsMethods)
}

// The connections methods over target, the root's, guarded, where it hosts Sidecars; none for a target that hosts none.
func urConnectionsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	running, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return urConnectionsGuardMethods(sidecar.DaemonConnectionMethods(), func(ctx context.Context, call *sidecar.DaemonCall) bool {
		return urConnectionsUnderHarness(ctx, call) || urSupportUnderHarness(ctx, running.daemon, call)
	})
}

// methods with the guarded ones refused to a caller that is under a harness before their handlers run; the rest as they
// are.
func urConnectionsGuardMethods(methods []*sidecar.DaemonMethod, under func(ctx context.Context, call *sidecar.DaemonCall) bool) []*sidecar.DaemonMethod {
	guarded := []*sidecar.DaemonMethod{}
	for _, method := range methods {
		if !slices.Contains(urConnectionsGuardedMethods, method.Name) {
			guarded = append(guarded, method)
			continue
		}
		copied := *method
		handler := method.Handler
		copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if under(ctx, call) {
				return nil, errUrConnectionsUnderHarness
			}
			return handler(ctx, call)
		}
		guarded = append(guarded, &copied)
	}
	return guarded
}
