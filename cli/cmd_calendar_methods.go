// ur daemon's calendar link methods (DESIGN-COMPUTE §15.1, §15.3, §23.6; MAILCAL-M13-04): the root's
// DaemonCalendarMethods (calendar_daemon.go), which ur calendar link and a remote-mode app's Calendar() call, registered
// with every other control method, with calendar.link.check, set, rm and default refused to a caller that has a
// harness process among its ancestors: a link is the person's to save, remove or redirect, at their own terminal or in
// an app, never an agent's (§23.6's Who sets it), and the daemon reads the caller's ancestry from the peer's pid, which
// the caller cannot set. A caller the daemon cannot name is refused too, the closed reading. ur native-host relays
// none of these.

package main

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar"
)

// What a guarded calendar method answers a caller under a harness.
var errUrCalendarUnderHarness = errors.New("a calendar link is set, removed and made the default by a person, never under a harness process (§23.6)")

// The methods a harness's process may not call.
var urCalendarGuardedMethods = []string{
	sidecar.DaemonMethodCalendarLinkCheck,
	sidecar.DaemonMethodCalendarLinkSet,
	sidecar.DaemonMethodCalendarLinkRm,
	sidecar.DaemonMethodCalendarLinkDefault,
}

// Whether the call's process has a harness process of its network's runs among its ancestors; true where the daemon
// cannot name the caller or its network. A test replaces it.
var urCalendarUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool {
	pid := urCallPid(call)
	if pid <= 0 || call.Sidecar == nil {
		return true
	}
	return call.Sidecar.HarnessAncestor(ctx, pid)
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urCalendarMethods)
}

// The calendar methods over target, the root's, guarded, where it hosts Sidecars; none for a target that hosts none.
func urCalendarMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return urCalendarGuardMethods(sidecar.DaemonCalendarMethods())
}

// methods with the guarded ones refused under a harness before their handlers run; the rest as they are.
func urCalendarGuardMethods(methods []*sidecar.DaemonMethod) []*sidecar.DaemonMethod {
	guarded := []*sidecar.DaemonMethod{}
	for _, method := range methods {
		if !slices.Contains(urCalendarGuardedMethods, method.Name) {
			guarded = append(guarded, method)
			continue
		}
		copied := *method
		handler := method.Handler
		copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if urCalendarUnderHarness(ctx, call) {
				return nil, errUrCalendarUnderHarness
			}
			return handler(ctx, call)
		}
		guarded = append(guarded, &copied)
	}
	return guarded
}
