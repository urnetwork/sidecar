//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The own keys' methods on a daemon with an agent's rules, which the Windows tests don't have.

package sidecar

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// The daemon's dispatch refuses an agent's shell each of these methods before its handler runs, the reads too, and lets
// the person's own terminal through to it (daemon_method_rules.go).
func TestProviderKeyMethodsRuled(t *testing.T) {
	runs := &testContentRuns{}
	daemon := newTestRuledDaemon(t, runs)
	reached := map[string]int{}
	args := &ProviderKeyDaemonArgs{UnderHarness: func(ctx context.Context, call *DaemonCall) bool { return false }, Processes: testProviderKeyProcesses()}
	methods := args.Methods()
	for _, method := range methods {
		rule, ruled := DaemonMethodRuleOf(method.Name)
		if !ruled || rule&methodPersonOnly == 0 || rule.Confirms() != method.Confirm {
			t.Errorf("%s has the row %b, %t", method.Name, rule, ruled)
		}
		counted := *method
		counted.Network = false
		counted.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
			reached[method.Name] += 1
			return struct{}{}, nil
		}
		if err := daemon.RegisterMethod(&counted); err != nil {
			t.Fatal(err)
		}
	}
	for _, runs.under = range []bool{true, false} {
		for _, method := range methods {
			response := dispatchTestFrom(daemon, DaemonModeControl, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"ur_confirmed":%t}`, method.Name, method.Confirm), 10)
			held := response.Error != nil && strings.HasPrefix(response.Error.Message, ErrDaemonMethodPersonOnly.Error())
			if held != runs.under || (reached[method.Name] == 1) == runs.under {
				t.Errorf("%s, under a harness %t: %+v, reached %d times", method.Name, runs.under, response.Error, reached[method.Name])
			}
		}
	}
}
