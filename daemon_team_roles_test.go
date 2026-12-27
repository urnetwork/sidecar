//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// Nobody but a person's own confirmed control session changes a role, its rights or its entry in the rules, turns the
// Team's own roles on, or signs another admin's change, and
// no other session reads the plan: an agent's MCP session and a harness's hook are refused by each method, whatever they
// say of a confirmation. ur daemon gives an MCP session to its MCP server, which has none of these methods; this is the
// daemon's own answer to one that would reach it.
func TestNoAgentsSessionChangesARoleOrItsRights(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	methods := slices.Concat(DaemonTeamRoleMethods(daemon), DaemonTeamRightsMethods(daemon), DaemonTeamRulesMethods(func() []DaemonNetwork { return nil }))
	plans := []string{DaemonMethodTeamRolesPlan, DaemonMethodTeamRightsPlan, DaemonMethodTeamRulesPlan, DaemonMethodTeamRolesOnPlan}
	for _, method := range methods {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
		if method.Confirm == slices.Contains(plans, method.Name) {
			t.Errorf("%s: confirmed %t", method.Name, method.Confirm)
		}
		for _, mode := range []string{DaemonModeMcp, DaemonModeHook, DaemonModeControl} {
			if !method.Confirm {
				// the handler's own refusal, before it reads the network
				if _, err := method.Handler(context.Background(), &DaemonCall{daemon: daemon, Hello: &DaemonHello{Mode: mode}, Params: []byte(`{"role":7}`)}); errors.Is(err, ErrSidecarActMode) != (mode != DaemonModeControl) || err == nil {
					t.Errorf("%s from %s: %v", method.Name, mode, err)
				}
				continue
			}
			confirmed := `,"ur_confirmed":true`
			if mode == DaemonModeControl {
				confirmed = ""
			}
			response := dispatchTest(daemon, mode, `{"jsonrpc":"2.0","id":1,"method":"`+method.Name+`","params":{}`+confirmed+`}`)
			if response == nil || response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
				t.Errorf("%s from %s: %+v", method.Name, mode, response)
			}
		}
	}
}
