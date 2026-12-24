// The methods ur daemon registers against the core's table of what each gives and what holds an agent's shell off it
// (sidecar.DaemonMethodRuleOf): each has a row, whose confirmation is the method's own, and no row stands for a method
// that is gone.

package main

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestDaemonMethodsHaveTheirRules(t *testing.T) {
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {})
	// the bridge's, the discovery's and the tun's methods are registered where the daemon has bridges alone
	bridges := newUrBridgeDaemon(t.Context(), &urBridgeDaemonArgs{Log: sidecar.NewNoopLogger()})
	registered := map[string]bool{}
	for _, method := range urDaemonMethods("default", &urDaemonNetwork{daemon: started.daemon, bridges: bridges, tuning: newUrTuning(shortTestDirectory(t))}, osKeyStoreKeyFile, nil) {
		registered[method.Name] = true
		rule, ok := sidecar.DaemonMethodRuleOf(method.Name)
		if !ok {
			t.Errorf("%s has no row in the core's daemon_method_rules.go: say what it gives and what holds an agent's shell off", method.Name)
			continue
		}
		if rule.Confirms() != method.Confirm {
			t.Errorf("%s: Confirm is %t, and its row says %t", method.Name, method.Confirm, rule.Confirms())
		}
	}
	// registered beside them: the desktop app's background switch, the gateway's, the sign-in edge's, the MCP server's
	// hook, the telemetry's, the support log's and an agent's run on another device
	beside := []string{
		urMethodBackground, urMethodBackgroundSet,
		"gateway.fronts", "gateway.grants", "gateway.key", "gateway.run_token", "gateway.status", "gateway.token", "hook.event",
		"plan.gateway", "ssh.run_command", "status.telemetry", "support.export", "support.logs", "telemetry.reload",
	}
	for _, name := range sidecar.DaemonMethodRuleNames() {
		if !registered[name] && !slices.Contains(beside, name) {
			t.Errorf("%s has a row, and ur daemon registers no such method", name)
		}
	}
}
