// The methods ur daemon registers against the core's table of what each gives and what holds an agent's shell off it
// (sidecar.DaemonMethodRuleOf): each has a row, whose confirmation is the method's own, and no row stands for a method
// that is gone.

package cli

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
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
	// registered beside them: the daemon's own end, the desktop app's background switch, the gateway's, the sign-in edge's, the MCP server's
	// hook, the telemetry's, the support log's, ur bash's and an agent's run on another device
	beside := []string{
		urMethodBackground, urMethodBackgroundSet, urMethodDaemonEnd,
		"gateway.fronts", "gateway.grants", "gateway.key", "gateway.run_token", "gateway.status", "gateway.token", "hook.event",
		"human.bash", "plan.gateway", "ssh.run_command", "status.telemetry", "support.export", "support.logs", "telemetry.reload",
	}
	for _, name := range sidecar.DaemonMethodRuleNames() {
		if !registered[name] && !slices.Contains(beside, name) {
			t.Errorf("%s has a row, and ur daemon registers no such method", name)
		}
	}
}

// Who reaches what in a Team is the person's alone, by whichever method it's told: an agent's shell reads none of them.
func TestWhoReachesWhatIsThePersonsAlone(t *testing.T) {
	for _, method := range []string{
		"acl.push.plan", "acl.source", "listeners.ask_access", "listeners.cancel_access", "listeners.plan_access", "team.access", "team.access.check",
		"team.access.edit.plan", "team.access.sessions.plan", "team.access.taken.see", "team.roles.plan",
	} {
		if !sidecar.DaemonMethodRefusesAgents(method) {
			t.Errorf("%s answers an agent's shell", method)
		}
	}
}

// What an agent does through an outward tool waits for the person (§16.5), and the daemon's methods for the same act take
// their caller for the person. So each outward tool names those methods here, and every one is refused to an agent's
// shell; a tool the daemon has no method for says so.
func TestAnOutwardToolsMethodsRefuseAnAgentsShell(t *testing.T) {
	methods := map[string][]string{
		"mail_alias_create": {"burner.create", "id.create"},
		"mail_alias_delete": {"burner.burn", "burner.pause", "burner.rotate", "id.rm"},
		"socket_listen":     {"share.add", "socket.dial", "socket.listen"},
		"tls_publish":       {"tls.publish"},
		"bridge_forward":    {"bridge.forward"},
		"bridge_expose":     {"bridge.expose"},
		"directory_request": {"directory.request"},
		"enclave_create":    {"cloud.create", "enclave.again", "enclave.launch"},
		"enclave_start":     {"cloud.start"},
		"enclave_delete":    {"cloud.delete", "cloud.stop"},
		"support_send":      {"support.send"},
		// no method of the daemon's sets a DNS record or writes an event
		"dns_set": {}, "dns_delete": {}, "calendar_add": {}, "calendar_update": {}, "calendar_delete": {},
	}
	outward := mcp.McpOutwardToolNames()
	for _, tool := range outward {
		if _, ok := methods[tool]; !ok {
			t.Errorf("the outward tool %s names no method here: which of the daemon's does the same, and is it refused to an agent's shell?", tool)
		}
	}
	for tool, names := range methods {
		if !slices.Contains(outward, tool) {
			t.Errorf("%s is no outward tool", tool)
		}
		for _, name := range names {
			if !sidecar.DaemonMethodRefusesAgents(name) {
				t.Errorf("an agent's shell may call %s, which does what its tool %s asks the person for", name, tool)
			}
		}
	}
	// what a raised budget lets an agent spend has no tool at all
	if !sidecar.DaemonMethodRefusesAgents("compute.budget.raise") {
		t.Error("an agent's shell may raise a budget")
	}
	// its handler refuses an agent any model but one on this device, which a text may have to stay on (COMPUTE 25.10;
	// the root's TestDaemonInferRunGivesAnAgentLocalModelsAlone)
	if sidecar.DaemonMethodRefusesAgents(sidecar.DaemonMethodInferRun) {
		t.Error("an agent's shell can't ask a model on this device")
	}
}
