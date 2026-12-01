//go:build !js && !ios && !android && !sdk_mobile_bind

// QD-1529: a project install asks the mail and calendar ask (DESIGN-COMPUTE §23.5; harness_install_mail.go) whatever
// the user install's default, since a project's files are committed and also run where this device's gateway is not;
// and a user install is spared the ask only where it carries the gateway's default itself.

package mcp

import (
	"path/filepath"
	"strings"
	"testing"
)

// A project install of Codex made while a user install of the same ur made the gateway Codex's default asks the
// install's question, and each answer is sealed with the project's entry, a no leaving the three tools out of the
// project's config.toml; asked once, the project's next install asks nothing, and the user install, whose default
// stands, is asked nothing.
func TestInstallHarnessMailAskProjectUnderGatewayDefault(t *testing.T) {
	for _, answer := range []McpHarnessMailAnswer{McpHarnessMailWithhold, McpHarnessMailAllow} {
		home := testHarnessHome(t, codexHookHarness)
		state := t.TempDir()
		gateway := testHarnessGateway()
		gateway.Default = true
		testInstallHarness(t, testGatewayInstallArgs(home, state, gateway))
		if ask, err := HarnessMailAskOf(testHarnessArgs(codexHookHarness, home, state)); err != nil || ask != nil {
			t.Fatalf("%s: a user install under its own default asks: %+v %v", answer, ask, err)
		}

		project := t.TempDir()
		args := testHarnessArgs(codexHookHarness, home, state)
		args.ProjectDirectory = project
		ask, err := HarnessMailAskOf(args)
		if err != nil || ask == nil || ask.Name != "Codex" || !ask.LeavesOut {
			t.Fatalf("%s: the project install's ask: %+v %v", answer, ask, err)
		}
		args.Mail = answer
		if plan := testInstallHarness(t, args); plan.Seal.ProjectDirectory != project || plan.Seal.MailAsk != answer {
			t.Errorf("%s: the project's seal: directory %q, answer %q", answer, plan.Seal.ProjectDirectory, plan.Seal.MailAsk)
		}
		config := testGatewayRead(t, filepath.Join(project, ".codex", "config.toml"))
		if withheld := strings.Contains(config, `disabled_tools = ["calendar_list", "mail_list", "mail_read"]`); withheld != (answer == McpHarnessMailWithhold) {
			t.Errorf("%s: the project's config.toml leaves the tools out: %v\n%s", answer, withheld, config)
		}
		again := testHarnessArgs(codexHookHarness, home, state)
		again.ProjectDirectory = project
		if ask, err := HarnessMailAskOf(again); err != nil || ask != nil {
			t.Errorf("%s: the project's next install asks again: %+v %v", answer, ask, err)
		}
		if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, project) {
			t.Errorf("%s: the project's install reads changed", answer)
		}
	}
}

// A user install under another home than the one whose seal made the gateway the default carries no gateway (the
// gateway's install rule), so its model calls do not pass the gateway, and it is asked.
func TestInstallHarnessMailAskOtherHomeNotDefaulted(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	state := t.TempDir()
	gateway := testHarnessGateway()
	gateway.Default = true
	testInstallHarness(t, testGatewayInstallArgs(home, state, gateway))
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), state)
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Gateway() != nil {
		t.Fatalf("the gateway carried to another home: %+v", plan.Gateway())
	}
	if ask, err := HarnessMailAskOf(args); err != nil || ask == nil {
		t.Errorf("an install whose gateway is not carried asks nothing: %+v %v", ask, err)
	}
}
