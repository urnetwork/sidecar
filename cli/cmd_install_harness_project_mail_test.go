// QD-1529: ur install-harness --project asks the mail and calendar ask on the terminal whatever the user install's
// default (DESIGN-COMPUTE §23.5), since a project's files are committed and also run where this device's gateway is
// not. Over cmd_gateway_install_test.go's fake daemon and temporary home.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A project install of Codex, made while a user install of the same ur makes the gateway Codex's default, asks the
// install's question before its own confirmation; its no leaves the three tools out of the project's config.toml and is
// sealed with the project's entry, the user install's seal untouched; the project's next install asks nothing.
func TestInstallHarnessProjectMailAskUnderGatewayDefault(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y", "n", "y")
	world.writeOwnCodexConfig()
	world.installCodexDefault()
	project := t.TempDir()
	world.cli.cwd = func() (string, error) { return project, nil }
	if code := world.run("install-harness", "codex", "--project"); code != urExitOk {
		t.Fatalf("the project's install: exit %d: %s", code, world.stderr.String())
	}
	text := world.ttyText()
	askAt := strings.Index(text, "May Codex read your mail and calendars through ur?")
	confirmAt := strings.LastIndex(text, "write these changes")
	if askAt < 0 || confirmAt < askAt || strings.Count(text, "May Codex read") != 1 {
		t.Fatalf("the ask:\n%s", text)
	}
	config, err := os.ReadFile(filepath.Join(project, ".codex", "config.toml"))
	if err != nil || !strings.Contains(string(config), `disabled_tools = ["calendar_list", "mail_list", "mail_read"]`) {
		t.Fatalf("the project's config.toml: %v\n%s", err, config)
	}
	seals, _, err := mcp.ReadHarnessSeals(world.state, world.cli.ingest.HarnessConfigByteCount)
	if err != nil || len(seals) != 2 {
		t.Fatalf("the seals: %+v %v", seals, err)
	}
	for _, seal := range seals {
		switch seal.ProjectDirectory {
		case "":
			if seal.MailAsk != mcp.McpHarnessMailUnasked || seal.Gateway == nil || !seal.Gateway.Default {
				t.Errorf("the user install's seal: answer %q, gateway %+v", seal.MailAsk, seal.Gateway)
			}
		case project:
			if seal.MailAsk != mcp.McpHarnessMailWithhold {
				t.Errorf("the project's seal: answer %q", seal.MailAsk)
			}
		default:
			t.Errorf("a seal for %q", seal.ProjectDirectory)
		}
	}
	// asked once
	if code := world.run("install-harness", "codex", "--project"); code != urExitOk {
		t.Fatalf("the project's next install: exit %d: %s", code, world.stderr.String())
	}
	if strings.Count(world.ttyText(), "May Codex read") != 1 || !strings.Contains(world.stdout.String(), "nothing to change") {
		t.Errorf("the project's next install:\n%s\n%s", world.ttyText(), world.stdout.String())
	}
}
