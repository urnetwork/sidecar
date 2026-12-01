// ur uninstall-harness's mail and calendar ask (QD-1528; DESIGN-COMPUTE §23.5): the uninstall of a --gateway --default
// install, whose install asked nothing, asks the install's question on the terminal before its diff and its own
// confirmation, plans the answer into Codex's config.toml and seals it; one whose install was asked asks nothing; and
// with no terminal to ask on, nothing changes. Over cmd_gateway_install_test.go's fake daemon and temporary home.

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Writes a config.toml of the person's own into world's home.
func (self *testUrGatewayWorld) writeOwnCodexConfig() {
	self.t.Helper()
	config := filepath.Join(self.home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("# the person's own\nmodel = \"gpt-example\"\n"), 0o600); err != nil {
		self.t.Fatal(err)
	}
}

// Installs Codex's gateway settings in world as its default, its tier on Chutes' model, the tty answering the
// disclosures and the files.
func (self *testUrGatewayWorld) installCodexDefault() {
	self.t.Helper()
	self.daemon.stateLock.Lock()
	self.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	self.daemon.stateLock.Unlock()
	if code := self.run("install-harness", "codex", "--gateway", "--default"); code != urExitOk {
		self.t.Fatalf("install: exit %d: %s", code, self.stderr.String())
	}
}

// The one seal under world's state.
func (self *testUrGatewayWorld) seal() *mcp.HarnessSeal {
	self.t.Helper()
	seals, _, err := mcp.ReadHarnessSeals(self.state, self.cli.ingest.HarnessConfigByteCount)
	if err != nil || len(seals) != 1 {
		self.t.Fatalf("the seals: %+v %v", seals, err)
	}
	return seals[0]
}

// The grants the fake daemon revoked.
func (self *testUrGatewayWorld) revokedCount() int {
	self.daemon.stateLock.Lock()
	defer self.daemon.stateLock.Unlock()
	return len(self.daemon.revoked)
}

// The uninstall of a --gateway --default install, whose install asked nothing, asks the install's question once, naming
// Codex's own model and its label, before its own confirmation; the answer is in the diff, a no leaving mail_list,
// mail_read and calendar_list out of config.toml beside the person's own values restored, a yes leaving nothing out;
// the seal holds it, the grant is revoked, and a later install asks nothing and changes nothing.
func TestUninstallHarnessMailAskOnce(t *testing.T) {
	for _, answer := range []string{"n", "y"} {
		world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y", answer, "y")
		world.writeOwnCodexConfig()
		world.installCodexDefault()
		if strings.Contains(world.ttyText(), "May Codex read") || world.seal().MailAsk != mcp.McpHarnessMailUnasked {
			t.Fatalf("%s: the default's install asked:\n%s", answer, world.ttyText())
		}
		if code := world.run("uninstall-harness", "codex"); code != urExitOk {
			t.Fatalf("%s: uninstall: exit %d: %s", answer, code, world.stderr.String())
		}
		text := world.ttyText()
		askAt := strings.Index(text, "May Codex read your mail and calendars through ur?")
		confirmAt := strings.Index(text, "take the gateway's settings out of codex's files")
		if askAt < 0 || confirmAt < askAt || strings.Count(text, "May Codex read") != 1 || !strings.Contains(text, "label none") ||
			!strings.Contains(text, "OpenAI's") {
			t.Fatalf("%s: the ask:\n%s", answer, text)
		}
		withheld := answer == "n"
		if shown := strings.Contains(world.stdout.String(), `+disabled_tools = ["calendar_list", "mail_list", "mail_read"]`); shown != withheld {
			t.Errorf("%s: the diff leaves the tools out: %v\n%s", answer, shown, world.stdout.String())
		}
		config := world.file(".codex/config.toml")
		if !strings.Contains(config, "model = \"gpt-example\"\n") || strings.Contains(config, "model_provider") ||
			strings.Contains(config, `disabled_tools = ["calendar_list", "mail_list", "mail_read"]`) != withheld {
			t.Errorf("%s: config.toml after the uninstall:\n%s", answer, config)
		}
		want := mcp.McpHarnessMailAllow
		if withheld {
			want = mcp.McpHarnessMailWithhold
		}
		if seal := world.seal(); seal.MailAsk != want || seal.Gateway != nil {
			t.Errorf("%s: the seal: answer %q, gateway %+v", answer, seal.MailAsk, seal.Gateway)
		}
		if revoked := world.revokedCount(); revoked != 1 {
			t.Errorf("%s: %d grants revoked", answer, revoked)
		}
		// asked once
		if code := world.run("install-harness", "codex"); code != urExitOk {
			t.Fatalf("%s: a later install: exit %d: %s", answer, code, world.stderr.String())
		}
		if strings.Count(world.ttyText(), "May Codex read") != 1 || !strings.Contains(world.stdout.String(), "nothing to change") {
			t.Errorf("%s: a later install:\n%s\n%s", answer, world.ttyText(), world.stdout.String())
		}
	}
}

// An uninstall whose install was asked asks nothing: Codex installed with its answer no, then the gateway made its
// default, which carries the answer and asks nothing; the uninstall asks only for its confirmation, and the leave-out
// stays beside the person's own values restored.
func TestUninstallHarnessAnsweredInstallAsksNothing(t *testing.T) {
	world := newTestUrGatewayWorld(t, "n", "y", sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y", "y")
	world.writeOwnCodexConfig()
	if code := world.run("install-harness", "codex"); code != urExitOk {
		t.Fatalf("install: exit %d: %s", code, world.stderr.String())
	}
	world.installCodexDefault()
	if seal := world.seal(); seal.MailAsk != mcp.McpHarnessMailWithhold || seal.Gateway == nil || !seal.Gateway.Default {
		t.Fatalf("the default's install: answer %q, gateway %+v", seal.MailAsk, seal.Gateway)
	}
	if code := world.run("uninstall-harness", "codex"); code != urExitOk {
		t.Fatalf("uninstall: exit %d: %s", code, world.stderr.String())
	}
	if count := strings.Count(world.ttyText(), "May Codex read"); count != 1 {
		t.Errorf("asked %d times:\n%s", count, world.ttyText())
	}
	config := world.file(".codex/config.toml")
	if !strings.Contains(config, "model = \"gpt-example\"\n") || strings.Contains(config, "model_provider") ||
		!strings.Contains(config, `disabled_tools = ["calendar_list", "mail_list", "mail_read"]`) {
		t.Errorf("config.toml after the uninstall:\n%s", config)
	}
	if seal := world.seal(); seal.MailAsk != mcp.McpHarnessMailWithhold || seal.Gateway != nil {
		t.Errorf("the seal: answer %q, gateway %+v", seal.MailAsk, seal.Gateway)
	}
}

// With no terminal to ask on, the uninstall changes nothing, Codex's default staying the gateway, its files, seal and
// grant as they were, and its error says to run it at a terminal to be asked, as an install with no terminal writes
// nothing.
func TestUninstallHarnessMailAskNeedsTerminal(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y")
	world.writeOwnCodexConfig()
	world.installCodexDefault()
	defaulted := world.file(".codex/config.toml")
	world.cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := world.run("uninstall-harness", "codex"); code != urExitFailed {
		t.Fatalf("uninstall: exit %d", code)
	}
	if text := world.stderr.String(); !strings.Contains(text, "nothing changed") || !strings.Contains(text, "run it at a terminal to be asked") ||
		!strings.Contains(text, "this needs a terminal") {
		t.Errorf("stderr: %s", text)
	}
	if world.file(".codex/config.toml") != defaulted || world.file(".codex/ur.config.toml") == "" {
		t.Error("a file changed")
	}
	if seal := world.seal(); seal.Gateway == nil || seal.MailAsk != mcp.McpHarnessMailUnasked {
		t.Errorf("the seal: answer %q, gateway %+v", seal.MailAsk, seal.Gateway)
	}
	if revoked := world.revokedCount(); revoked != 0 {
		t.Errorf("%d grants revoked", revoked)
	}
}
