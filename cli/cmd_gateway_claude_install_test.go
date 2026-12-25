// The real command parser and plan, with an in-memory catalog and grant.
// The daemon, unit manager and provider are never contacted.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// One catalog entry serves two named tiers. The legacy mapping must stay opaque.
func testClaudeGatewayCatalog() *testUrGatewayDaemon {
	daemon := newTestUrGatewayDaemon()
	daemon.settings.Harness = map[string]map[string]string{
		"claude":      {"opus": "chutes-kimi-k3-tee-high", "sonnet": "engy-glm-5.2-high", "haiku": "engy-glm-5.2-high"},
		"claude-code": {"opus": "legacy", "sonnet": "legacy", "haiku": "legacy"},
	}
	return daemon
}

func TestClaudeGatewayInstallAndRemove(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestClaudeGatewayCli(t, home, state, "n", "yes", "yes")
	cli.ingest.ModelCalls = false
	cli.instance = "test"
	daemon := testClaudeGatewayCatalog()
	requests := 0
	command := newUrInstallCommand(func(ctx context.Context, got *urCli, args *mcp.HarnessInstallArgs, network string, makeDefault bool) (*mcp.HarnessGateway, *urGatewayInstall, error) {
		requests++
		if got != cli || args.Harness != "claude" || args.Agent != "builder" || args.Instance != cli.instance || args.ProjectDirectory != "" ||
			args.Home != home || args.StateDirectory != state || args.UrPath != testUrGatewayUrPath || network != "testnet" || makeDefault {
			t.Fatal("the gateway received another install scope")
		}
		tiers, models, disclosures, err := urGatewayModels(args.Harness, daemon.settings, daemon.listing)
		if err != nil || len(tiers) != 3 || len(models) != 2 || !slices.Equal(disclosures, []string{"inference:chutes", "inference:engy"}) {
			t.Fatalf("models %v, tiers %v, disclosures %v, error %v", models, tiers, disclosures, err)
		}
		return &mcp.HarnessGateway{
			Port: daemon.port, NetworkId: testUrGatewayNetworkId, Agent: args.Agent,
			Tiers: tiers, Models: models, StreamIdleTimeoutMillis: sidecar.DefaultGatewaySettings().HarnessStreamIdleTimeout.Milliseconds(),
		}, &urGatewayInstall{grant: &sidecar.GatewayGrant{GrantId: sidecar.NewId(), Harness: "claude", AgentLabel: args.Agent}}, nil
	})
	if registered := urCommands["install"]; registered == nil || registered.usage != command.usage {
		t.Fatal("install is not the registered parser")
	}
	run := func() {
		t.Helper()
		if code := cli.runCommand(t.Context(), command, []string{"install", "claude", "--gateway", "--network=testnet", "--agent=builder"}); code != urExitOk {
			t.Fatalf("exit %d, %s", code, cli.stderr)
		}
	}
	run()
	for _, dir := range []string{home, state} {
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatalf("declined plan changed %s, %v", dir, err)
		}
	}
	if !strings.Contains(tty.written.String(), "ur-settings.json") || !strings.Contains(tty.written.String(), "nothing written") {
		t.Fatal("missing preview or refusal")
	}
	run()
	if err := mcp.InspectClaudeGatewayOverlay(home, testUrGatewayUrPath, state, cli.instance, cli.ingest); err != nil {
		t.Fatal(err)
	}
	path := mcp.ClaudeGatewaySettingsPath(home)
	var overlay struct {
		APIKeyHelper string
		Env          map[string]string
		Permissions  struct{ Deny []string }
	}
	if err := json.Unmarshal(readTestClaudeGatewayFile(t, path), &overlay); err != nil {
		t.Fatal(err)
	}
	if overlay.Env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] != "65536" || overlay.Env["CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK"] != "1" ||
		overlay.Env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:30123" || !slices.Equal(overlay.Permissions.Deny, []string{"WebSearch"}) ||
		!strings.Contains(overlay.APIKeyHelper, testUrGatewayNetworkId.String()) || strings.Contains(overlay.APIKeyHelper, "claude-code") {
		t.Fatal("installed gateway settings do not match the live catalog and grant")
	}
	own := filepath.Join(home, ".claude", "settings.json")
	before := readTestClaudeGatewayFile(t, own)
	if bytes.Contains(before, []byte("ANTHROPIC_BASE_URL")) || bytes.Contains(before, []byte("apiKeyHelper")) {
		t.Fatal("overlay leaked into the user's defaults")
	}
	run()
	if requests != 3 || strings.Count(tty.written.String(), "[y/N]") != 2 || !strings.Contains(tty.written.String(), "nothing to change") {
		t.Fatal("reinstall was not idempotent")
	}
	if code := cli.main(t.Context(), []string{"ur", "--instance=test", "uninstall", "claude", "--gateway"}); code != urExitOk {
		t.Fatalf("uninstall exit %d, %s", code, cli.stderr)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || !bytes.Equal(readTestClaudeGatewayFile(t, own), before) {
		t.Fatal("gateway removal lost ordinary settings or retained overlay")
	}
	var seal mcp.HarnessSeal
	if err := json.Unmarshal(readTestClaudeGatewayFile(t, filepath.Join(state, "harness", "claude.json")), &seal); err != nil || seal.Gateway != nil || seal.Harness != "claude" || seal.Agent != "builder" {
		t.Fatalf("ordinary install was not resealed, error %v", err)
	}
	if !strings.Contains(tty.written.String(), "none was revoked") {
		t.Fatal("the absent daemon's unresolved grant went unreported")
	}
}

func TestClaudeGatewayRejectsUnmappedOrIneligibleTier(t *testing.T) {
	for _, change := range []func(*testUrGatewayDaemon){
		func(d *testUrGatewayDaemon) { delete(d.settings.Harness, "claude") },
		func(d *testUrGatewayDaemon) { delete(d.settings.Harness["claude"], "haiku") },
		func(d *testUrGatewayDaemon) { d.listing.Entries[0].Unavailable = "revoked" },
		func(d *testUrGatewayDaemon) { d.listing.Entries[1].Tools = false },
		func(d *testUrGatewayDaemon) { d.settings.Allow = []string{} },
		func(d *testUrGatewayDaemon) { d.settings.Tiers = []sidecar.ModelTier{sidecar.ModelTierEnterprise} },
	} {
		daemon := testClaudeGatewayCatalog()
		change(daemon)
		if tiers, models, ids, err := urGatewayModels("claude", daemon.settings, daemon.listing); err == nil || tiers != nil || models != nil || ids != nil {
			t.Fatal("an invalid mapping produced install inputs")
		}
	}
}

func TestClaudeGatewayRefusesBeforeDaemon(t *testing.T) {
	for _, args := range [][]string{
		{"install", "claude", "--project", "--gateway"}, {"install", "claude", "--gateway", "--default"},
		{"install", "claude", "--gateway", "--cloud-key-file=/not-used"},
	} {
		cli, _, _ := newTestUrCli("")
		cli.stateDirectory = func(string) (string, error) { t.Fatal("looked up install state"); return "", nil }
		cli.socketPath = func(string) (string, error) { t.Fatal("looked for a daemon"); return "", nil }
		cli.openTty = func() (urTty, error) { t.Fatal("opened the terminal"); return nil, nil }
		if cli.main(t.Context(), append([]string{"ur", "--instance=test"}, args...)) == urExitOk {
			t.Fatalf("accepted %v", args)
		}
	}
}

// Old command words have no parser. The binary name is an exact registry lookup
// and an unknown name reaches neither the user's install nor the daemon.
func TestInstallUsesBinaryNamesOnly(t *testing.T) {
	for _, retired := range []string{"install-harness", "uninstall-harness"} {
		if urCommands[retired] != nil {
			t.Errorf("registered retired command %q", retired)
		}
	}
	for _, args := range [][]string{
		{"install", "claude-code"}, {"install", "claude-code", "--gateway"},
		{"uninstall", "claude-code", "--gateway"},
	} {
		cli, _, stderr := newTestUrCli("")
		cli.stateDirectory = func(string) (string, error) { t.Fatal("looked up state"); return "", nil }
		cli.socketPath = func(string) (string, error) { t.Fatal("looked up a daemon"); return "", nil }
		cli.openTty = func() (urTty, error) { t.Fatal("asked for confirmation"); return nil, nil }
		if code := cli.main(t.Context(), append([]string{"ur", "--instance=test"}, args...)); code != urExitFailed ||
			!strings.Contains(stderr.String(), mcp.ErrHarnessUnknown.Error()) {
			t.Fatalf("%v returned %d, %s", args, code, stderr)
		}
	}
}

func newTestClaudeGatewayCli(t *testing.T, home string, state string, answers ...string) (*urCli, *testTty) {
	t.Helper()
	cli, tty := newTestInstallHarnessCli(t, home, state, answers...)
	cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		return nil, os.ErrNotExist
	}
	cli.spawnDaemon = func([]string) error {
		t.Error("install tried to start a daemon")
		return errors.New("unexpected daemon spawn")
	}
	return cli, tty
}

// Reads an installed file in the test home or state directory.
func readTestClaudeGatewayFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}
