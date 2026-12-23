// GW-M13-02's ur claude (DESIGN-COMPUTE §8.8): the overlay installed by the real ur install claude --gateway parser and
// plan into a temporary home, its gateway inputs prepared in memory, then a fake claude on PATH, a /bin/sh script that
// writes down its arguments and environment, started by ur claude. Every path, model and key is synthetic.

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A fake claude in its own directory, put first on PATH, which writes its arguments one per line to args and its
// environment to env, then exits with code.
func testFakeClaude(t *testing.T, code string) (args string, env string) {
	t.Helper()
	directory := t.TempDir()
	args, env = filepath.Join(directory, "args"), filepath.Join(directory, "env")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + args + "'\nenv > '" + env + "'\nexit " + code + "\n"
	if err := os.WriteFile(filepath.Join(directory, "claude"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))
	return args, env
}

// Installs the gateway's Claude Code overlay for cli's instance through ur install's parser and plan.
func testInstallClaudeOverlay(t *testing.T, cli *urCli) {
	t.Helper()
	daemon := testClaudeGatewayCatalog()
	command := newUrInstallCommand(func(ctx context.Context, got *urCli, args *mcp.HarnessInstallArgs, network string, makeDefault bool) (*mcp.HarnessGateway, *urGatewayInstall, error) {
		tiers, models, _, err := urGatewayModels(args.Harness, daemon.settings, daemon.listing)
		if err != nil {
			return nil, nil, err
		}
		return &mcp.HarnessGateway{
			Port: daemon.port, NetworkId: testUrGatewayNetworkId, Agent: args.Agent,
			Tiers: tiers, Models: models, StreamIdleTimeoutMillis: sidecar.DefaultGatewaySettings().HarnessStreamIdleTimeout.Milliseconds(),
		}, nil, nil
	})
	if code := cli.runCommand(t.Context(), command, []string{"install", "claude", "--gateway", "--network=testnet"}); code != urExitOk {
		t.Fatalf("install exit %d, %s", code, cli.stderr)
	}
}

// ur claude starts the claude on PATH with --settings naming the sealed overlay first and the person's arguments as
// given after it, without the overlay's variables or another credential in its environment, and exits with its code;
// an overlay edited since the install, or none, starts nothing.
func TestUrClaudePassesSettings(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	cli, _ := newTestClaudeGatewayCli(t, home, state, "yes")
	cli.ingest.ModelCalls = false
	cli.instance = "test"
	testInstallClaudeOverlay(t, cli)
	overlay := mcp.ClaudeGatewaySettingsPath(home)
	installed := readTestClaudeGatewayFile(t, overlay)

	args, env := testFakeClaude(t, "7")
	t.Setenv("ANTHROPIC_API_KEY", "synthetic-anthropic-key")
	t.Setenv("ANTHROPIC_BASE_URL", "http://192.0.2.1:9")
	t.Setenv("CLAUDE_CODE_MAX_CONTEXT_TOKENS", "1000000")
	t.Setenv("CLAUDE_CODE_USE_BEDROCK", "1")
	t.Setenv("UR_TEST_CLAUDE_KEPT", "kept")
	person := []string{"-p", "list the files", "--resume", "--model", "opus"}
	if code := cli.main(t.Context(), append([]string{"ur", "--instance=test", "claude"}, person...)); code != 7 {
		t.Fatalf("ur claude exited %d, not claude's 7: %s", code, cli.stderr)
	}
	got := strings.Split(strings.TrimSuffix(string(readTestClaudeGatewayFile(t, args)), "\n"), "\n")
	if want := append([]string{"--settings", overlay}, person...); !slices.Equal(got, want) {
		t.Errorf("claude's arguments %q, want %q", got, want)
	}
	environment := strings.Split(string(readTestClaudeGatewayFile(t, env)), "\n")
	for _, name := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_MAX_CONTEXT_TOKENS", "CLAUDE_CODE_USE_BEDROCK"} {
		if slices.ContainsFunc(environment, func(entry string) bool { return strings.HasPrefix(entry, name+"=") }) {
			t.Errorf("claude inherited %s", name)
		}
	}
	if !slices.Contains(environment, "UR_TEST_CLAUDE_KEPT=kept") {
		t.Error("claude lost the rest of the environment")
	}
	if string(readTestClaudeGatewayFile(t, overlay)) != string(installed) {
		t.Error("the launch changed the overlay")
	}

	// an overlay edited since the install starts nothing
	if err := os.Remove(args); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(installed), "WebSearch", "Read", 1)
	if err := os.WriteFile(overlay, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := cli.main(t.Context(), []string{"ur", "--instance=test", "claude"}); code != urExitFailed ||
		!strings.Contains(cli.stderr.(*bytes.Buffer).String(), "install claude --gateway") {
		t.Fatalf("an edited overlay: exit %d, %s", code, cli.stderr)
	}
	if _, err := os.Lstat(args); err == nil {
		t.Error("claude ran with an edited overlay")
	}

	// no overlay at all, in another home, starts nothing
	other, _ := newTestClaudeGatewayCli(t, t.TempDir(), t.TempDir())
	other.instance = "test"
	if code := other.main(t.Context(), []string{"ur", "--instance=test", "claude"}); code != urExitFailed {
		t.Fatalf("no overlay: exit %d, %s", code, other.stderr)
	}
	if _, err := os.Lstat(args); err == nil {
		t.Error("claude ran with no overlay")
	}
}

// The launch's environment drops exactly the listed names, whatever their values, and keeps every other entry; what
// Claude Code starts carries ur's mark.
func TestUrClaudeEnvironmentDropsOnlyTheOverlays(t *testing.T) {
	base := []string{"HOME=/home/synthetic", "ANTHROPIC_AUTH_TOKEN=synthetic", "ANTHROPIC_BASE_URL=", "ANTHROPIC_BASE_URL_EXTRA=kept",
		"CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK=0", "PATH=/usr/bin"}
	got := urClaudeEnvironment(base)
	if want := []string{"HOME=/home/synthetic", "ANTHROPIC_BASE_URL_EXTRA=kept", "PATH=/usr/bin", "UR_AGENT=1"}; !slices.Equal(got, want) {
		t.Errorf("environment %q, want %q", got, want)
	}
}
