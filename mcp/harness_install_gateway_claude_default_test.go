//go:build !js && !ios && !android && !sdk_mobile_bind

// Claude Code's gateway default against settings files as people keep them: every key merged and sealed, and the file
// byte for byte as it stood once ur is out again.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Installs the gateway as Claude Code's default over settings, "" for no file.
func testClaudeDefaultInstall(t *testing.T, settings string) *HarnessInstallArgs {
	t.Helper()
	args := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
	args.Gateway = testClaudeGatewayTemplate().gateway
	args.Gateway.Default = true
	if settings != "" {
		if err := harnessWriteFile(claudeSettingsPath(args.Home), []byte(settings), 0o600, true); err != nil {
			t.Fatal(err)
		}
	}
	return args
}

func TestClaudeDefaultThenUninstallRestoresExactly(t *testing.T) {
	for name, settings := range map[string]string{
		"no file":       "",
		"empty object":  "{}\n",
		"no newline":    `{"theme":"dark"}`,
		"own helper":    "{\n  \"apiKeyHelper\": \"/opt/keys/mine --now\", \"permissions\": {\"deny\": [\"Bash\"]}\n}\n",
		"own rule":      "{\n\t\"permissions\": {\n\t\t\"deny\": [\n\t\t\t\"WebSearch\",\n\t\t\t\"Read(.env)\"\n\t\t]\n\t}\n}\n",
		"empty lists":   "{\n  \"permissions\": {\"deny\": [ ], \"allow\": []},\n  \"env\": { }\n}\n",
		"own provider":  "{\n    \"env\": {\n        \"ANTHROPIC_BASE_URL\": \"https://models.example\",\n        \"EDITOR\": \"vi\",\n        \"CLAUDE_CODE_ATTRIBUTION_HEADER\": \"1\"\n    }\n}\n",
		"with comments": "{\n  // mine\n  \"env\": {\n    \"EDITOR\": \"vi\", // always\n  },\n  \"permissions\": {\n    \"deny\": [\n      \"Bash\", // never\n    ],\n  },\n}\n",
	} {
		args := testClaudeDefaultInstall(t, settings)
		original := testAgyTree(t, args.Home)
		testInstallHarness(t, args)
		var written struct {
			ApiKeyHelper string
			Env          map[string]string
			Permissions  struct{ Deny []string }
		}
		installed := testGatewayRead(t, claudeSettingsPath(args.Home))
		if !strings.Contains(settings, "//") {
			if err := json.Unmarshal([]byte(installed), &written); err != nil {
				t.Fatalf("%s: %v in:\n%s", name, err, installed)
			}
			if !strings.Contains(written.ApiKeyHelper, "gateway token --harness claude") || !slices.Contains(written.Permissions.Deny, "WebSearch") ||
				written.Env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:30123" || written.Env["CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK"] != "1" ||
				written.Env["CLAUDE_CODE_ATTRIBUTION_HEADER"] != "0" {
				t.Errorf("%s: the default is not Claude Code's own:\n%s", name, installed)
			}
		}
		if testHarnessChanged(t, testHarnessCheck(args.StateDirectory), claudeHookHarness, "") {
			t.Errorf("%s: the default reads changed as written", name)
		}
		if err := InspectClaudeGatewayOverlay(args.Home, args.UrPath, args.StateDirectory, args.Instance, args.Ingest); err != nil {
			t.Errorf("%s: ur claude would not start beside the default: %v", name, err)
		}
		// a later install keeps what the first one replaced
		testInstallHarness(t, args)
		if again := testGatewayRead(t, claudeSettingsPath(args.Home)); again != installed {
			t.Errorf("%s: installing again changed the file:\n%s", name, again)
		}
		plan := testSealRemoval(t, args)
		if err := plan.Write(); err != nil || !plan.GatewayRemoved {
			t.Fatalf("%s: remove the install: %v", name, err)
		}
		if changed := testAgyChangedPaths(original, testAgyTree(t, args.Home)); 0 < len(changed) {
			t.Errorf("%s: not restored, %v:\n%s\nwant:\n%s", name, changed, testGatewayRead(t, claudeSettingsPath(args.Home)), settings)
		}
		if _, err := os.Stat(harnessGatewayReplacedPath(args.StateDirectory, claudeHookHarness)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the replaced values stay: %v", name, err)
		}
	}
}

// Taking only the gateway out leaves the install as one without --gateway, at a models key changed since.
func TestClaudeDefaultFollowsTheModelsKey(t *testing.T) {
	settings := "{\n  \"env\": {\"ANTHROPIC_DEFAULT_OPUS_MODEL\": \"mine\"},\n  \"model\": \"opus\"\n}\n"
	plain := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
	if err := harnessWriteFile(claudeSettingsPath(plain.Home), []byte(settings), 0o600, true); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, plain)
	args := testClaudeDefaultInstall(t, settings)
	testInstallHarness(t, args)
	wrote, err := RefreshHarnessGateway(t.Context(), &HarnessGatewayRefreshArgs{Harness: claudeHookHarness, StateDirectory: args.StateDirectory, Ingest: args.Ingest,
		Render: func(_ context.Context, _ string, sealed *HarnessGateway) (*HarnessGateway, error) {
			sealed.Tiers[sidecar.HarnessModelsTierOpus] = sealed.Models[1].Name
			return sealed, nil
		}})
	if err != nil || !wrote {
		t.Fatalf("the changed key was not rendered: %v, %v", wrote, err)
	}
	if refreshed := testGatewayRead(t, claudeSettingsPath(args.Home)); strings.Count(refreshed, args.Gateway.Models[1].Name) != 2 {
		t.Fatalf("the default names another model than the key:\n%s", refreshed)
	}
	plan, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{Harness: claudeHookHarness, Instance: args.Instance, Home: args.Home,
		StateDirectory: args.StateDirectory, UrPath: args.UrPath, Ingest: args.Ingest})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	if got, want := testGatewayRead(t, claudeSettingsPath(args.Home)), testGatewayRead(t, claudeSettingsPath(plain.Home)); got != want {
		t.Errorf("the settings without the gateway:\n%s\nwant:\n%s", got, want)
	}
	if testHarnessChanged(t, testHarnessCheck(args.StateDirectory), claudeHookHarness, "") {
		t.Error("the install without the gateway reads changed")
	}
}

// An edit of one of the default's entries is a changed config, and nothing is taken out over it.
func TestClaudeDefaultEditReadsChanged(t *testing.T) {
	args := testClaudeDefaultInstall(t, "{}\n")
	testInstallHarness(t, args)
	for _, edit := range [][2]string{
		{"http://127.0.0.1:30123", "https://models.example"},
		{`"WebSearch"`, `"WebFetch"`},
		{"gateway token", "gateway tokens"},
	} {
		before := testGatewayRead(t, claudeSettingsPath(args.Home))
		testHarnessEdit(t, claudeSettingsPath(args.Home), edit[0], edit[1])
		if !testHarnessChanged(t, testHarnessCheck(args.StateDirectory), claudeHookHarness, "") {
			t.Errorf("%s edited to %s does not read changed", edit[0], edit[1])
		}
		if plan, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{Harness: claudeHookHarness, Instance: args.Instance, Home: args.Home,
			StateDirectory: args.StateDirectory, UrPath: args.UrPath, Ingest: args.Ingest}); err == nil || plan != nil {
			t.Errorf("%s edited to %s is taken out", edit[0], edit[1])
		}
		if err := harnessWriteFile(filepath.Clean(claudeSettingsPath(args.Home)), []byte(before), 0o600, true); err != nil {
			t.Fatal(err)
		}
	}
}
