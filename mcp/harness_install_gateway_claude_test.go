//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

func testClaudeGatewayTemplate() *harnessTemplate {
	gateway := testHarnessGateway()
	gateway.Models = slices.Insert(gateway.Models, 1, &HarnessGatewayModel{
		Name: "chutes-kimi-k3-tee-medium", ContextWindow: 65536, Tools: true, Effort: "medium",
	})
	gateway.Tiers = map[string]string{
		sidecar.HarnessModelsTierOpus:   gateway.Models[0].Name,
		sidecar.HarnessModelsTierSonnet: gateway.Models[1].Name,
		sidecar.HarnessModelsTierHaiku:  gateway.Models[2].Name,
	}
	return &harnessTemplate{harness: claudeHookHarness, urPath: testHarnessUrPath, gateway: gateway}
}

func TestClaudeSettingsGolden(t *testing.T) {
	home := t.TempDir()
	own := filepath.Join(home, ".claude", "settings.json")
	before := []byte("{\n  \"apiKeyHelper\": \"mine\", \"permissions\": {\"deny\": [\"Bash\"]}\n}\n")
	if err := harnessWriteFile(own, before, 0o600, true); err != nil {
		t.Fatal(err)
	}
	adapter := &claudeInstallAdapter{}
	files := adapter.gatewayFiles(home)
	if len(files) != 1 || files[0].path != filepath.Join(home, ".claude", "ur-settings.json") || files[0].mode != 0o600 {
		t.Fatalf("unexpected Claude gateway files: %+v", files)
	}
	file := files[0]
	template := testClaudeGatewayTemplate()
	ingest := sidecar.DefaultSidecarSettings().Ingest
	content, err := harnessApplyTemplate(file, nil, template, ingest)
	if err != nil {
		t.Fatal(err)
	}
	if err := harnessWriteFile(file.path, content, file.mode, true); err != nil {
		t.Fatal(err)
	}
	testGatewayInstallGolden(t, home, "claude_ur-settings.json", testGatewayRead(t, file.path))
	if testGatewayRead(t, own) != string(before) {
		t.Fatal("the gateway changed the user's settings")
	}
	if edit, err := file.kind.nextEdit(content, template, ingest.HarnessConfigDepthCount); err != nil || edit != nil {
		t.Fatalf("unexpected second edit: %v, %v", edit, err)
	}

	// The same template and read-back hashes the install seal uses must
	// disagree after even a one-byte change to QD-1525's retry guard.
	hashes, err := harnessTemplateHashes(files, template)
	if err != nil {
		t.Fatal(err)
	}
	const flag = "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK"
	edited := bytes.Replace(content, []byte(flag+`": "1"`), []byte(flag+`": "0"`), 1)
	for i, data := range [][]byte{content, edited} {
		entries, err := file.kind.extract(data, template, ingest.HarnessConfigDepthCount)
		if err != nil {
			t.Fatal(err)
		}
		got, err := harnessEntriesSha256(entries)
		if err != nil || (got == hashes[0]) != (i == 0) {
			t.Fatalf("overlay hash match after edit=%t: %t, %v", i == 1, got == hashes[0], err)
		}
	}
}

func TestSmallerWindowWritten(t *testing.T) {
	for _, pair := range []struct {
		opus, sonnet int64
		want         string
	}{
		{262144, 131072, "131072"},
		{98304, 131072, "98304"},
		{65536, 65536, "65536"},
	} {
		template := testClaudeGatewayTemplate()
		template.gateway.Models[0].ContextWindow = pair.opus
		template.gateway.Models[1].ContextWindow = pair.sonnet
		template.gateway.Models[2].ContextWindow = 4096
		content, err := claudeGatewaySettings(template)
		if err != nil {
			t.Fatal(err)
		}
		var settings struct {
			Env map[string]string
		}
		if err := json.Unmarshal(content, &settings); err != nil {
			t.Fatal(err)
		}
		if got := settings.Env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"]; got != pair.want {
			t.Errorf("opus %d, sonnet %d, haiku 4096: got %q, want %q", pair.opus, pair.sonnet, got, pair.want)
		}
	}
}

func TestClaudeGatewayHelperQuoting(t *testing.T) {
	template := testClaudeGatewayTemplate()
	template.urPath = "/opt/Alice's apps/$HOME/ur"
	template.gateway.Agent = "builder"
	template.instance = "other"
	template.gateway.Tiers[sidecar.HarnessModelsTierSonnet] = template.gateway.Models[0].Name
	template.gateway.Models = slices.Delete(template.gateway.Models, 1, 2)
	content, err := claudeGatewaySettings(template)
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		APIKeyHelper string
		Env          map[string]string
	}
	if err := json.Unmarshal(content, &settings); err != nil {
		t.Fatal(err)
	}
	want := []string{template.urPath, "gateway", "token", "--harness", "claude", "--agent", "builder",
		"--network", testGatewayNetworkId.String(), "--instance", "other"}
	if got := harnessShellWords(settings.APIKeyHelper); !slices.Equal(got, want) {
		t.Fatalf("helper words %q, want %q", got, want)
	}
	if settings.Env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] != "131072" ||
		settings.Env["ANTHROPIC_DEFAULT_SONNET_MODEL"] != template.gateway.Models[0].Name {
		t.Fatal("two tiers sharing one catalog entry rendered incorrectly")
	}
}

func TestClaudeGatewaySettingsRefused(t *testing.T) {
	for name, change := range map[string]func(*harnessTemplate){
		"legacy harness": func(s *harnessTemplate) { s.harness = "claude-code" },
		"relative path":  func(s *harnessTemplate) { s.urPath = "ur" },
		"helper newline": func(s *harnessTemplate) { s.urPath += "\nfoo" },
		"invalid agent":  func(s *harnessTemplate) { s.gateway.Agent = "bad label" },
		"no gateway":     func(s *harnessTemplate) { s.gateway = nil },
		"default":        func(s *harnessTemplate) { s.gateway.Default = true },
		"port":           func(s *harnessTemplate) { s.gateway.Port = 65536 },
		"grant":          func(s *harnessTemplate) { s.gateway.NetworkId = sidecar.Id{} },
		"missing tier":   func(s *harnessTemplate) { delete(s.gateway.Tiers, "opus") },
		"extra tier":     func(s *harnessTemplate) { s.gateway.Tiers["model"] = s.gateway.Models[0].Name },
		"unknown model":  func(s *harnessTemplate) { s.gateway.Tiers["haiku"] = "local-other-off" },
		"unknown window": func(s *harnessTemplate) { s.gateway.Models[0].ContextWindow = 0 },
		"toolless":       func(s *harnessTemplate) { s.gateway.Models[2].Tools = false },
		"nil entry":      func(s *harnessTemplate) { s.gateway.Models[1] = nil },
		"duplicate":      func(s *harnessTemplate) { s.gateway.Models[1] = s.gateway.Models[0] },
		"alias": func(s *harnessTemplate) {
			s.gateway.Models[2].Name = "local-gemma"
			s.gateway.Tiers["haiku"] = "local-gemma"
		},
	} {
		template := testClaudeGatewayTemplate()
		change(template)
		if data, err := claudeGatewaySettings(template); err == nil || data != nil {
			t.Errorf("rendered invalid %s", name)
		}
	}
}

// Use the real install and hash readers against a synthetic home. An overlay
// is removable only when the selected sealed install still owns its bytes.
func TestClaudeGatewayOverlayLifecycle(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	args := testHarnessArgs(claudeHookHarness, home, state)
	args.Gateway = testClaudeGatewayTemplate().gateway
	plan := testInstallHarness(t, args)
	// Claude's two files and the overlay: skills are plain files outside the seal (QD-1643)
	if len(plan.Seal.Files) != 3 || plan.Seal.Gateway == nil || testHarnessChanged(t, testHarnessCheck(state), claudeHookHarness, "") {
		t.Fatal("the installed overlay did not enter the ordinary config seal")
	}
	path := ClaudeGatewaySettingsPath(home)
	want := testGatewayRead(t, path)
	if err := InspectClaudeGatewayOverlay(home, args.UrPath, state, args.Instance, args.Ingest); err != nil {
		t.Fatal(err)
	}
	plain := *args
	plain.Gateway = nil
	again, err := PlanHarnessInstall(&plain)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := again.Changed(); err != nil || changed || !harnessGatewayEqual(again.Gateway(), args.Gateway) {
		t.Fatalf("ordinary reinstall lost the sealed gateway, changed %v, error %v", changed, err)
	}
	remove := &HarnessGatewayUninstallArgs{Harness: args.Harness, Instance: args.Instance, Home: home, StateDirectory: state, UrPath: args.UrPath, Ingest: args.Ingest}
	uninstall, err := PlanHarnessGatewayUninstall(remove)
	if err != nil {
		t.Fatal(err)
	}
	if len(uninstall.Files) != 1 || uninstall.Files[0].Path != path || !uninstall.Files[0].Remove || uninstall.Seal.Gateway != nil {
		t.Fatal("gateway removal reached ordinary files")
	}
	testHarnessEdit(t, path, "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK", "ALTERED_FALLBACK")
	if !testHarnessChanged(t, testHarnessCheck(state), claudeHookHarness, "") {
		t.Fatal("the daemon accepted changed retry policy")
	}
	if uninstall.Write() == nil {
		t.Fatal("deleted a file that changed after preview")
	}
	if got, err := PlanHarnessGatewayUninstall(remove); err == nil || got != nil {
		t.Fatal("previewed deletion of changed settings")
	}
	if got, err := PlanHarnessInstall(args); err == nil || got != nil {
		t.Fatal("offered to replace changed settings")
	}
	if err := harnessWriteFile(path, []byte(want), 0o600, true); err != nil {
		t.Fatal(err)
	}
	uninstall, err = PlanHarnessGatewayUninstall(remove)
	if err != nil {
		t.Fatal(err)
	}
	if err := uninstall.Write(); err != nil {
		t.Fatal(err)
	}
	if testHarnessChanged(t, testHarnessCheck(state), claudeHookHarness, "") {
		t.Fatal("gateway removal invalidated ordinary configuration")
	}
}

func TestClaudeGatewayRefusesForeignOverlay(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	args := testHarnessArgs(claudeHookHarness, home, state)
	args.Gateway = testClaudeGatewayTemplate().gateway
	path := ClaudeGatewaySettingsPath(home)
	const foreign = "{}\n"
	if err := harnessWriteFile(path, []byte(foreign), 0o600, true); err != nil {
		t.Fatal(err)
	}
	if got, err := PlanHarnessInstall(args); err == nil || got != nil || testGatewayRead(t, path) != foreign {
		t.Fatal("claimed an existing settings file without its seal")
	}
	args.Home = t.TempDir()
	args.Agent = "other"
	if got, err := PlanHarnessInstall(args); err == nil || got != nil {
		t.Fatal("bound the same overlay to a different agent")
	}
}

// The ordinary configuration still includes the same telemetry pair after a
// gateway-only uninstall. A new seal while consent is pending invalidates it.
func TestClaudeGatewayRemovalKeepsTelemetry(t *testing.T) {
	args := testTelemetryArgs(t, claudeHookHarness, testTelemetryPair(testTelemetryPort, "synthetic overlay export"))
	args.Gateway = testClaudeGatewayTemplate().gateway
	testInstallHarness(t, args)
	remove := &HarnessGatewayUninstallArgs{Harness: args.Harness, Instance: args.Instance, Home: args.Home, StateDirectory: args.StateDirectory, UrPath: args.UrPath, Ingest: args.Ingest}
	old, err := PlanHarnessGatewayUninstall(remove)
	if err != nil {
		t.Fatal(err)
	}
	args.RecordRequired = true
	testInstallHarness(t, args)
	if old.Write() == nil {
		t.Fatal("approved an obsolete gateway removal")
	}
	current, err := PlanHarnessGatewayUninstall(remove)
	if err != nil {
		t.Fatal(err)
	}
	if err := current.Write(); err != nil {
		t.Fatal(err)
	}
	if current.Seal.TelemetryPort != args.Telemetry.Port || !current.Seal.RecordRequired ||
		testHarnessChanged(t, testHarnessCheck(args.StateDirectory), claudeHookHarness, "") {
		t.Fatal("gateway removal dropped current telemetry or record scope")
	}
}

// The seal holds Claude's two files and the overlay, the support skill's flag beside them (skills are plain files
// outside the seal, QD-1643). A changed or shorter layout cannot authorize removal or overwrite here.
func TestClaudeGatewayRefusesChangedSealLayout(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	args := testHarnessArgs(claudeHookHarness, home, state)
	args.Gateway = testClaudeGatewayTemplate().gateway
	args.SupportSkill = true
	plan := testInstallHarness(t, args)
	seal := plan.Seal
	inspect := func() error {
		return InspectClaudeGatewayOverlay(home, args.UrPath, state, args.Instance, args.Ingest)
	}
	if err := inspect(); err != nil || len(seal.Files) != 3 {
		t.Fatalf("layout with gateway has %d entries, inspection returned %v", len(seal.Files), err)
	}
	overlay := ClaudeGatewaySettingsPath(home)
	before := testGatewayRead(t, overlay)
	remove := &HarnessGatewayUninstallArgs{
		Harness: args.Harness, Instance: args.Instance, Home: home,
		StateDirectory: state, UrPath: args.UrPath, Ingest: args.Ingest,
	}
	for _, change := range []func(*HarnessSeal){
		func(s *HarnessSeal) { s.Files[1] = nil },
		func(s *HarnessSeal) { s.Files = append(s.Files[:1], s.Files[2]) },
		func(s *HarnessSeal) { s.Files[0], s.Files[1] = s.Files[1], s.Files[0] },
		func(s *HarnessSeal) { s.ConfigSha256 = "" },
		func(s *HarnessSeal) { s.Files[1] = &HarnessSealFile{Path: s.Files[1].Path, Sha256: s.Files[0].Sha256} },
	} {
		other := *seal
		other.Files = slices.Clone(seal.Files)
		change(&other)
		if err := writeHarnessSeal(state, &other); err != nil {
			t.Fatal(err)
		}
		if err := inspect(); err == nil {
			t.Fatal("accepted an incomplete or changed seal layout")
		}
		if got, err := PlanHarnessGatewayUninstall(remove); got != nil || err == nil {
			t.Fatal("offered to remove with a different seal layout")
		}
		if got, err := PlanHarnessInstall(args); got != nil || err == nil {
			t.Fatal("offered to overwrite with a different seal layout")
		}
		if testGatewayRead(t, overlay) != before {
			t.Fatal("changed the overlay while inspecting the seal")
		}
	}
	if err := writeHarnessSeal(state, seal); err != nil {
		t.Fatal(err)
	}
	uninstall, err := PlanHarnessGatewayUninstall(remove)
	if err != nil {
		t.Fatal(err)
	}
	if err := uninstall.Write(); err != nil {
		t.Fatal(err)
	}
	if len(uninstall.Seal.Files) != 2 || !uninstall.Seal.SupportSkill {
		t.Fatal("gateway removal changed the remaining layout")
	}
	for i, kept := range uninstall.Seal.Files {
		if *kept != *seal.Files[i] {
			t.Fatalf("gateway removal changed entry %d", i)
		}
	}
}

// ur claude's launch drops every variable the overlay's env sets, so the list and the renderer stay in step, and the
// credential and provider switches that would win over the overlay's apiKeyHelper and base URL.
func TestClaudeLaunchEnvironmentCoversTheOverlay(t *testing.T) {
	content, err := claudeGatewaySettings(testClaudeGatewayTemplate())
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Env map[string]string
	}
	if err := json.Unmarshal(content, &settings); err != nil {
		t.Fatal(err)
	}
	names := ClaudeGatewayLaunchEnvironmentNames()
	for name := range settings.Env {
		if !slices.Contains(names, name) {
			t.Errorf("the overlay sets %s, which a launch would still inherit", name)
		}
	}
	for _, name := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX"} {
		if !slices.Contains(names, name) {
			t.Errorf("a launch inherits %s", name)
		}
	}
}
