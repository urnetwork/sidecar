//go:build !js && !ios && !android && !sdk_mobile_bind

// GW-M12-07: the gateway's settings in Codex's files (DESIGN-COMPUTE §8.8): the profile and the model catalog as
// golden files, the person's own config untouched without --default, --default's exact edits restored byte for byte by
// ur uninstall --gateway, an edit that widens the settings read as a changed config, the files kept in step with the
// models key, and the harnesses and installs this build refuses.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The synthetic home the goldens name in place of a test's temporary one.
const testGatewayGoldenHome = "/home/synthetic"

// The synthetic network a test install's grant stands on.
var testGatewayNetworkId = sidecar.Id{0x0b, 0x5e, 0x11, 0x0d, 0x21, 0x2c, 0x4e, 0x70, 0x8f, 0x01, 0x6a, 0x3d, 0x52, 0x9c, 0x7e, 0x44}

// The gateway's inputs a test install writes: port 30123, Codex's tier on Chutes' TEE model at high, beside a local
// model that takes images.
func testHarnessGateway() *HarnessGateway {
	return &HarnessGateway{
		Port:      30123,
		NetworkId: testGatewayNetworkId,
		Tiers:     map[string]string{sidecar.HarnessModelsTierModel: "chutes-kimi-k3-tee-high"},
		Models: []*HarnessGatewayModel{
			{Name: "chutes-kimi-k3-tee-high", ContextWindow: 131072, MaxOutput: 32768, Tools: true, Effort: "high"},
			{Name: "local-gemma-4-e4b-off", ContextWindow: 32768, MaxOutput: 8192, Tools: true, Effort: "off", Images: true},
		},
		StreamIdleTimeoutMillis: 300000,
	}
}

// A Codex install with the gateway into home, its seal under state.
func testGatewayInstallArgs(home string, state string, gateway *HarnessGateway) *HarnessInstallArgs {
	args := testHarnessArgs(codexHookHarness, home, state)
	args.Gateway = gateway
	return args
}

// A file's bytes, "" where it is absent.
func testGatewayRead(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// Fails unless got, its home made the synthetic one, equals the golden file name under testdata/gateway/install/,
// which SIDECAR_REGENERATE_GATEWAY_GOLDENS=1 writes instead.
func testGatewayInstallGolden(t *testing.T, home string, name string, got string) {
	t.Helper()
	got = strings.ReplaceAll(got, home, testGatewayGoldenHome)
	path := filepath.Join("..", "testdata", "gateway", "install", name)
	if os.Getenv("SIDECAR_REGENERATE_GATEWAY_GOLDENS") != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v (SIDECAR_REGENERATE_GATEWAY_GOLDENS=1 writes it)", path, err)
	}
	if got != string(want) {
		t.Errorf("%s differs:\n%s\nwant:\n%s", path, got, want)
	}
}

// The profile Codex runs as codex --profile ur and its model catalog are the golden files: the provider on the loopback
// port, the auth command naming ur's absolute path and no token, hosted search off, and each model with its window, its
// one effort and no apply_patch tool. The seal names the gateway's inputs, and the install again changes nothing.
func TestGatewayProfileAndModelsGolden(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	state := t.TempDir()
	plan := testInstallHarness(t, testGatewayInstallArgs(home, state, testHarnessGateway()))
	profile := testGatewayRead(t, filepath.Join(home, ".codex", codexGatewayProfileFileName))
	models := testGatewayRead(t, filepath.Join(home, ".codex", codexGatewayModelsFileName))
	testGatewayInstallGolden(t, home, "codex_ur.config.toml", profile)
	testGatewayInstallGolden(t, home, "codex_ur-models.json", models)
	for _, want := range []string{`web_search = "disabled"`, "external_web_access = false", `base_url = "http://127.0.0.1:30123/v1"`,
		`command = "` + testHarnessUrPath + `"`, `args = ["gateway", "token", "--harness", "codex", "--network", "` + testGatewayNetworkId.String() + `"]`} {
		if !strings.Contains(profile, want) {
			t.Errorf("the profile lacks %s", want)
		}
	}
	if strings.Contains(profile, sidecar.GatewayTokenPrefix) || strings.Contains(models, `"apply_patch_tool_type": "freeform"`) {
		t.Error("a token or the freeform apply_patch in the gateway's files")
	}
	if plan.Seal.Gateway == nil || plan.Seal.Gateway.Port != 30123 {
		t.Errorf("the seal names no gateway: %+v", plan.Seal.Gateway)
	}
	again, err := PlanHarnessInstall(testGatewayInstallArgs(home, state, testHarnessGateway()))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := again.Changed(); err != nil || changed {
		t.Errorf("a second install changes something: %v %v\n%s", changed, err, again.Diff())
	}
	if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, "") {
		t.Error("the gateway's install reads changed as written")
	}
}

// Without --default the person's own config.toml holds what an install without the gateway writes, byte for byte: the
// gateway lives in its profile alone.
func TestOwnConfigUntouched(t *testing.T) {
	plain := testHarnessHome(t, codexHookHarness)
	testInstallHarness(t, testHarnessArgs(codexHookHarness, plain, t.TempDir()))
	gateway := testHarnessHome(t, codexHookHarness)
	testInstallHarness(t, testGatewayInstallArgs(gateway, t.TempDir(), testHarnessGateway()))
	want := testGatewayRead(t, filepath.Join(plain, ".codex", "config.toml"))
	got := testGatewayRead(t, filepath.Join(gateway, ".codex", "config.toml"))
	if strings.ReplaceAll(got, gateway, plain) != want {
		t.Errorf("the gateway's install changed the person's config.toml:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(got, `model = "gpt-example"`) || strings.Contains(got, "model_providers") {
		t.Errorf("config.toml: %s", got)
	}
}

// The gateway uninstall plans only for the instance the install sealed, the default instance sealed as none, and
// refuses every other instance's request as another install's seal.
func TestGatewayUninstallMatchesRenderedInstance(t *testing.T) {
	defaultInstance := sidecar.DefaultSidecarSettings().Instance
	const namedInstance = "coding"
	for _, fixture := range []struct {
		instance, sealed string
	}{
		{instance: defaultInstance, sealed: ""},
		{instance: namedInstance, sealed: namedInstance},
	} {
		home, state := t.TempDir(), t.TempDir()
		install := testGatewayInstallArgs(home, state, testHarnessGateway())
		install.Instance = fixture.instance
		installed := testInstallHarness(t, install)
		seal, err := readHarnessSeal(installed.Seal.path(state), install.Ingest.HarnessConfigByteCount)
		if err != nil {
			t.Errorf("installed for %q: the seal does not read: %v", fixture.instance, err)
			continue
		}
		if seal.Instance != fixture.sealed {
			t.Errorf("installed for %q: the install sealed instance %q, want %q", fixture.instance, seal.Instance, fixture.sealed)
			continue
		}
		for _, instance := range []string{defaultInstance, namedInstance, "", "other"} {
			uninstall := &HarnessGatewayUninstallArgs{
				Harness: codexHookHarness, Instance: instance, Home: home, StateDirectory: state,
				UrPath: install.UrPath, Ingest: install.Ingest,
			}
			plan, err := PlanHarnessGatewayUninstall(uninstall)
			matches := instance == fixture.instance || (instance == "" && fixture.sealed == "")
			if matches {
				if err != nil || plan == nil || plan.Seal == nil || plan.Seal.Instance != fixture.sealed {
					t.Errorf("installed for %q: the matching instance %q could not plan removal: %v", fixture.instance, instance, err)
				}
			} else if plan != nil || !errors.Is(err, ErrHarnessConfig) || !strings.Contains(err.Error(), "the gateway seal is for another install") {
				t.Errorf("installed for %q: request for instance %q did not refuse the foreign seal: %v", fixture.instance, instance, err)
			}
		}
	}
}

// Checks that malformed gateway settings stop uninstall before cloning the receipt or reading the default backup.
func TestGatewayUninstallRefusesMalformedSealedGateway(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	gateway := testHarnessGateway()
	gateway.Default = true
	install := testGatewayInstallArgs(home, state, gateway)
	installed := testInstallHarness(t, install)
	uninstall := &HarnessGatewayUninstallArgs{
		Harness: install.Harness, Instance: install.Instance, Home: home, StateDirectory: state,
		UrPath: install.UrPath, Ingest: install.Ingest,
	}
	if plan, err := PlanHarnessGatewayUninstall(uninstall); err != nil || plan == nil {
		t.Fatalf("the valid install could not plan removal: %v", err)
	}
	sealPath := installed.Seal.path(state)
	var sealFields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(testGatewayRead(t, sealPath)), &sealFields); err != nil {
		t.Fatal(err)
	}
	validGateway := sealFields["gateway"]
	zeroNetwork, err := json.Marshal(sidecar.Id{})
	if err != nil {
		t.Fatal(err)
	}
	backup := harnessGatewayReplacedPath(state, codexHookHarness)
	if err := os.Remove(backup); err != nil {
		t.Fatal(err)
	}
	// Any derived read of this path would return a backup error instead of the seal refusal.
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		name, field string
		value       json.RawMessage
	}{
		{name: "zero network", field: "network_id", value: zeroNetwork},
		{name: "missing network", field: "network_id"},
		{name: "null model", field: "models", value: json.RawMessage(`[null]`)},
	} {
		var gatewayFields map[string]json.RawMessage
		if err := json.Unmarshal(validGateway, &gatewayFields); err != nil {
			t.Fatal(err)
		}
		if fixture.value == nil {
			delete(gatewayFields, fixture.field)
		} else {
			gatewayFields[fixture.field] = fixture.value
		}
		encodedGateway, err := json.Marshal(gatewayFields)
		if err != nil {
			t.Fatal(err)
		}
		sealFields["gateway"] = encodedGateway
		encodedSeal, err := json.Marshal(sealFields)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sealPath, encodedSeal, 0o600); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanHarnessGatewayUninstall(uninstall)
		if plan != nil || !errors.Is(err, ErrHarnessConfig) || !strings.Contains(err.Error(), "invalid gateway settings") {
			t.Errorf("%s: expected invalid gateway refusal before reading the backup, got %v", fixture.name, err)
		}
	}
}

// --default makes the gateway Codex's own provider in config.toml, its model line replaced where it stood and the other
// keys put at the file's start, the provider tables after the rest; ur uninstall codex --gateway then restores the
// config byte for byte as an install without the gateway leaves it, removes the gateway's own files and the values it
// kept, and seals the install without the gateway, which reads unchanged.
func TestDefaultThenUninstallRestoresExactly(t *testing.T) {
	for _, fixture := range []bool{true, false} {
		home := t.TempDir()
		if fixture {
			home = testHarnessHome(t, codexHookHarness)
		}
		plain := t.TempDir()
		if fixture {
			plain = testHarnessHome(t, codexHookHarness)
		}
		testInstallHarness(t, testHarnessArgs(codexHookHarness, plain, t.TempDir()))
		state := t.TempDir()
		gateway := testHarnessGateway()
		gateway.Default = true
		testInstallHarness(t, testGatewayInstallArgs(home, state, gateway))
		config := filepath.Join(home, ".codex", "config.toml")
		defaulted := testGatewayRead(t, config)
		for _, want := range []string{`model_provider = "ur"`, `model = "chutes-kimi-k3-tee-high"`, `web_search = "disabled"`, "[model_providers.ur]",
			`model_catalog_json = "` + filepath.Join(home, ".codex", codexGatewayModelsFileName) + `"`} {
			if !strings.Contains(defaulted, want) {
				t.Errorf("fixture %v: the default lacks %s:\n%s", fixture, want, defaulted)
			}
		}
		if strings.Contains(defaulted, "gpt-example\"\napproval") {
			t.Errorf("fixture %v: the person's model kept beside the default's", fixture)
		}
		if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, "") {
			t.Errorf("fixture %v: the default reads changed as written", fixture)
		}
		plan, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{Harness: codexHookHarness, Instance: "default", Home: home, StateDirectory: state,
			UrPath: testHarnessUrPath, Ingest: sidecar.DefaultSidecarSettings().Ingest})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan.Diff(), "+++ /dev/null") {
			t.Errorf("fixture %v: the diff shows no removal:\n%s", fixture, plan.Diff())
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
		want := testGatewayRead(t, filepath.Join(plain, ".codex", "config.toml"))
		if got := strings.ReplaceAll(testGatewayRead(t, config), home, plain); got != want {
			t.Errorf("fixture %v: config.toml after the uninstall:\n%s\nwant:\n%s", fixture, got, want)
		}
		for _, name := range []string{codexGatewayProfileFileName, codexGatewayModelsFileName} {
			if _, err := os.Stat(filepath.Join(home, ".codex", name)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("fixture %v: %s stays: %v", fixture, name, err)
			}
		}
		if _, err := os.Stat(harnessGatewayReplacedPath(state, codexHookHarness)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("fixture %v: the replaced values stay: %v", fixture, err)
		}
		seal, err := readHarnessSeal(filepath.Join(state, harnessSealDirectoryName, codexHookHarness+".json"), sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
		if err != nil || seal.Gateway != nil {
			t.Errorf("fixture %v: the seal after the uninstall: %+v, %v", fixture, seal, err)
		}
		if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, "") {
			t.Errorf("fixture %v: the install without the gateway reads changed", fixture)
		}
	}
}

// An edit that widens the gateway's settings reads as a changed config: hosted search turned on in the profile, a
// model's catalog entry edited, and with --default the default's provider pointed elsewhere; an edit of the person's own
// settings elsewhere in config.toml keeps the hash.
func TestWideningEditReadsChanged(t *testing.T) {
	edits := []struct {
		file        string
		old         string
		replacement string
		changed     bool
	}{
		{file: codexGatewayProfileFileName, old: `web_search = "disabled"`, replacement: `web_search = "live"`, changed: true},
		{file: codexGatewayProfileFileName, old: "external_web_access = false", replacement: "external_web_access = true", changed: true},
		{file: codexGatewayModelsFileName, old: `"context_window": 131072,`, replacement: `"context_window": 1310720,`, changed: true},
		{file: "config.toml", old: `base_url = "http://127.0.0.1:30123/v1"`, replacement: `base_url = "http://203.0.113.7/v1"`, changed: true},
		{file: "config.toml", old: `approval_policy = "on-request"`, replacement: `approval_policy = "never"`, changed: false},
	}
	for _, edit := range edits {
		home := testHarnessHome(t, codexHookHarness)
		state := t.TempDir()
		gateway := testHarnessGateway()
		gateway.Default = true
		testInstallHarness(t, testGatewayInstallArgs(home, state, gateway))
		testHarnessEdit(t, filepath.Join(home, ".codex", edit.file), edit.old, edit.replacement)
		if changed := testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, ""); changed != edit.changed {
			t.Errorf("%s in %s: changed %v, want %v", edit.replacement, edit.file, changed, edit.changed)
		}
	}
}

// Cursor's gateway is refused because its own servers call custom endpoints (Q-GW-2).
// A project install, a tier with no model the catalog gave and a model that calls no tools are refused;
// and a gateway install without --default after one with it is refused rather than leaving the default unsealed.
func TestCursorGatewayRefused(t *testing.T) {
	err := HarnessGatewayRefusal(cursorHookHarness)
	if !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("cursor: %v", err)
	}
	cursor := testHarnessArgs(cursorHookHarness, t.TempDir(), t.TempDir())
	cursor.Gateway = testHarnessGateway()
	if _, err := PlanHarnessInstall(cursor); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("cursor's install: %v", err)
	}
	for _, path := range []string{cursor.Home, cursor.StateDirectory} {
		if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
			t.Errorf("the refused install left %v %v", entries, err)
		}
	}
	if err := HarnessGatewayRefusal(claudeHookHarness); err != nil {
		t.Errorf("claude code: %v", err)
	}
	if err := HarnessGatewayRefusal(codexHookHarness); err != nil {
		t.Errorf("codex: %v", err)
	}
	project := testGatewayInstallArgs(t.TempDir(), t.TempDir(), testHarnessGateway())
	project.ProjectDirectory = t.TempDir()
	if _, err := PlanHarnessInstall(project); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("a project install: %v", err)
	}
	networkless := testHarnessGateway()
	networkless.NetworkId = sidecar.Id{}
	if _, err := PlanHarnessInstall(testGatewayInstallArgs(t.TempDir(), t.TempDir(), networkless)); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("a gateway naming no network: %v", err)
	}
	unmapped := testHarnessGateway()
	unmapped.Tiers = map[string]string{sidecar.HarnessModelsTierModel: "chutes-not-in-catalog-high"}
	if _, err := PlanHarnessInstall(testGatewayInstallArgs(t.TempDir(), t.TempDir(), unmapped)); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("a tier naming no catalog model: %v", err)
	}
	toolless := testHarnessGateway()
	toolless.Models[0].Tools = false
	if _, err := PlanHarnessInstall(testGatewayInstallArgs(t.TempDir(), t.TempDir(), toolless)); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("a model calling no tools: %v", err)
	}
	home := testHarnessHome(t, codexHookHarness)
	state := t.TempDir()
	defaulted := testHarnessGateway()
	defaulted.Default = true
	testInstallHarness(t, testGatewayInstallArgs(home, state, defaulted))
	if _, err := PlanHarnessInstall(testGatewayInstallArgs(home, state, testHarnessGateway())); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("a gateway install without --default after one with it: %v", err)
	}
}

// An install without --gateway after one with it keeps the gateway's settings sealed, its files as they were; and a
// person's own provider named ur is never replaced by --default.
func TestPlainReinstallKeepsGatewaySealed(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testGatewayInstallArgs(home, state, testHarnessGateway()))
	plan := testInstallHarness(t, testHarnessArgs(codexHookHarness, home, state))
	if plan.Seal.Gateway == nil || plan.Gateway() == nil {
		t.Error("a plain install dropped the gateway from the seal")
	}
	if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, "") {
		t.Error("the carried gateway reads changed")
	}
	own := testHarnessHome(t, codexHookHarness)
	testCodexWrite(t, filepath.Join(own, ".codex", "config.toml"), "[model_providers.ur]\nname = \"the person's own\"\n")
	defaulted := testHarnessGateway()
	defaulted.Default = true
	if _, err := PlanHarnessInstall(testGatewayInstallArgs(own, t.TempDir(), defaulted)); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("a person's provider named ur: %v", err)
	}
}

// A plain reinstall carries whole saved gateway settings and leaves an incomplete seal and its files intact.
func TestPlainReinstallRefusesInvalidSavedGateway(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	state := t.TempDir()
	installed := testInstallHarness(t, testGatewayInstallArgs(home, state, testHarnessGateway()))
	args := testHarnessArgs(codexHookHarness, home, state)
	valid, err := PlanHarnessInstall(args)
	if err != nil || valid == nil || !harnessGatewayEqual(valid.Gateway(), installed.Seal.Gateway) {
		t.Fatalf("a plain install could not carry the valid saved gateway: %v", err)
	}

	sealedPath := installed.Seal.path(state)
	filesBefore := make([]string, len(installed.Files))
	for i, file := range installed.Files {
		filesBefore[i] = testGatewayRead(t, file.Path)
	}
	for _, fixture := range []struct {
		name   string
		change func(*HarnessGateway)
	}{
		{name: "missing network", change: func(gateway *HarnessGateway) { gateway.NetworkId = sidecar.Id{} }},
		{name: "missing model context window", change: func(gateway *HarnessGateway) { gateway.Models[0].ContextWindow = 0 }},
	} {
		seal := *installed.Seal
		seal.Gateway = installed.Seal.Gateway.clone()
		fixture.change(seal.Gateway)
		if err := writeHarnessSeal(state, &seal); err != nil {
			t.Fatalf("%s: storing the fixture seal: %v", fixture.name, err)
		}
		sealBefore := testGatewayRead(t, sealedPath)
		plan, err := PlanHarnessInstall(args)
		if plan != nil || !errors.Is(err, ErrHarnessConfig) || !strings.Contains(err.Error(), "invalid gateway settings") {
			t.Errorf("%s: wanted an invalid gateway refusal with no plan, got %v", fixture.name, err)
		}
		if testGatewayRead(t, sealedPath) != sealBefore {
			t.Errorf("%s: the saved seal changed", fixture.name)
		}
		for i, file := range installed.Files {
			if testGatewayRead(t, file.Path) != filesBefore[i] {
				t.Errorf("%s: %s changed", fixture.name, filepath.Base(file.Path))
			}
		}
	}
}

// A render answering next for every harness, counting its calls.
type testGatewayRender struct {
	next  *HarnessGateway
	err   error
	calls int
}

func (self *testGatewayRender) render(ctx context.Context, harness string, sealed *HarnessGateway) (*HarnessGateway, error) {
	self.calls += 1
	if self.err != nil {
		return nil, self.err
	}
	return self.next, nil
}

// The refresh of a Codex install's gateway under state by render.
func testGatewayRefresh(state string, render *testGatewayRender) (bool, error) {
	return RefreshHarnessGateway(context.Background(), &HarnessGatewayRefreshArgs{
		Harness:        codexHookHarness,
		StateDirectory: state,
		Ingest:         sidecar.DefaultSidecarSettings().Ingest,
		Render:         render.render,
	})
}

// The daemon keeps the gateway's settings in step with the models key (§8.8): a tier the key maps to another model
// renders the profile, the model catalog and, under --default, config.toml's model line again, sealed so the check
// reads unchanged, the port, network and default kept as the install chose; a render that changes nothing writes
// nothing; a render naming a model with no entry, or failing, writes nothing; files edited since the install are
// never written over; and ur uninstall --gateway still restores the person's own config as the first --default found
// it.
func TestModelsKeyChangeRendersAgain(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	plain := testHarnessHome(t, codexHookHarness)
	testInstallHarness(t, testHarnessArgs(codexHookHarness, plain, t.TempDir()))
	state := t.TempDir()
	gateway := testHarnessGateway()
	gateway.Default = true
	testInstallHarness(t, testGatewayInstallArgs(home, state, gateway))
	profilePath := filepath.Join(home, ".codex", codexGatewayProfileFileName)
	configPath := filepath.Join(home, ".codex", "config.toml")

	next := testHarnessGateway()
	next.Tiers = map[string]string{sidecar.HarnessModelsTierModel: "local-gemma-4-e4b-off"}
	// what the render says of the port and the default is not taken: the install chose them
	next.Port, next.Default = 1, false
	render := &testGatewayRender{next: next}
	wrote, err := testGatewayRefresh(state, render)
	if err != nil || !wrote {
		t.Fatalf("the refresh: %v %v", wrote, err)
	}
	profile := testGatewayRead(t, profilePath)
	config := testGatewayRead(t, configPath)
	if !strings.Contains(profile, `model = "local-gemma-4-e4b-off"`) || !strings.Contains(config, `model = "local-gemma-4-e4b-off"`) ||
		!strings.Contains(profile, `base_url = "http://127.0.0.1:30123/v1"`) {
		t.Errorf("the files after the key's change:\n%s\n%s", profile, config)
	}
	seal, err := readHarnessSeal(filepath.Join(state, harnessSealDirectoryName, codexHookHarness+".json"), sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
	if err != nil || seal.Gateway == nil || seal.Gateway.Tiers[sidecar.HarnessModelsTierModel] != "local-gemma-4-e4b-off" ||
		seal.Gateway.Port != 30123 || !seal.Gateway.Default || seal.Gateway.NetworkId != testGatewayNetworkId {
		t.Errorf("the seal after the key's change: %+v %v", seal, err)
	}
	if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, "") {
		t.Error("the files rendered again read changed")
	}

	if wrote, err := testGatewayRefresh(state, render); err != nil || wrote {
		t.Errorf("a render changing nothing: %v %v", wrote, err)
	}
	missing := testHarnessGateway()
	missing.Tiers = map[string]string{sidecar.HarnessModelsTierModel: "chutes-not-in-catalog-high"}
	if wrote, err := testGatewayRefresh(state, &testGatewayRender{next: missing}); !errors.Is(err, ErrHarnessGatewayRefused) || wrote {
		t.Errorf("a tier naming a model with no entry: %v %v", wrote, err)
	}
	if wrote, err := testGatewayRefresh(state, &testGatewayRender{err: errors.New("the models key does not read")}); err == nil || wrote {
		t.Errorf("a failed render: %v %v", wrote, err)
	}
	if got := testGatewayRead(t, profilePath); got != profile {
		t.Errorf("a refused refresh changed the profile:\n%s", got)
	}

	testHarnessEdit(t, profilePath, `web_search = "disabled"`, `web_search = "live"`)
	edited := testGatewayRead(t, profilePath)
	back := testHarnessGateway()
	if wrote, err := testGatewayRefresh(state, &testGatewayRender{next: back}); !errors.Is(err, ErrHarnessConfig) || wrote {
		t.Errorf("a refresh over an edited profile: %v %v", wrote, err)
	}
	if got := testGatewayRead(t, profilePath); got != edited {
		t.Errorf("an edited profile was written over:\n%s", got)
	}
	testHarnessEdit(t, profilePath, `web_search = "live"`, `web_search = "disabled"`)

	plan, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{Harness: codexHookHarness, Instance: "default", Home: home, StateDirectory: state,
		UrPath: testHarnessUrPath, Ingest: sidecar.DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	want := testGatewayRead(t, filepath.Join(plain, ".codex", "config.toml"))
	if got := strings.ReplaceAll(testGatewayRead(t, configPath), home, plain); got != want {
		t.Errorf("config.toml after a refresh and the uninstall:\n%s\nwant:\n%s", got, want)
	}
}
