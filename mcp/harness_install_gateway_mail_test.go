//go:build !js && !ios && !android && !sdk_mobile_bind

// QD-1528: ur uninstall-harness's mail and calendar ask (DESIGN-COMPUTE §23.5, §8.8). An install whose gateway is the
// harness's default asks nothing, so the uninstall that takes that default away names the install's ask where the seal
// holds no answer, plans the answer into the harness's files as an install does, and seals it: on Codex's real gateway
// files, and on Claude Code's and Cursor's own files through an adapter standing in for the gateway adapters this build
// has not.

package mcp

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A harness's own install with gateway settings whose --default edits nothing in the file it names, standing in for a
// gateway adapter this build has not: Claude Code's comes with GW-M13-02, and Cursor takes none (Q-GW-2). It lets the
// uninstall's ask be tested on those harnesses' own files.
type testGatewayStandInAdapter struct {
	harnessInstallAdapter
	// The file the default edits, under home.
	defaultFile string
}

func (self *testGatewayStandInAdapter) gatewayTiers() []string {
	return []string{sidecar.HarnessModelsTierModel}
}

func (self *testGatewayStandInAdapter) gatewayFiles(home string) []*harnessFile {
	return nil
}

func (self *testGatewayStandInAdapter) gatewayDefaultFile(home string) string {
	return filepath.Join(home, self.defaultFile)
}

func (self *testGatewayStandInAdapter) gatewayReplaced(path string, content []byte, existed bool, template *harnessTemplate, maxDepth int) (*harnessGatewayReplaced, error) {
	return &harnessGatewayReplaced{Version: harnessGatewayReplacedVersion, Harness: template.harness, Path: path, Absent: !existed}, nil
}

func (self *testGatewayStandInAdapter) gatewayRestore(content []byte, replaced *harnessGatewayReplaced, maxDepth int) ([]byte, error) {
	return content, nil
}

// The stand-in for harness, its default naming defaultFile under the home.
func newTestGatewayStandInAdapter(harness string, defaultFile string) *testGatewayStandInAdapter {
	return &testGatewayStandInAdapter{harnessInstallAdapter: harnessInstallAdapters[harness], defaultFile: defaultFile}
}

// Installs harness into home without the gateway, its seal under state holding no answer to the mail and calendar ask,
// then seals it as a --gateway --default install by adapter would have, the default having replaced nothing.
func testGatewayStandInInstall(t *testing.T, adapter *testGatewayStandInAdapter, harness string, home string, state string) {
	t.Helper()
	plan := testInstallHarness(t, testHarnessArgs(harness, home, state))
	if plan.Seal.MailAsk != McpHarnessMailUnasked {
		t.Fatalf("%s: an install asked nothing yet sealed %q", harness, plan.Seal.MailAsk)
	}
	seal := plan.Seal
	seal.Gateway = testHarnessGateway()
	seal.Gateway.Default = true
	if err := writeHarnessSeal(state, seal); err != nil {
		t.Fatal(err)
	}
	replaced := &harnessGatewayReplaced{Version: harnessGatewayReplacedVersion, Harness: harness, Path: adapter.gatewayDefaultFile(home)}
	if err := writeHarnessGatewayReplaced(state, replaced); err != nil {
		t.Fatal(err)
	}
}

// The uninstall's arguments for harness in home, its seal under state.
func testGatewayUninstallArgs(harness string, home string, state string) *HarnessGatewayUninstallArgs {
	return &HarnessGatewayUninstallArgs{Harness: harness, Home: home, StateDirectory: state, UrPath: testHarnessUrPath,
		Ingest: sidecar.DefaultSidecarSettings().Ingest}
}

// The user seal of harness under state.
func testGatewayUserSeal(t *testing.T, harness string, state string) *HarnessSeal {
	t.Helper()
	seal, err := readHarnessSeal(filepath.Join(state, harnessSealDirectoryName, harness+".json"),
		sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
	if err != nil {
		t.Fatal(err)
	}
	return seal
}

// The uninstall of a Codex --gateway --default install, whose install asked nothing: the plan names Codex's own model,
// its label and the install's question, and each answer is planned into config.toml on top of the restore, so the
// person's config ends byte for byte as an install without the gateway leaves it with that answer: a no leaves
// mail_list, mail_read and calendar_list out of ur's MCP entry, shown in the diff, and a yes leaves nothing out. The
// seal holds the answer and the daemon's check reads the install unchanged; asked once, a later install carries the
// answer, asks nothing and changes nothing.
func TestGatewayUninstallMailAskSealsAnswer(t *testing.T) {
	for _, answer := range []McpHarnessMailAnswer{McpHarnessMailWithhold, McpHarnessMailAllow} {
		plain := testHarnessHome(t, codexHookHarness)
		plainArgs := testHarnessArgs(codexHookHarness, plain, t.TempDir())
		plainArgs.Mail = answer
		testInstallHarness(t, plainArgs)
		home := testHarnessHome(t, codexHookHarness)
		state := t.TempDir()
		gateway := testHarnessGateway()
		gateway.Default = true
		if installed := testInstallHarness(t, testGatewayInstallArgs(home, state, gateway)); installed.Seal.MailAsk != McpHarnessMailUnasked {
			t.Fatalf("%s: the default's install sealed %q", answer, installed.Seal.MailAsk)
		}

		args := testGatewayUninstallArgs(codexHookHarness, home, state)
		plan, err := PlanHarnessGatewayUninstall(args)
		if err != nil {
			t.Fatal(err)
		}
		ask := plan.MailAsk
		if ask == nil || ask.Harness != codexHookHarness || ask.Name != "Codex" || ask.Label != sidecar.ComputeLabelNone || !ask.LeavesOut {
			t.Fatalf("%s: the ask: %+v", answer, ask)
		}
		if question := ask.Question(); !strings.Contains(question, "label none") || !strings.Contains(question, "OpenAI's") ||
			!strings.Contains(question, "May Codex read your mail and calendars through ur?") {
			t.Errorf("%s: the question: %q", answer, question)
		}
		args.Mail = answer
		plan, err = PlanHarnessGatewayUninstall(args)
		if err != nil {
			t.Fatal(err)
		}
		if plan.MailAsk == nil {
			t.Errorf("%s: the answered plan names no ask, though the seal holds none yet", answer)
		}
		diff := plan.Diff()
		if withheld := strings.Contains(diff, `+disabled_tools = ["calendar_list", "mail_list", "mail_read"]`); withheld != (answer == McpHarnessMailWithhold) {
			t.Errorf("%s: the diff leaves the tools out: %v\n%s", answer, withheld, diff)
		}
		if !strings.Contains(diff, `-model_provider = "ur"`) || !strings.Contains(diff, "+++ /dev/null") {
			t.Errorf("%s: the diff shows no restore or removal:\n%s", answer, diff)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}

		want := testGatewayRead(t, filepath.Join(plain, ".codex", "config.toml"))
		if got := strings.ReplaceAll(testGatewayRead(t, filepath.Join(home, ".codex", "config.toml")), home, plain); got != want {
			t.Errorf("%s: config.toml after the uninstall:\n%s\nwant:\n%s", answer, got, want)
		}
		if seal := testGatewayUserSeal(t, codexHookHarness, state); seal.Gateway != nil || seal.MailAsk != answer {
			t.Errorf("%s: the seal after the uninstall: gateway %+v, answer %q", answer, seal.Gateway, seal.MailAsk)
		}
		if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, "") {
			t.Errorf("%s: the uninstall reads changed", answer)
		}
		if ask, err := HarnessMailAskOf(testHarnessArgs(codexHookHarness, home, state)); err != nil || ask != nil {
			t.Errorf("%s: a later install asks again: %+v %v", answer, ask, err)
		}
		again, err := PlanHarnessInstall(testHarnessArgs(codexHookHarness, home, state))
		if err != nil {
			t.Fatal(err)
		}
		if changed, err := again.Changed(); err != nil || changed {
			t.Errorf("%s: a later install changes something: %v %v\n%s", answer, changed, err, again.Diff())
		}
	}
}

// The uninstall asks nothing where an install was asked or the gateway was not the default: a --default install that
// carried an earlier install's no keeps it, its leave-out staying in config.toml, and an uninstall of a gateway install
// without --default, whose harness called its own model by default all along, asks nothing whatever its seal holds.
func TestGatewayUninstallMailAskOnlyWhereUnasked(t *testing.T) {
	plain := testHarnessHome(t, codexHookHarness)
	plainArgs := testHarnessArgs(codexHookHarness, plain, t.TempDir())
	plainArgs.Mail = McpHarnessMailWithhold
	testInstallHarness(t, plainArgs)
	home := testHarnessHome(t, codexHookHarness)
	state := t.TempDir()
	asked := testHarnessArgs(codexHookHarness, home, state)
	asked.Mail = McpHarnessMailWithhold
	testInstallHarness(t, asked)
	gateway := testHarnessGateway()
	gateway.Default = true
	if defaulted := testInstallHarness(t, testGatewayInstallArgs(home, state, gateway)); defaulted.Seal.MailAsk != McpHarnessMailWithhold {
		t.Fatalf("the default's install did not carry the answer: %q", defaulted.Seal.MailAsk)
	}
	plan, err := PlanHarnessGatewayUninstall(testGatewayUninstallArgs(codexHookHarness, home, state))
	if err != nil {
		t.Fatal(err)
	}
	if plan.MailAsk != nil {
		t.Errorf("an answered install asked again: %+v", plan.MailAsk)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	want := testGatewayRead(t, filepath.Join(plain, ".codex", "config.toml"))
	if got := strings.ReplaceAll(testGatewayRead(t, filepath.Join(home, ".codex", "config.toml")), home, plain); got != want {
		t.Errorf("config.toml after the uninstall:\n%s\nwant:\n%s", got, want)
	}
	if seal := testGatewayUserSeal(t, codexHookHarness, state); seal.MailAsk != McpHarnessMailWithhold {
		t.Errorf("the seal's answer after the uninstall: %q", seal.MailAsk)
	}
	if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, "") {
		t.Error("the uninstall reads changed")
	}

	profiled := testHarnessHome(t, codexHookHarness)
	profiledState := t.TempDir()
	testInstallHarness(t, testGatewayInstallArgs(profiled, profiledState, testHarnessGateway()))
	plan, err = PlanHarnessGatewayUninstall(testGatewayUninstallArgs(codexHookHarness, profiled, profiledState))
	if err != nil {
		t.Fatal(err)
	}
	if plan.MailAsk != nil || plan.Seal.MailAsk != McpHarnessMailUnasked {
		t.Errorf("a gateway without --default: ask %+v, sealed %q", plan.MailAsk, plan.Seal.MailAsk)
	}
}

// Claude Code's no at the uninstall leaves mail_list, mail_read and calendar_list out by deny rules in its settings.json,
// beside the person's own settings, and its yes leaves nothing out: settings.json ends byte for byte as an install's
// with the same answer leaves it, the seal holds the answer, and the daemon's check reads the install unchanged.
func TestGatewayUninstallMailAskClaudeCode(t *testing.T) {
	adapter := newTestGatewayStandInAdapter(claudeHookHarness, filepath.Join(".claude", "settings.json"))
	for _, answer := range []McpHarnessMailAnswer{McpHarnessMailWithhold, McpHarnessMailAllow} {
		plain := testHarnessHome(t, claudeHookHarness)
		plainArgs := testHarnessArgs(claudeHookHarness, plain, t.TempDir())
		plainArgs.Mail = answer
		testInstallHarness(t, plainArgs)
		home := testHarnessHome(t, claudeHookHarness)
		state := t.TempDir()
		testGatewayStandInInstall(t, adapter, claudeHookHarness, home, state)

		args := testGatewayUninstallArgs(claudeHookHarness, home, state)
		args.Mail = answer
		plan, err := planHarnessGatewayUninstall(args, adapter)
		if err != nil {
			t.Fatal(err)
		}
		if ask := plan.MailAsk; ask == nil || ask.Name != "Claude Code" || !ask.LeavesOut || !strings.Contains(ask.Question(), "Anthropic's") {
			t.Fatalf("%s: the ask: %+v", answer, ask)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
		settings := testGatewayRead(t, filepath.Join(home, ".claude", "settings.json"))
		for _, rule := range []string{`"mcp__ur__calendar_list"`, `"mcp__ur__mail_list"`, `"mcp__ur__mail_read"`} {
			if strings.Contains(settings, rule) != (answer == McpHarnessMailWithhold) {
				t.Errorf("%s: %s in settings.json: %v", answer, rule, strings.Contains(settings, rule))
			}
		}
		want := testGatewayRead(t, filepath.Join(plain, ".claude", "settings.json"))
		if got := strings.ReplaceAll(settings, home, plain); got != want {
			t.Errorf("%s: settings.json after the uninstall:\n%s\nwant:\n%s", answer, got, want)
		}
		if seal := testGatewayUserSeal(t, claudeHookHarness, state); seal.Gateway != nil || seal.MailAsk != answer {
			t.Errorf("%s: the seal after the uninstall: gateway %+v, answer %q", answer, seal.Gateway, seal.MailAsk)
		}
		if testHarnessChanged(t, testHarnessCheck(state), claudeHookHarness, "") {
			t.Errorf("%s: the uninstall reads changed", answer)
		}
	}
}

// Cursor's settings cannot leave one tool of a server out, so a no at the uninstall is refused as an install's no is
// (ErrHarnessMailWithheld) and the install stays as it was, while a yes is planned and sealed. Cursor takes no gateway
// settings (Q-GW-2), so ur uninstall-harness cursor itself is refused before any ask.
func TestGatewayUninstallMailAskCursorRefusesNo(t *testing.T) {
	if _, err := PlanHarnessGatewayUninstall(testGatewayUninstallArgs(cursorHookHarness, t.TempDir(), t.TempDir())); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("cursor's uninstall: %v", err)
	}
	adapter := newTestGatewayStandInAdapter(cursorHookHarness, filepath.Join(".cursor", "mcp.json"))
	home := testHarnessHome(t, cursorHookHarness)
	state := t.TempDir()
	testGatewayStandInInstall(t, adapter, cursorHookHarness, home, state)
	args := testGatewayUninstallArgs(cursorHookHarness, home, state)
	plan, err := planHarnessGatewayUninstall(args, adapter)
	if err != nil {
		t.Fatal(err)
	}
	if ask := plan.MailAsk; ask == nil || ask.Name != "Cursor" || ask.LeavesOut || !strings.Contains(ask.Question(), "nothing is installed") {
		t.Fatalf("the ask: %+v", ask)
	}
	args.Mail = McpHarnessMailWithhold
	if _, err := planHarnessGatewayUninstall(args, adapter); !errors.Is(err, ErrHarnessMailWithheld) {
		t.Errorf("cursor's no: %v", err)
	}
	if seal := testGatewayUserSeal(t, cursorHookHarness, state); seal.Gateway == nil || seal.MailAsk != McpHarnessMailUnasked {
		t.Errorf("a refused no changed the seal: gateway %+v, answer %q", seal.Gateway, seal.MailAsk)
	}
	args.Mail = McpHarnessMailAllow
	plan, err = planHarnessGatewayUninstall(args, adapter)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	if seal := testGatewayUserSeal(t, cursorHookHarness, state); seal.Gateway != nil || seal.MailAsk != McpHarnessMailAllow {
		t.Errorf("cursor's yes: gateway %+v, answer %q", seal.Gateway, seal.MailAsk)
	}
	if testHarnessChanged(t, testHarnessCheck(state), cursorHookHarness, "") {
		t.Error("cursor's yes reads changed")
	}
}
