package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// GW-M12-07's commands (DESIGN-COMPUTE §8.8): ur install codex --gateway against a control daemon whose model,
// disclosure and gateway methods a test fakes, into a temporary home with a fake unit runner, so nothing reaches the
// person's own files, launchd or systemd; ur uninstall --gateway; and ur gateway config per harness. Every model, id and
// path is synthetic.

// The synthetic ur every test install names.
const testUrGatewayUrPath = "/opt/ur/bin/ur"

// The synthetic network the fake daemon's grants stand on.
var testUrGatewayNetworkId = sidecar.Id{0x0b, 0x5e, 0x11, 0x0d, 0x21, 0x2c, 0x4e, 0x70, 0x8f, 0x01, 0x6a, 0x3d, 0x52, 0x9c, 0x7e, 0x44}

// A fake daemon's model, disclosure and gateway methods, recording what each was asked.
type testUrGatewayDaemon struct {
	stateLock sync.Mutex
	// models.settings' answer and models.set's record
	settings *sidecar.InferModelsSettings
	sets     []*sidecar.DaemonModelsSetParams
	// models.list's
	listing *sidecar.InferModelsListing
	// compute.disclosure.list's, and the acks
	disclosures *sidecar.ComputeDisclosureList
	acks        []string
	// the grants made, revoked and standing, and the network each list named
	grants  []*sidecar.GatewayGrant
	made    int
	revoked []sidecar.Id
	listed  []string
	port    int
	// Runs before a grant is made, nil for nothing.
	making func()
}

func newTestUrGatewayDaemon() *testUrGatewayDaemon {
	return &testUrGatewayDaemon{
		settings: &sidecar.InferModelsSettings{SignInMail: "withhold"},
		listing: &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{
			{Name: "chutes-kimi-k3-tee-high", Names: []string{"chutes-kimi-k3-tee-high"}, Alias: "chutes-kimi-k3-tee", Provider: "chutes",
				Kind: sidecar.InferCatalogKindTee, Label: sidecar.ComputeLabelAp, Efforts: []sidecar.InferEffort{sidecar.InferEffortHigh},
				DefaultEffort: sidecar.InferEffortHigh, ContextWindow: 131072, MaxOutput: 32768, Tools: true,
				Modalities: []sidecar.InferModality{sidecar.InferModalityText}, DisclosureId: "inference:chutes", Signed: true},
			{Name: "engy-glm-5.2-high", Names: []string{"engy-glm-5.2-off", "engy-glm-5.2-high"}, Alias: "engy-glm-5.2", Provider: "engy",
				Kind: sidecar.InferCatalogKindDirect, Label: sidecar.ComputeLabelNone, Efforts: []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortHigh},
				DefaultEffort: sidecar.InferEffortHigh, ContextWindow: 65536, MaxOutput: 8192, Tools: true,
				Modalities: []sidecar.InferModality{sidecar.InferModalityText}, DisclosureId: "inference:engy", Signed: true},
		}},
		disclosures: &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{
			{Id: "inference:chutes", Version: 1, Asks: true, Scope: sidecar.ComputeDisclosureScopePerson, Summary: "synthetic chutes summary"},
			{Id: "inference:engy", Version: 1, Asks: true, Scope: sidecar.ComputeDisclosureScopePerson, Summary: "synthetic engy summary"},
			{Id: "search:parallel", Version: 2, Asks: true, Scope: sidecar.ComputeDisclosureScopePerson, Summary: "synthetic search summary"},
		}},
		port: 30123,
	}
}

// Each fake method.
func (self *testUrGatewayDaemon) methods() []*sidecar.DaemonMethod {
	decode := func(call *sidecar.DaemonCall, params any) {
		json.Unmarshal(call.Params, params)
	}
	return []*sidecar.DaemonMethod{
		{Name: sidecar.DaemonMethodModelsSettings, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.settings, nil
		}},
		{Name: sidecar.DaemonMethodModelsList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return self.listing, nil
		}},
		{Name: sidecar.DaemonMethodModelsSet, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonModelsSetParams{}
			decode(call, params)
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.sets = append(self.sets, params)
			if self.settings.Harness == nil {
				self.settings.Harness = map[string]map[string]string{}
			}
			if self.settings.Harness[params.Harness] == nil {
				self.settings.Harness[params.Harness] = map[string]string{}
			}
			self.settings.Harness[params.Harness][params.Tier] = params.Model
			return self.settings, nil
		}},
		{Name: sidecar.DaemonMethodComputeDisclosureList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return self.disclosures, nil
		}},
		{Name: sidecar.DaemonMethodComputeDisclosureOpen, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.DaemonComputeDisclosureActReply{}, nil
		}},
		{Name: sidecar.DaemonMethodComputeDisclosureAck, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonComputeDisclosureActParams{}
			decode(call, params)
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.acks = append(self.acks, params.Id)
			return &sidecar.DaemonComputeDisclosureActReply{Id: params.Id, Version: params.Version}, nil
		}},
		{Name: sidecar.DaemonMethodGatewayGrants, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.GatewayGrantsParams{}
			decode(call, params)
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			switch params.Action {
			case sidecar.GatewayGrantsActionMake:
				if self.making != nil {
					self.making()
				}
				label := params.Agent
				if label == "" {
					label = params.Harness
				}
				grant := &sidecar.GatewayGrant{GrantId: sidecar.NewId(), Harness: params.Harness, AgentLabel: label, AgentId: sidecar.NewId()}
				self.grants = append(self.grants, grant)
				self.made += 1
				return &sidecar.GatewayGrantsReply{Grants: []*sidecar.GatewayGrantView{{NetworkId: testUrGatewayNetworkId, Grant: grant}}}, nil
			case sidecar.GatewayGrantsActionRevoke:
				self.revoked = append(self.revoked, *params.GrantId)
				self.grants = slices.DeleteFunc(self.grants, func(grant *sidecar.GatewayGrant) bool { return grant.GrantId == *params.GrantId })
				return &sidecar.GatewayGrantsReply{Revoked: true}, nil
			}
			self.listed = append(self.listed, params.Network)
			views := []*sidecar.GatewayGrantView{}
			for _, grant := range self.grants {
				views = append(views, &sidecar.GatewayGrantView{NetworkId: testUrGatewayNetworkId, Grant: grant})
			}
			return &sidecar.GatewayGrantsReply{Grants: views}, nil
		}},
		{Name: sidecar.DaemonMethodGatewayStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.grants) == 0 {
				return &sidecar.GatewayServerStatus{}, nil
			}
			return &sidecar.GatewayServerStatus{Port: self.port, Hold: true, Serving: true}, nil
		}},
	}
}

// A ur over a fake daemon, its install into a temporary home under a fake unit runner, answering the tty's lines.
type testUrGatewayWorld struct {
	t       *testing.T
	daemon  *testUrGatewayDaemon
	cli     *urCli
	stdout  *strings.Builder
	stderr  *strings.Builder
	tty     *testTty
	runner  *testUnitRunner
	home    string
	state   string
	written func() string
}

func newTestUrGatewayWorld(t *testing.T, lines ...string) *testUrGatewayWorld {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the install's paths are POSIX's")
	}
	directory := shortTestDirectory(t)
	fake := newTestUrGatewayDaemon()
	daemon := startTestUrMethodsDaemon(t, directory, &testUrDaemonTarget{}, fake.methods()...)
	home := syncedTestDirectory(t)
	state := syncedTestDirectory(t)
	runner := &testUnitRunner{}
	cli := newUnitTestUrCli(t, daemon.socketPath, home, runner)
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cli.stdout, cli.stderr = stdout, stderr
	cli.stateDirectory = func(instance string) (string, error) { return state, nil }
	tty := &testTty{lines: lines}
	cli.openTty = func() (urTty, error) { return tty, nil }
	executable, oldHome := urHarnessExecutable, urHarnessHome
	urHarnessExecutable = func() (string, error) { return testUrGatewayUrPath, nil }
	urHarnessHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { urHarnessExecutable, urHarnessHome = executable, oldHome })
	return &testUrGatewayWorld{t: t, daemon: fake, cli: cli, stdout: stdout, stderr: stderr, tty: tty, runner: runner, home: home, state: state}
}

// Runs ur with args, answering its exit code.
func (self *testUrGatewayWorld) run(args ...string) int {
	return self.cli.main(context.Background(), append([]string{"ur"}, args...))
}

// What ur wrote to the tty so far.
func (self *testUrGatewayWorld) ttyText() string {
	self.tty.stateLock.Lock()
	defer self.tty.stateLock.Unlock()
	return self.tty.written.String()
}

// A file of the home's, "" where absent.
func (self *testUrGatewayWorld) file(relative string) string {
	content, err := os.ReadFile(filepath.Join(self.home, relative))
	if err != nil {
		return ""
	}
	return string(content)
}

// A tier the models key maps no model to is asked on the terminal from the models this device may use that call tools,
// and the answer written into models.harness through the daemon's Confirm method before any file names it; the grant is
// made, the daemon's unit installed, the disclosures of the model written and of search asked, and Codex's profile
// names the chosen model on the gateway's port.
func TestUnmappedTierAskedOnTty(t *testing.T) {
	world := newTestUrGatewayWorld(t, "2", sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y")
	if code := world.run("install", "codex", "--gateway"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, world.stderr.String())
	}
	text := world.ttyText()
	if !strings.Contains(text, "1  chutes-kimi-k3-tee-high") || !strings.Contains(text, "2  engy-glm-5.2-off") {
		t.Errorf("the tier's choices on the terminal:\n%s", text)
	}
	world.daemon.stateLock.Lock()
	sets := world.daemon.sets
	acks := slices.Clone(world.daemon.acks)
	made := world.daemon.made
	world.daemon.stateLock.Unlock()
	if len(sets) != 1 || sets[0].Harness != "codex" || sets[0].Tier != "model" || sets[0].Model != "engy-glm-5.2-off" {
		t.Fatalf("models.set: %+v", sets)
	}
	if !slices.Equal(acks, []string{"inference:engy", "search:parallel"}) {
		t.Errorf("the acknowledgments: %v", acks)
	}
	if made != 1 {
		t.Errorf("%d grants made", made)
	}
	profile := world.file(".codex/ur.config.toml")
	if !strings.Contains(profile, `model = "engy-glm-5.2-off"`) || !strings.Contains(profile, "127.0.0.1:30123") ||
		!strings.Contains(profile, `command = "`+testUrGatewayUrPath+`"`) ||
		!strings.Contains(profile, `"--network", "`+testUrGatewayNetworkId.String()+`"`) {
		t.Errorf("the profile:\n%s", profile)
	}
	if !strings.Contains(world.file(".codex/ur-models.json"), `"slug": "engy-glm-5.2-off"`) {
		t.Errorf("the model catalog:\n%s", world.file(".codex/ur-models.json"))
	}
	if len(world.runner.ran()) == 0 {
		t.Error("the daemon's unit was not installed")
	}
	if !strings.Contains(world.stdout.String(), "codex --profile ur") {
		t.Errorf("stdout: %s", world.stdout.String())
	}
}

// Asked once each: the disclosures of the models written into the harness's settings and search's, never another
// model's; and a model the models key maps already is asked nothing.
func TestDisclosuresAskedForWrittenModels(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y")
	world.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	if code := world.run("install", "codex", "--gateway"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, world.stderr.String())
	}
	world.daemon.stateLock.Lock()
	defer world.daemon.stateLock.Unlock()
	if !slices.Equal(world.daemon.acks, []string{"inference:chutes", "search:parallel"}) || len(world.daemon.sets) != 0 {
		t.Errorf("acks %v, sets %v", world.daemon.acks, world.daemon.sets)
	}
	if strings.Contains(world.ttyText(), "synthetic engy summary") {
		t.Error("a model not written was asked about")
	}
}

// A harness on the gateway searches through MCP, which may ask either search engine: each one's disclosure is asked, the
// default engine's first (decision 1498).
func TestDisclosuresAskedForBothSearchEngines(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment,
		sidecar.HarnessDisclosureAcknowledgment, "y")
	world.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	world.daemon.disclosures.Disclosures = append(world.daemon.disclosures.Disclosures, &sidecar.ComputeDisclosureView{
		Id: "search:brave", Version: 1, Asks: true, Scope: sidecar.ComputeDisclosureScopePerson, Summary: "synthetic default engine summary"})
	if code := world.run("install", "codex", "--gateway"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, world.stderr.String())
	}
	world.daemon.stateLock.Lock()
	defer world.daemon.stateLock.Unlock()
	if !slices.Equal(world.daemon.acks, []string{"inference:chutes", "search:brave", "search:parallel"}) {
		t.Errorf("the acknowledgments: %v", world.daemon.acks)
	}
}

// On a tagged or cloud sidecar, whose disclosures the network acknowledges, the install asks no one: it names each
// disclosure of the models it writes the network has not acknowledged, for an Owner or Admin, and writes the files.
func TestTaggedSidecarNamesNetworkDisclosures(t *testing.T) {
	world := newTestUrGatewayWorld(t, "y")
	world.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	for _, view := range world.daemon.disclosures.Disclosures {
		view.Scope = sidecar.ComputeDisclosureScopeNetwork
	}
	if code := world.run("install", "codex", "--gateway"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, world.stderr.String())
	}
	if text := world.ttyText(); strings.Contains(text, sidecar.HarnessDisclosureAcknowledgment) {
		t.Errorf("a disclosure was asked on a tagged sidecar:\n%s", text)
	}
	out := world.stdout.String()
	for _, id := range []string{"inference:chutes", "search:parallel"} {
		if !strings.Contains(out, "ur disclosures ack "+id+" --network") {
			t.Errorf("%s not named for an Owner or Admin:\n%s", id, out)
		}
	}
	if len(world.daemon.acks) != 0 || world.file(".codex/ur.config.toml") == "" {
		t.Errorf("acks %v, or no profile written", world.daemon.acks)
	}
}

// Cursor's gateway is refused, naming the servers that its models are called from, before anything is made or written; and --default needs --gateway.
func TestCursorGatewayRefusedByUr(t *testing.T) {
	world := newTestUrGatewayWorld(t)
	if code := world.run("install", "grok", "--gateway"); code == urExitOk || !strings.Contains(world.stderr.String(), "its own servers") {
		t.Errorf("grok: exit %d, %s", code, world.stderr.String())
	}
	if code := world.run("install", "codex", "--default"); code == urExitOk || !strings.Contains(world.stderr.String(), "--gateway") {
		t.Errorf("--default alone: exit %d, %s", code, world.stderr.String())
	}
	if world.daemon.made != 0 || world.file(".codex/config.toml") != "" {
		t.Error("a refused install made a grant or wrote a file")
	}
}

// A person who declines the files leaves no grant the install made, and no file.
func TestDeclinedGatewayInstallRevokesItsGrant(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "n")
	world.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	if code := world.run("install", "codex", "--gateway"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, world.stderr.String())
	}
	world.daemon.stateLock.Lock()
	defer world.daemon.stateLock.Unlock()
	if world.daemon.made != 1 || len(world.daemon.revoked) != 1 || len(world.daemon.grants) != 0 {
		t.Errorf("made %d, revoked %v, standing %d", world.daemon.made, world.daemon.revoked, len(world.daemon.grants))
	}
	if world.file(".codex/ur.config.toml") != "" {
		t.Error("a declined install wrote the profile")
	}
}

// --default, then ur uninstall codex --gateway: Codex's own config takes the gateway as its provider, then gets its own
// values back, the gateway's files go, and its grant is revoked.
func TestUninstallHarnessRestoresAndRevokes(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y", "y")
	world.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	config := filepath.Join(world.home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("# the person's own\nmodel = \"gpt-example\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := world.run("install", "codex", "--gateway", "--default"); code != urExitOk {
		t.Fatalf("install: exit %d: %s", code, world.stderr.String())
	}
	if defaulted := world.file(".codex/config.toml"); !strings.Contains(defaulted, `model_provider = "ur"`) || strings.Contains(defaulted, "gpt-example") {
		t.Fatalf("the default:\n%s", defaulted)
	}
	if code := world.run("uninstall", "codex", "--gateway"); code != urExitOk {
		t.Fatalf("uninstall: exit %d: %s", code, world.stderr.String())
	}
	restored := world.file(".codex/config.toml")
	if !strings.Contains(restored, "model = \"gpt-example\"\n") || strings.Contains(restored, "model_provider") || strings.Contains(restored, "model_providers") {
		t.Errorf("config.toml after the uninstall:\n%s", restored)
	}
	if world.file(".codex/ur.config.toml") != "" || world.file(".codex/ur-models.json") != "" {
		t.Error("the gateway's own files stay")
	}
	world.daemon.stateLock.Lock()
	defer world.daemon.stateLock.Unlock()
	if len(world.daemon.revoked) != 1 || len(world.daemon.grants) != 0 {
		t.Errorf("revoked %v, standing %d", world.daemon.revoked, len(world.daemon.grants))
	}
	if listed := world.daemon.listed; len(listed) == 0 || listed[len(listed)-1] != testUrGatewayNetworkId.String() {
		t.Errorf("the uninstall's grants listed on %v, not the sealed network", listed)
	}
	if !strings.Contains(world.stdout.String(), "MCP entry, hooks and skill stay installed") {
		t.Errorf("stdout: %s", world.stdout.String())
	}
}

// ur gateway config prints each Chat Completions harness's settings in the ur gateway run form, its model checked
// against the catalog, a harness whose settings name a fixed URL with the runner's port; Codex is ur install's,
// Grok refused, and a model the catalog lacks, a harness no one knows or the retired claude-code name refused.
func TestGatewayConfigPerHarness(t *testing.T) {
	world := newTestUrGatewayWorld(t)
	for _, harness := range []string{"opencode", "goose", "aider", "zed", "continue", "cline", "roo", "pi"} {
		world.stdout.Reset()
		if code := world.run("gateway", "config", harness, "--model=engy-glm-5.2-high", "--port=41000"); code != urExitOk {
			t.Errorf("%s: exit %d: %s", harness, code, world.stderr.String())
			continue
		}
		out := world.stdout.String()
		if !strings.Contains(out, "ur gateway run "+harness) || !strings.Contains(out, "engy-glm-5.2-high") || strings.Contains(out, "<model>") {
			t.Errorf("%s:\n%s", harness, out)
		}
		if urGatewayConfigHarnesses[harness].fixedUrl && !strings.Contains(out, "--port=41000") {
			t.Errorf("%s names no fixed port:\n%s", harness, out)
		}
	}
	world.stdout.Reset()
	if code := world.run("gateway", "config", "codex"); code != urExitOk || !strings.Contains(world.stdout.String(), "ur install codex --gateway") {
		t.Errorf("codex: exit %d: %s", code, world.stdout.String())
	}
	world.stderr.Reset()
	if code := world.run("gateway", "config", "claude-code"); code == urExitOk || !strings.Contains(world.stderr.String(), "claude-code") {
		t.Errorf("the retired claude-code name: exit %d: %s", code, world.stderr.String())
	}
	if code := world.run("gateway", "config", "grok"); code == urExitOk {
		t.Error("grok's config printed")
	}
	if code := world.run("gateway", "config", "aider", "--model=nobody-nothing-high"); code == urExitOk {
		t.Error("a model the catalog lacks printed")
	}
	if code := world.run("gateway", "config", "unknown-harness"); code == urExitOk {
		t.Error("an unknown harness printed")
	}
}

// Installs Codex's gateway settings in world with its tier on Chutes' model, the disclosures acknowledged.
func (self *testUrGatewayWorld) installCodex() {
	self.t.Helper()
	self.daemon.stateLock.Lock()
	self.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	self.daemon.stateLock.Unlock()
	if code := self.run("install", "codex", "--gateway"); code != urExitOk {
		self.t.Fatalf("install: exit %d: %s", code, self.stderr.String())
	}
}

// ur status names a harness set to the gateway whose installed release is not on this release's tested list, its
// version read from its --version; it says nothing of a tested release or of a harness whose binary is not on the
// PATH, and says so where the version does not read.
func TestStatusNamesUntestedHarnessVersion(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y")
	world.installCodex()
	output := urGatewayHarnessVersionOutput
	t.Cleanup(func() { urGatewayHarnessVersionOutput = output })
	tested := sidecar.DefaultGatewaySettings().TestedHarnessVersions["codex"]
	for i, each := range []struct {
		printed string
		err     error
		want    string
	}{
		{printed: "codex-cli 0.172.0\n", want: "codex 0.172.0 is not a release this release's gateway was tested with (" + strings.Join(tested, ", ") + ")"},
		{printed: "codex-cli " + tested[len(tested)-1] + "\n"},
		{printed: "codex-cli v" + tested[0] + "\n"},
		{err: exec.ErrNotFound},
		{printed: "codex-cli (a build with no version)\n", want: "codex's version did not read"},
		{err: fmt.Errorf("exit status 1"), want: "codex's version did not read"},
	} {
		urGatewayHarnessVersionOutput = func(ctx context.Context, binary string, settings *sidecar.GatewaySettings) ([]byte, error) {
			if binary != "codex" {
				t.Errorf("case %d: ran %s", i, binary)
			}
			return []byte(each.printed), each.err
		}
		world.stdout.Reset()
		printUrGatewayHarnessVersions(context.Background(), world.cli)
		out := world.stdout.String()
		if each.want == "" && out != "" || each.want != "" && !strings.Contains(out, each.want) {
			t.Errorf("case %d: %q, want %q", i, out, each.want)
		}
	}
}

// A network's models key and catalog as the fake daemon holds them, for the daemon's refresh, counting the key's reads.
type testUrGatewaySource struct {
	daemon *testUrGatewayDaemon
	reads  int
	// the person's own provider keys, and how often they were read
	keys     []*sidecar.ProviderKeyView
	keyReads int
	// run once a read of the key has copied it, before the read answers: what overtakes the read
	during func()
}

func (self *testUrGatewaySource) InferModelsSettings(ctx context.Context) (*sidecar.InferModelsSettings, error) {
	settings, err := func() (*sidecar.InferModelsSettings, error) {
		self.daemon.stateLock.Lock()
		defer self.daemon.stateLock.Unlock()
		self.reads += 1
		encoded, err := json.Marshal(self.daemon.settings)
		if err != nil {
			return nil, err
		}
		settings := &sidecar.InferModelsSettings{}
		return settings, json.Unmarshal(encoded, settings)
	}()
	if during := self.during; during != nil {
		during()
	}
	return settings, err
}

func (self *testUrGatewaySource) InferModels(ctx context.Context, filter *sidecar.InferModelsFilter, pull *sidecar.InferPull) (*sidecar.InferModelsListing, error) {
	// a listing of its own each time, as the daemon's: what reads it takes entries out
	listing := *self.daemon.listing
	return &listing, nil
}

func (self *testUrGatewaySource) ProviderKeyViews(ctx context.Context) ([]*sidecar.ProviderKeyView, error) {
	self.keyReads += 1
	return self.keys, nil
}

// A logger keeping its warnings.
type testUrGatewayLog struct {
	sidecar.Logger
	stateLock sync.Mutex
	warnings  []string
}

func (self *testUrGatewayLog) Warningf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.warnings = append(self.warnings, fmt.Sprintf(format, args...))
}

func (self *testUrGatewayLog) warningCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.warnings)
}

// Maps Codex's tier to model in the fake daemon's models key.
func (self *testUrGatewayWorld) mapCodex(model string) {
	self.daemon.stateLock.Lock()
	defer self.daemon.stateLock.Unlock()
	self.daemon.settings.Harness["codex"]["model"] = model
}

// The daemon keeps Codex's gateway settings in step with the models key (§8.8): a config check wakes the refresher and
// holds as the files stand; a tier the key maps to another model renders the profile and model catalog again, after
// which the check reads unchanged; a pass within the interval reads the key no more; a tier mapped to a model the
// catalog does not offer leaves the files as they are, logged once; and a network not hosted yet says nothing and is
// asked again at the next pass, the interval or not.
func TestDaemonRendersModelsKeyChange(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y")
	world.installCodex()
	source := &testUrGatewaySource{daemon: world.daemon}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	log := &testUrGatewayLog{Logger: sidecar.NewNoopLogger()}
	settings := sidecar.DefaultGatewaySettings()
	executable := func() (string, error) { return testUrGatewayUrPath, nil }
	hosted := true
	refresher := newUrGatewayRefresher(&urGatewayRefresherArgs{
		StateDirectory: world.state,
		Ingest:         world.cli.ingest,
		Settings:       settings,
		Executable:     executable,
		Network: func(networkId sidecar.Id) (urGatewayModelsSource, bool) {
			return source, hosted && networkId == testUrGatewayNetworkId
		},
		Clock: clock,
		Log:   log,
	})
	ctx := context.Background()
	check := refresher.check(mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{
		StateDirectory: world.state,
		Executable:     executable,
		Ingest:         world.cli.ingest,
	}).Check)
	checkHolds := func(when string) {
		t.Helper()
		if changed, err := check(ctx, "codex", ""); changed || err != nil {
			t.Fatalf("%s: the check reads changed: %v", when, err)
		}
	}
	profileModel := func() string {
		for _, line := range strings.Split(world.file(".codex/ur.config.toml"), "\n") {
			if model, ok := strings.CutPrefix(line, "model = "); ok {
				return strings.Trim(model, `"`)
			}
		}
		return ""
	}

	checkHolds("a check before any change")
	select {
	case <-refresher.wake:
	default:
		t.Error("a check did not wake the refresher")
	}
	world.mapCodex("engy-glm-5.2-high")
	refresher.refreshAll(ctx)
	checkHolds("a check after the key's change")
	if model := profileModel(); model != "engy-glm-5.2-high" || !strings.Contains(world.file(".codex/ur-models.json"), `"slug": "engy-glm-5.2-high"`) {
		t.Fatalf("the profile names %s after the key's change", model)
	}
	world.mapCodex("chutes-kimi-k3-tee-high")
	refresher.refreshAll(ctx)
	if model := profileModel(); model != "engy-glm-5.2-high" || source.reads != 1 {
		t.Errorf("within the interval: the profile names %s, the key read %d times", model, source.reads)
	}
	clock.Advance(settings.HarnessRefreshInterval)
	refresher.refreshAll(ctx)
	checkHolds("a check past the interval")
	if model := profileModel(); model != "chutes-kimi-k3-tee-high" || source.reads != 2 {
		t.Errorf("past the interval: the profile names %s, the key read %d times", model, source.reads)
	}

	world.mapCodex("nobody-nothing-high")
	for range 2 {
		clock.Advance(settings.HarnessRefreshInterval)
		refresher.refreshAll(ctx)
		checkHolds("a check with a tier the catalog does not offer")
	}
	if model := profileModel(); model != "chutes-kimi-k3-tee-high" || log.warningCount() != 1 {
		t.Errorf("a tier the catalog does not offer: the profile names %s, %d warnings", model, log.warningCount())
	}

	hosted = false
	world.mapCodex("engy-glm-5.2-high")
	clock.Advance(settings.HarnessRefreshInterval)
	refresher.refreshAll(ctx)
	if model := profileModel(); model != "chutes-kimi-k3-tee-high" || log.warningCount() != 1 {
		t.Errorf("a network not hosted yet: the profile names %s, %d warnings", model, log.warningCount())
	}
	hosted = true
	refresher.refreshAll(ctx)
	if model := profileModel(); model != "engy-glm-5.2-high" {
		t.Errorf("once the network is hosted the profile names %s", model)
	}
	checkHolds("the check once the network is hosted")

	// ur install runs again while a pass reads the key, mapping the tier anew: the pass's read predates it, so
	// it writes nothing, and the next pass reads the key the install wrote
	clock.Advance(settings.HarnessRefreshInterval)
	source.during = func() {
		world.mapCodex("chutes-kimi-k3-tee-high")
		testUrGatewayReinstall(t, world, "chutes-kimi-k3-tee-high")
		source.during = nil
	}
	world.mapCodex("engy-glm-5.2-high")
	refresher.refreshAll(ctx)
	if model := profileModel(); model != "chutes-kimi-k3-tee-high" || log.warningCount() != 1 {
		t.Errorf("a pass whose read an install overtook: the profile names %s, %d warnings", model, log.warningCount())
	}
	refresher.refreshAll(ctx)
	if model := profileModel(); model != "chutes-kimi-k3-tee-high" {
		t.Errorf("the pass after the install: the profile names %s", model)
	}
	checkHolds("the check after the install")
}

// A pass gives Codex a model of the person's own key while the switch for it is on. Once it is off the files stand as they
// are, and the log says how to turn it on.
func TestDaemonRendersKeyModelWhileOn(t *testing.T) {
	const name = "anthropickey-claude-opus-5-5-high"
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "y")
	world.installCodex()
	world.daemon.listing.Entries = append(world.daemon.listing.Entries, &sidecar.InferModelsEntry{Kind: sidecar.InferCatalogKindKey, Provider: "anthropickey",
		Alias: "anthropickey-claude-opus-5-5", Name: name, Names: []string{name}, DefaultEffort: "high", Tools: true, ContextWindow: 1_000_000, MaxOutput: 32_000})
	app := &sidecar.ProviderKeyAppView{Harness: "codex", Here: true}
	view := testUrProviderKeyView()
	view.Apps = []*sidecar.ProviderKeyAppView{app}
	source := &testUrGatewaySource{daemon: world.daemon, keys: []*sidecar.ProviderKeyView{view}}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	log := &testUrGatewayLog{Logger: sidecar.NewNoopLogger()}
	settings := sidecar.DefaultGatewaySettings()
	refresher := newUrGatewayRefresher(&urGatewayRefresherArgs{
		StateDirectory: world.state,
		Ingest:         world.cli.ingest,
		Settings:       settings,
		Executable:     func() (string, error) { return testUrGatewayUrPath, nil },
		Network:        func(networkId sidecar.Id) (urGatewayModelsSource, bool) { return source, true },
		Clock:          clock,
		Log:            log,
	})
	world.mapCodex(name)
	refresher.refreshAll(t.Context())
	if profile := world.file(".codex/ur.config.toml"); strings.Contains(profile, name) || log.warningCount() != 1 || !strings.Contains(log.warnings[0], "ur provider-key gateway anthropickey --harness=codex on") {
		t.Fatalf("off: %q, the profile %s", log.warnings, profile)
	}
	app.Allowed = true
	clock.Advance(settings.HarnessRefreshInterval)
	refresher.refreshAll(t.Context())
	if profile := world.file(".codex/ur.config.toml"); !strings.Contains(profile, name) || source.keyReads != 2 {
		t.Fatalf("on: %d reads, the profile %s", source.keyReads, profile)
	}
}

// Installs Codex's gateway settings again in world through mcp, as ur install would with its tier on model.
func testUrGatewayReinstall(t *testing.T, world *testUrGatewayWorld, model string) {
	t.Helper()
	settings := &sidecar.InferModelsSettings{Harness: map[string]map[string]string{"codex": {"model": model}}}
	tiers, models, _, err := urGatewayModels("codex", settings, world.daemon.listing)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := mcp.PlanHarnessInstall(&mcp.HarnessInstallArgs{
		Harness:        "codex",
		Home:           world.home,
		UrPath:         testUrGatewayUrPath,
		StateDirectory: world.state,
		Gateway: &mcp.HarnessGateway{Port: world.daemon.port, NetworkId: testUrGatewayNetworkId, Tiers: tiers, Models: models,
			StreamIdleTimeoutMillis: sidecar.DefaultGatewaySettings().HarnessStreamIdleTimeout.Milliseconds()},
		Ingest: world.cli.ingest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
}
