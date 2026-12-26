//go:build !ios_extension && !sidecar_http && !js

// A synthetic enrolled device and an in-process enclave, exercising the real
// sealed kind 19. The broker records its opaque request only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The same public fixture is independently fetched at review and inside this runner.
type importRunnerFixture struct {
	*importFixture
	testComputeDetailOpener
	disclosures   []string
	block         string
	broker        [][]byte
	steps         []string
	substitute    bool
	installs      *ProgramImportInstall
	config        map[string][]byte
	script        string
	network       *ProgramImportNetwork
	lookups       []string
	injectPrivate bool
	saved         []*ProgramImportProgress
}

// The enrolled gateway supplies all three per-million prices.
func (self *importRunnerFixture) ImportModelPrice(ctx context.Context, model string) (ProgramImportModelPrice, error) {
	if model != "fixture-model" {
		return ProgramImportModelPrice{}, ErrProgramImportChanged
	}
	return ProgramImportModelPrice{Model: model, InputNanoUsdPerMillion: 1_000_000, OutputNanoUsdPerMillion: 3_000_000, CachedInputNanoUsdPerMillion: 200_000}, nil
}

// No source, commit or values are needed to obtain a signed price.
func (self *importRunnerFixture) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	action := testComputeActions(self.t)[SidecarActionEnclaveCreate]
	action.Version = canonicalActionVersionCompute
	action.Enclave.Shape = size
	return action, nil
}

// First-use notices must have been accepted before any broker request.
func (self *importRunnerFixture) RequireDisclosure(ctx context.Context, id string) error {
	self.disclosures = append(self.disclosures, id)
	if self.block == id {
		return ErrProgramImportTree
	}
	return nil
}

// Uses the enrolled-device test key and a deterministic nonce.
func (self *importRunnerFixture) SealActionDetail5(ctx context.Context, action *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail5) (*StoredCanonicalAction, error) {
	return testComputeBuilt(self.t, action, detail), nil
}

// Records exactly the bytes which may be sent, then opens the enclave.
func (self *importRunnerFixture) CreateImport(ctx context.Context, action *StoredCanonicalAction, run func(context.Context, Id, *StoredCanonicalAction, ProgramImportEnclave) error) error {
	self.broker = append(self.broker, bytes.Clone(action.Bytes))
	if self.substitute {
		action.Bytes[0] ^= 1
	}
	if self.block == "declined" {
		return fmt.Errorf("%w: approval fixture", ErrApprovalDenied)
	}
	id, err := IdFromBytes(action.Action.Enclave.EnclaveId)
	if err != nil {
		return err
	}
	if self.block == "wrong enclave" {
		id[0] ^= 1
	}
	return run(ctx, id, action, self)
}

// Uses the ordinary public egress check even on setup's restricted network.
func (self *importRunnerFixture) AddressCheck() *EgressAddressCheck {
	return &EgressAddressCheck{NetworkPrefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")}}
}

// A mixed public and private answer must invalidate an earlier grant.
func (self *importRunnerFixture) PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	self.lookups = append(self.lookups, host)
	addresses := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	if self.injectPrivate {
		addresses = append(addresses, netip.MustParseAddr("198.51.100.130"))
	}
	return addresses, nil
}

// No socket, gateway or secret is available through this phase's API.
func (self *importRunnerFixture) Setup(ctx context.Context, request *ProgramImportSetup) error {
	self.steps = append(self.steps, "setup")
	self.network = request.Network
	self.script = request.Script
	if request.Script == "" {
		return nil
	}
	if request.Script != "./setup" || len(request.Environment) != 2 || request.Environment["DO_NOT_TRACK"] != "1" {
		self.t.Fatal(request.Script, request.Environment)
	}
	network := self.network
	registry := "registry.example"
	dest := netip.MustParseAddrPort("192.0.2.10:443")
	if network.Permit(registry, "tcp", dest, 0) {
		self.t.Fatal("address was never resolved")
	}
	if _, err := network.Resolve(ctx, "other.source.example"); err == nil || len(self.lookups) != 0 {
		self.t.Fatal("unlisted lookup")
	}
	if _, err := network.Resolve(ctx, registry); err != nil {
		self.t.Fatal(err)
	}
	if !network.Permit(registry, "tcp", dest, 43) || network.Permit(registry, "udp", dest, 0) || network.Permit(registry, "tcp", netip.MustParseAddrPort("192.0.2.10:80"), 0) || network.Permit("other.source.example", "tcp", dest, 0) {
		self.t.Fatal("TCP 443 grant")
	}
	self.injectPrivate = true
	if _, err := network.Resolve(ctx, registry); err == nil || network.Permit(registry, "tcp", dest, 0) {
		self.t.Fatal("mixed answer")
	}
	self.injectPrivate = false
	self.config = map[string][]byte{"setup/pack-hooks.json": []byte("{}")}
	return nil
}

// Install receives the chosen items only, after setup access has been revoked.
func (self *importRunnerFixture) Install(ctx context.Context, request *ProgramImportInstall) error {
	self.steps = append(self.steps, "install")
	if _, err := self.network.Resolve(ctx, "registry.example"); err == nil {
		self.t.Fatal("setup resolver still active")
	}
	self.installs = request
	if self.config == nil {
		self.config = map[string][]byte{}
	}
	for name, content := range request.Trust {
		self.config[name] = []byte(content)
	}
	return nil
}

// The sealed files are local to this runner.
func (self *importRunnerFixture) Configuration(ctx context.Context) (map[string][]byte, error) {
	return self.config, nil
}

// Snapshot may be created only after a successful seal.
func (self *importRunnerFixture) Snapshot(ctx context.Context, name string, seal ProgramSha256) (ProgramSha256, error) {
	self.steps = append(self.steps, "snapshot")
	if !strings.HasPrefix(name, "imports/") || !strings.HasSuffix(name, "/snapshot.tar.zst") || seal == (ProgramSha256{}) {
		self.t.Fatal(name, seal)
	}
	return sha256.Sum256([]byte("fixture snapshot")), nil
}

// One approval covers precisely these files, on either supported harness.
func TestProgramImportSetup(t *testing.T) {
	settings := DefaultProgramSettings()
	for _, harness := range []string{"claude", "codex"} {
		host := &importRunnerFixture{importFixture: testImportFixture(t)}
		review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Harness: harness, SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true, "plugin/hooks/hooks.json": true}})
		if err != nil {
			t.Fatal(err)
		}
		state, err := settings.GetProgramImport(t.Context(), host, host, review.Reference)
		if err != nil || state.Phase != "ready" || state.Reference.Snapshot == "" || state.Reference.Enclave == "" {
			t.Fatal(state, err)
		}
		if !slices.Equal(host.disclosures, []string{"import:enclave", "enclave:hippius"}) || !slices.Equal(host.steps, []string{"setup", "install", "snapshot"}) || len(host.broker) != 1 || host.resolves != 1 {
			t.Fatal(host.steps, host.disclosures)
		}
		for _, private := range []string{"folding", "fixtures", review.Reference.Fields.Source, "registry.example", "fixture-model", "plugin/hooks/hooks.json", "DO_NOT_TRACK", review.Reference.Fields.Commit} {
			if bytes.Contains(host.broker[0], []byte(private)) {
				t.Fatal("clear import value", private)
			}
		}
		if len(state.Usage) != 3 || !state.Usage[0].Denied || state.Usage[1].Bytes != 43 || !state.Usage[2].Denied {
			t.Fatal(state.Usage)
		}
		if !slices.Equal(host.installs.Command, importInstallCommand(harness)) || host.installs.Egress != "default" {
			t.Fatal(host.installs)
		}
		switch harness {
		case "claude":
			if !bytes.Contains(host.config[".claude.json"], []byte("hasTrustDialogAccepted")) || !bytes.Contains(host.config["managed-settings.json"], []byte("allowManagedHooksOnly")) {
				t.Fatal("missing trust")
			}
		case "codex":
			if !bytes.Contains(host.config[".codex/config.toml"], []byte("trusted_hash")) || !bytes.Contains(host.config[".codex/config.toml"], []byte("trust_level")) {
				t.Fatal("missing trust")
			}
		}
		if err := state.CheckInstall(t.Context(), host); err != nil {
			t.Fatal(err)
		}
		host.config["setup/pack-hooks.json"] = []byte("changed")
		if err := state.CheckInstall(t.Context(), host); err == nil || err.Error() != "changed since import" {
			t.Fatal("changed hook", err)
		}
	}
}

// Missing notices and a substituted effect stop before any setup. A changed tree fails at fetch.
func TestProgramImportSetupStopsBeforePlacement(t *testing.T) {
	settings := DefaultProgramSettings()
	for _, block := range []string{"import:enclave", "enclave:hippius", "approval", "wrong enclave", "declined", "tree", "none"} {
		host := &importRunnerFixture{importFixture: testImportFixture(t), block: block}
		review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		host.substitute = block == "approval"
		if block == "tree" {
			host.files["LICENSE"] = importFile{data: []byte("different")}
		}
		state, err := settings.GetProgramImport(t.Context(), host, host, review.Reference)
		if block == "none" {
			if err != nil || state.Phase != "ready" || host.script != "" || slices.ContainsFunc(host.installs.Items, func(item ProgramImportItem) bool { return item.Kind == "hooks" || item.Kind == "server" }) {
				t.Fatal(state, err)
			}
			// what the review left off goes along, so no plugin's own installer brings it (§43.6)
			off := slices.DeleteFunc(slices.Clone(review.Items), func(item ProgramImportItem) bool { return item.Enabled })
			if len(off) == 0 || !slices.EqualFunc(host.installs.Off, off, func(a, b ProgramImportItem) bool { return a.Path == b.Path }) {
				t.Fatalf("the install is told %+v is off, not %+v", host.installs.Off, off)
			}
			continue
		}
		if err == nil || len(host.steps) != 0 {
			t.Fatal(block, state, err)
		}
		if block == "declined" && !errors.Is(err, ErrProgramImportDeclined) {
			t.Fatal("the person who declined doesn't read so", err)
		}
		if block == "tree" && (!errors.Is(err, ErrProgramImportChanged) || state.Phase != "fetch") {
			t.Fatal(state, err)
		}
		if strings.Contains(block, ":") && len(host.broker) > 0 {
			t.Fatal("notice missing before approval")
		}
	}
}

// Each URL's body and declared name are checked against the public site index.
func TestProgramImportSite(t *testing.T) {
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	origin := "https://source.example"
	index := origin + "/.well-known/agent-skills/index.json"
	skill := []byte("---\nname: folding\n---\nA bird.")
	manifest := fmt.Sprintf(`{"skills":[{"name":"folding","url":"/paper/SKILL.md","sha256":"%x"}]}`, sha256.Sum256(skill))
	host.resources = map[string][]byte{index: []byte(manifest), origin + "/paper/SKILL.md": skill}
	review, err := settings.DetectProgramImport(t.Context(), host, host, origin, ProgramImportOptions{})
	if err != nil || review.Reference.Fields.Harness != "codex" || review.Reference.Fields.Commit != fmt.Sprintf("%x", sha256.Sum256([]byte(manifest))) {
		t.Fatal(review, err)
	}
	for _, bad := range []string{
		strings.Replace(manifest, "/paper", "http://source.example/paper", 1),
		strings.Replace(manifest, fmt.Sprintf("%x", sha256.Sum256(skill)), strings.Repeat("0", 64), 1),
		`{"skills":[]}`,
	} {
		host.resources[index] = []byte(bad)
		if _, err := settings.DetectProgramImport(t.Context(), host, host, origin, ProgramImportOptions{}); err == nil {
			t.Fatal(bad)
		}
	}
}

// The fixture vault accepts only a finished snapshot and its enclave.
func (self *importRunnerFixture) SaveImport(ctx context.Context, state *ProgramImportProgress) error {
	if state.Phase != "ready" || state.Reference == nil || state.Reference.Enclave == "" || state.Reference.Snapshot == "" {
		return ErrProgramImportChanged
	}
	self.saved = append(self.saved, state)
	return nil
}

// A vault view for the local list and the named show operation.
func (self *importRunnerFixture) ListImports(ctx context.Context) ([]*ProgramImportProgress, error) {
	return slices.Clone(self.saved), nil
}

// The local list returns a detached view. Both the installation coordinates
// and the complete approved settings must match the retained installation.
func (self *importRunnerFixture) matchesInstallation(view *ProgramImportReference) bool {
	if len(self.saved) != 1 || self.saved[0] == nil || view == nil || view.Fields == nil {
		return false
	}
	saved := self.saved[0].Reference
	return saved != nil && saved != view && saved.Fields != view.Fields &&
		saved.Name == view.Name && saved.Task == view.Task && saved.Enclave == view.Enclave &&
		saved.Snapshot == view.Snapshot && saved.Removed == view.Removed && proto.Equal(saved.Fields, view.Fields)
}

// The same service called by the local daemon at Detect, Get and List. A moved
// source or an invalid item never reaches the broker, even on a confirmed call.
func TestProgramImportMemberService(t *testing.T) {
	host := &importRunnerFixture{importFixture: testImportFixture(t)}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	ctx := t.Context()
	request := &ProgramPackRequest{Input: "fixtures/folding", Ref: "release", Options: ProgramImportOptions{SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true}}}
	review, err := settings.DetectPack(ctx, request)
	if err != nil || review.Reference.Fields.Ref != "release" || len(host.saved) != 0 || len(host.broker) != 0 {
		t.Fatal(review, err)
	}
	if review.Offer == nil || review.Offer.Provider != "hippius" || review.Offer.PricePerHour != 120_000_000 {
		t.Fatal("missing verified offer", review.Offer)
	}
	for _, stale := range []*ProgramImportOffer{nil, {Provider: "different", Label: review.Offer.Label, PricePerHour: review.Offer.PricePerHour}, {Provider: review.Offer.Provider, Label: review.Offer.Label, PricePerHour: 1}} {
		if _, err := settings.GetPack(ctx, review.Reference, stale, true); !errors.Is(err, ErrProgramImportChanged) || len(host.broker) > 0 || len(host.disclosures) > 0 {
			t.Fatal("changed offer reached approval", err)
		}
	}
	if _, err := settings.GetPack(ctx, review.Reference, review.Offer, false); !errors.Is(err, ErrProgramConfirmationRequired) || len(host.broker) > 0 {
		t.Fatal("unconfirmed", err)
	}
	manifest := host.files["LICENSE"]
	delete(host.files, "LICENSE")
	if _, err := settings.GetPack(ctx, review.Reference, review.Offer, true); !errors.Is(err, ErrProgramImportShared) || len(host.broker) > 0 || len(host.saved) > 0 {
		t.Fatal("changed licence", err)
	}
	host.files["LICENSE"] = manifest
	installed, err := settings.GetPack(ctx, review.Reference, review.Offer, true)
	if err != nil || installed.Phase != "ready" || len(host.saved) != 1 || len(host.broker) != 1 || host.resolves != 1 {
		t.Fatal(installed, err)
	}
	for _, name := range []string{"", "folding"} {
		entries, err := settings.InstalledPacks(ctx, name)
		if err != nil || len(entries) != 1 || entries[0] == nil || entries[0] == installed ||
			entries[0].Live != nil || !host.matchesInstallation(entries[0].Reference) || host.saved[0] != installed {
			t.Fatal(entries, err)
		}
		// Compare the remaining progress fields without comparing protobuf internals.
		view := *entries[0]
		view.Reference = installed.Reference
		if !reflect.DeepEqual(&view, installed) || len(view.Usage) != 0 && &view.Usage[0] == &installed.Usage[0] {
			t.Fatal("listed progress changed or shared its usage records")
		}
	}
	if _, err := settings.InstalledPacks(ctx, "missing"); !errors.Is(err, ErrProgramNotFound) {
		t.Fatal(err)
	}
	if _, err := settings.DetectPack(ctx, &ProgramPackRequest{Input: "fixtures/folding@main", Ref: "other"}); err == nil {
		t.Fatal("duplicate ref")
	}
}

// A site may link to one folder with support files. A second skill never comes
// along as a support file, even when its bytes match the index digest.
func TestProgramImportSiteArchive(t *testing.T) {
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	ctx := t.Context()
	origin := "https://source.example"
	base := origin + "/.well-known/agent-skills/"
	index := base + "index.json"
	url := base + "bird.skill"
	skill := importFile{data: []byte("---\nname: folding\n---\nA bird.")}
	support := importFile{data: []byte("1. Fold the paper in half.")}
	prepare := func(tree importTree) {
		data := testImportArchive(t, tree, "")
		manifest := fmt.Sprintf(`{"skills":[{"name":"folding","url":"bird.skill","sha256":"%x"}]}`, sha256.Sum256(data))
		host.resources = map[string][]byte{index: []byte(manifest), url: data}
		host.requests = nil
	}
	prepare(importTree{"SKILL.md": skill, "notes/first.md": support})
	source, err := parseImportSource(origin)
	if err != nil {
		t.Fatal(err)
	}
	checkout, err := settings.fetchImport(ctx, host, source, "")
	if err != nil || !slices.Equal(host.requests, []string{index, url}) || len(checkout.tree) != 2 ||
		!bytes.Equal(checkout.tree["skills/folding/notes/first.md"].data, support.data) ||
		!bytes.Equal(checkout.tree["skills/folding/SKILL.md"].data, skill.data) {
		t.Fatal(host.requests, checkout, err)
	}
	limits := *settings
	limits.CompressedMaxByteCount = int64(len(host.resources[index]) + len(host.resources[url]) - 1)
	if _, err := limits.fetchImport(ctx, host, source, ""); err == nil {
		t.Fatal("the index and archive must fit together")
	}
	for _, files := range []importTree{
		{"nested/SKILL.md": skill},
		{"SKILL.md": skill, "nested/SKILL.md": skill},
		{"SKILL.md": skill, "SKILL.MD": skill},
		{"SKILL.md": skill, "notes/file": support, "Notes/other": support},
	} {
		prepare(files)
		if _, err := settings.fetchImport(ctx, host, source, ""); err == nil {
			t.Fatal(files)
		}
	}
}

// A duplicate name must be rejected before requesting its second payload.
// A host outside the public policy must never reach the reader at all.
func TestProgramImportSiteRequests(t *testing.T) {
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	origin := "https://source.example"
	index := origin + "/.well-known/agent-skills/index.json"
	skill := []byte("---\nname: folding\n---\nA bird.")
	entry := fmt.Sprintf(`{"name":"folding","url":"/SKILL.md","sha256":"%x"}`, sha256.Sum256(skill))
	host.resources = map[string][]byte{origin + "/SKILL.md": skill}
	for _, test := range []struct {
		rows  string
		count int
	}{
		{rows: entry + "," + entry, count: 2},
		{rows: strings.Replace(entry, "/SKILL.md", "https://192.0.2.10/SKILL.md", 1), count: 1},
		{rows: strings.Replace(entry, "/SKILL.md", "https://source.internal/SKILL.md", 1), count: 1},
		{rows: strings.Replace(entry, "/SKILL.md", "https://user@source.example/SKILL.md", 1), count: 1},
		{rows: strings.Replace(entry, "/SKILL.md", "http://source.example/SKILL.md", 1), count: 1},
		{rows: strings.Replace(entry, "/SKILL.md", "/SKILL.md?key=value", 1), count: 1},
		{rows: strings.Replace(entry, fmt.Sprintf("%x", sha256.Sum256(skill)), fmt.Sprintf("%X", sha256.Sum256(skill)), 1), count: 1},
	} {
		host.requests = nil
		host.resources[index] = []byte(`{"skills":[` + test.rows + `]}`)
		if _, err := settings.DetectProgramImport(t.Context(), host, host, origin, ProgramImportOptions{}); err == nil || len(host.requests) != test.count {
			t.Fatal(test.rows, host.requests, err)
		}
	}
}

// A plugin's hook that a person turned on finds the plugin's files from the managed settings, wherever the pack puts the
// plugin, as it would from the plugin itself.
func TestProgramImportManagedHookFindsItsPlugin(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run a hook with")
	}
	for _, folder := range []string{".", "plugins/everything", "plugins/the author's own"} {
		file := path.Join(folder, "hooks/hooks.json")
		script := path.Join(folder, "bin/started")
		checkout := &importCheckout{tree: importTree{file: {data: []byte(`{"hooks":{"SessionStart":[{"matcher":"startup","hooks":[` +
			`{"type":"command","command":"\"${CLAUDE_PLUGIN_ROOT}\"/bin/started && echo ran","timeout":5},` +
			`{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/bin/started","args":["--from","${CLAUDE_PLUGIN_ROOT}"]}]}]}}`)}}}
		trust, err := checkout.trust("claude", &ProgramImportInstall{Workspace: "/work",
			Items: []ProgramImportItem{{Path: file, Name: "hooks", Kind: "hooks", Folder: folder, Enabled: true}}})
		if err != nil {
			t.Fatal(err)
		}
		var managed struct {
			Only  bool `json:"allowManagedHooksOnly"`
			Hooks map[string][]struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					Command string   `json:"command"`
					Args    []string `json:"args"`
					Timeout int      `json:"timeout"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if err := json.Unmarshal([]byte(trust["managed-settings.json"]), &managed); err != nil {
			t.Fatal(err)
		}
		groups := managed.Hooks["SessionStart"]
		if !managed.Only || len(managed.Hooks) != 1 || len(groups) != 1 || groups[0].Matcher != "startup" || len(groups[0].Hooks) != 2 || groups[0].Hooks[0].Timeout != 5 {
			t.Fatalf("%s: the managed settings are %s", folder, trust["managed-settings.json"])
		}

		workspace := t.TempDir()
		placed := filepath.Join(workspace, programImportPackFolder, filepath.FromSlash(script))
		if err := os.MkdirAll(filepath.Dir(placed), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(placed, []byte("#!/bin/sh\ntest -x \"$CLAUDE_PLUGIN_ROOT/bin/started\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		hook := exec.CommandContext(t.Context(), shell, "-c", groups[0].Hooks[0].Command)
		hook.Dir, hook.Env = t.TempDir(), []string{"PATH=/usr/bin:/bin", "CLAUDE_PROJECT_DIR=" + workspace}
		if output, err := hook.CombinedOutput(); err != nil || string(output) != "ran\n" {
			t.Fatalf("%s: the hook answered %q: %v", folder, output, err)
		}
		root := "${CLAUDE_PROJECT_DIR}/" + path.Join(programImportPackFolder, folder)
		if direct := groups[0].Hooks[1]; direct.Command != root+"/bin/started" || !slices.Equal(direct.Args, []string{"--from", root}) {
			t.Fatalf("%s: a hook started with no shell is %+v", folder, direct)
		}
	}
}
