//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The gateway's settings in a harness's own files (DESIGN-COMPUTE §8.8, §8.4, §21.7; R-GW-2, R-CCTX-10, D-GW-6,
// R-MCP-2; Q-GW-2; GW-M12-07): `ur install <h> --gateway [--default]` renders the person's models key into the
// harness's settings, beside ur's MCP entry, hooks and skill, which a harness set to the gateway still runs; `ur
// uninstall <h> --gateway` takes them out again.
//
//	inputs     HarnessGateway: the loopback port the daemon holds for the gateway, the network its grant stands on,
//	           the canonical name written for each of the harness's tiers (§16.4's models.harness), those models'
//	           catalog entries as the harness's model catalog renders them, the agent label the auth command names,
//	           the stream timeout, and whether the gateway is the harness's default. They are template inputs
//	           (harness_install.go): the seal names them, so the daemon's config check renders the same files from the
//	           seal and an edit that widens them, or any other edit of the gateway's own files, reads as a changed
//	           config (harness_hash.go)
//	in step    the daemon keeps the files in step with the models key (RefreshHarnessGateway, before each config
//	           check): where the key's tiers or their catalog entries now render other inputs than the seal's, it
//	           renders the files again with them and seals them, the port, network, agent, timeout and default kept
//	           as the install chose. Only where the seal holds as it stands, so an edit the check reads as changed is
//	           never written over, and only with a model for every tier that the catalog offers, so no setting names a
//	           model the catalog lacks; anything else leaves the files as they are, for ur install to render
//	own files  the gateway's own files are ur's whole, as the skill's are: the install writes the rendering over
//	           whatever stands, and the seal holds the SHA-256 of its bytes. Claude Code's overlay
//	           (~/.claude/ur-settings.json) is replaced or removed only while it is its own sealed install's bytes
//	default    with --default the gateway also becomes the harness's own default, by exact edits to the harness's own
//	           config (Codex's ~/.codex/config.toml, Claude Code's ~/.claude/settings.json); the values those edits
//	           replaced, each key's text as it stood or that it was absent, are kept beside the gateway's state (<state>/gateway/<harness>.replaced.json) by the
//	           first such install and kept by every later one, so ur uninstall --gateway restores them byte for byte.
//	           Without --default the person's own config is untouched byte for byte
//	refused    a harness whose gateway settings this build does not write: Cursor, which calls custom endpoints from
//	           its cloud, so a loopback gateway is out of its reach and publishing one would show Cursor's servers
//	           every prompt (Q-GW-2). Projects cannot set providers
//	tokens     no file holds a token: the auth command names ur's absolute path and `gateway token --harness <h>`,
//	           whose token lives an hour (§8.6)
//	models     no setting names a model the catalog lacks: a model is written only with its catalog entry, which the
//	           caller takes from the device's catalog (ur install reads it from the daemon)
//	uninstall  ur uninstall <h> --gateway restores what --default replaced, removes the gateway's own files, and seals
//	           the harness's install again without the gateway; ur's MCP entry, hooks and skill stay installed
//
// Package-level functions are safe for concurrent use.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// A gateway install this build refuses: see the file header's refused row.
var ErrHarnessGatewayRefused = errors.New("gateway settings not written for this harness")

// The gateway's inputs to a harness's install (see the file header). Sealed whole.
type HarnessGateway struct {
	// The loopback port the gateway's listener holds (gateway_state.go).
	Port int `json:"port"`
	// The network the harness's grant stands on, whose models key the settings render: the auth command names it, so
	// its tokens come from that grant whatever other networks hold one (§8.6).
	NetworkId sidecar.Id `json:"network_id"`
	// Each of the harness's tiers (§16.4), to the canonical name written for it.
	Tiers map[string]string `json:"tiers"`
	// The written models' catalog entries, each once, sorted by name.
	Models []*HarnessGatewayModel `json:"models"`
	// The agent label the auth command's tokens name; "" for the grant's own, the harness's name.
	Agent string `json:"agent,omitempty"`
	// The gateway is the harness's own default (--default).
	Default bool `json:"default,omitempty"`
	// How long the harness waits on a silent stream before it calls it dead, in milliseconds (Codex's
	// stream_idle_timeout_ms): GatewaySettings.HarnessStreamIdleTimeout.
	StreamIdleTimeoutMillis int64 `json:"stream_idle_timeout_millis"`
}

// One written model as the harness's model catalog renders it (§8.8: context, tools, reasoning).
type HarnessGatewayModel struct {
	// The canonical name, its effort included (§6.3).
	Name          string `json:"name"`
	ContextWindow int64  `json:"context_window"`
	MaxOutput     int64  `json:"max_output,omitempty"`
	// Whether it calls tools: a coding harness's tier takes only one that does.
	Tools bool `json:"tools"`
	// The effort the name carries, off for a model that does not reason.
	Effort string `json:"effort"`
	// Whether it takes images.
	Images bool `json:"images,omitempty"`
}

// A copy sharing nothing.
func (self *HarnessGateway) clone() *HarnessGateway {
	if self == nil {
		return nil
	}
	clone := *self
	clone.Tiers = map[string]string{}
	for tier, name := range self.Tiers {
		clone.Tiers[tier] = name
	}
	clone.Models = []*HarnessGatewayModel{}
	for _, model := range self.Models {
		// A decoded entry may be incomplete. Let the validation step refuse it.
		if model == nil {
			clone.Models = append(clone.Models, nil)
			continue
		}
		modelClone := *model
		clone.Models = append(clone.Models, &modelClone)
	}
	return &clone
}

// The written model named name, nil for none.
func (self *HarnessGateway) model(name string) *HarnessGatewayModel {
	for _, model := range self.Models {
		if model.Name == name {
			return model
		}
	}
	return nil
}

// A harness whose gateway settings ur writes.
type harnessGatewayAdapter interface {
	// The tiers its settings name, §16.4's names for it.
	gatewayTiers() []string
	// The gateway's own files of a user install under home.
	gatewayFiles(home string) []*harnessFile
}

// Replacing the person's settings requires a separate reversible edit.
type harnessGatewayDefaultAdapter interface {
	harnessGatewayAdapter
	// The path under home of its own config, which --default edits.
	gatewayDefaultFile(home string) string
	// What the default's edits would replace in content, its config as read at path (existed false for none), before
	// the first --default.
	gatewayReplaced(path string, content []byte, existed bool, template *harnessTemplate, maxDepth int) (*harnessGatewayReplaced, error)
	// content, its config as it stands, with the default's entries taken out and replaced's values put back.
	gatewayRestore(content []byte, replaced *harnessGatewayReplaced, maxDepth int) ([]byte, error)
}

// Why harness takes no gateway settings from this build, nil where it does (see the file header's refused row).
func HarnessGatewayRefusal(harness string) error {
	if refusal := mcpHarnesses[harness].gatewayRefusal; refusal != "" {
		return fmt.Errorf("%w: %s", ErrHarnessGatewayRefused, refusal)
	}
	adapter, ok := harnessInstallAdapters[harness]
	if !ok {
		return fmt.Errorf("%w: %q", ErrHarnessUnknown, harness)
	}
	if _, ok := adapter.(harnessGatewayAdapter); !ok {
		return fmt.Errorf("%w: %s", ErrHarnessGatewayRefused, harness)
	}
	return nil
}

// Checks the requested install form before any model, disclosure or grant request.
func CheckHarnessGatewayInstall(harness string, makeDefault bool) error {
	if err := HarnessGatewayRefusal(harness); err != nil {
		return err
	}
	if _, ok := harnessInstallAdapters[harness].(harnessGatewayDefaultAdapter); makeDefault && !ok {
		return fmt.Errorf("%w: the gateway cannot become %s's default. Run ur install %s --gateway without --default", ErrHarnessGatewayRefused, harness, harness)
	}
	return nil
}

// The tiers harness's gateway settings name, nil for a harness that takes none.
func HarnessGatewayTiers(harness string) []string {
	adapter, ok := harnessInstallAdapters[harness].(harnessGatewayAdapter)
	if !ok {
		return nil
	}
	return slices.Clone(adapter.gatewayTiers())
}

// Holds the gateway's inputs for harness to what its files can render: a port, a model for each tier and only those,
// each with its entry, and a tool-calling model for a coding harness's tier.
func checkHarnessGateway(harness string, gateway *HarnessGateway) error {
	if err := CheckHarnessGatewayInstall(harness, gateway.Default); err != nil {
		return err
	}
	adapter := harnessInstallAdapters[harness].(harnessGatewayAdapter)
	if gateway.Port < 1 || 65535 < gateway.Port {
		return fmt.Errorf("%w: no gateway port: the daemon chooses one at the first grant", ErrHarnessGatewayRefused)
	}
	if gateway.NetworkId == (sidecar.Id{}) {
		return fmt.Errorf("%w: no network: the grant names the one it stands on", ErrHarnessGatewayRefused)
	}
	if gateway.StreamIdleTimeoutMillis <= 0 {
		return fmt.Errorf("%w: no stream timeout", ErrHarnessGatewayRefused)
	}
	if gateway.Agent != "" {
		if _, err := sidecar.ParseSidecarAgent(gateway.Agent); err != nil {
			return err
		}
	}
	tiers := adapter.gatewayTiers()
	for tier := range gateway.Tiers {
		if !slices.Contains(tiers, tier) {
			return fmt.Errorf("%w: %s takes no tier %q", ErrHarnessGatewayRefused, harness, tier)
		}
	}
	names := []string{}
	for _, model := range gateway.Models {
		if model == nil || model.Name == "" || slices.Contains(names, model.Name) || model.ContextWindow <= 0 {
			return fmt.Errorf("%w: a model entry that is not whole", ErrHarnessGatewayRefused)
		}
		names = append(names, model.Name)
	}
	if !slices.IsSorted(names) {
		return fmt.Errorf("%w: the models are not sorted by name", ErrHarnessGatewayRefused)
	}
	for _, tier := range tiers {
		name := gateway.Tiers[tier]
		model := gateway.model(name)
		if model == nil {
			return fmt.Errorf("%w: the %s tier names no model the catalog gave", ErrHarnessGatewayRefused, tier)
		}
		if !model.Tools {
			return fmt.Errorf("%w: %s calls no tools, which a coding harness's %s tier needs", ErrHarnessGatewayRefused, model.Name, tier)
		}
	}
	return nil
}

// The gateway an install's template holds, and what a first --default replaces (see the file header): args.Gateway,
// checked, a user install's alone; else the gateway an earlier install of the harness sealed, carried so its files stay
// sealed; else none. A gateway install without --default while an earlier one made the gateway the harness's default is
// refused, since the default's values would stand unsealed. What a first --default replaces is read from the harness's
// config as the install's other edits leave it, so the restore leaves the config as an install without --default
// would.
func checkHarnessInstallGateway(args *HarnessInstallArgs, adapter harnessInstallAdapter, template *harnessTemplate) (*HarnessGateway, *harnessGatewayReplaced, error) {
	ingest := args.Ingest
	gateway := args.Gateway
	if gateway == nil {
		if args.ProjectDirectory != "" || args.StateDirectory == "" {
			return nil, nil, nil
		}
		seal, err := readHarnessSeal(filepath.Join(args.StateDirectory, harnessSealDirectoryName, args.Harness+".json"), ingest.HarnessConfigByteCount)
		if err != nil || seal.Gateway == nil || seal.UrPath != args.UrPath || seal.Home != args.Home {
			return nil, nil, nil
		}
		if err := checkHarnessGateway(args.Harness, seal.Gateway); err != nil {
			return nil, nil, harnessConfigError("the install seal contains invalid gateway settings")
		}
		return seal.Gateway.clone(), nil, nil
	}
	if args.ProjectDirectory != "" {
		return nil, nil, fmt.Errorf("%w: a project's settings ignore providers, so the gateway's settings go in the person's own files: run it without --project",
			ErrHarnessGatewayRefused)
	}
	if err := checkHarnessGateway(args.Harness, gateway); err != nil {
		return nil, nil, err
	}
	kept, err := readHarnessGatewayReplaced(args.StateDirectory, args.Harness, ingest.HarnessConfigByteCount)
	if err != nil {
		return nil, nil, err
	}
	if kept != nil && !gateway.Default {
		return nil, nil, fmt.Errorf("%w: the gateway is %s's default since an earlier --default: run ur install %s --gateway --default, or ur uninstall %s --gateway first",
			ErrHarnessGatewayRefused, args.Harness, args.Harness, args.Harness)
	}
	if !gateway.Default || kept != nil {
		return gateway.clone(), nil, nil
	}
	gatewayAdapter, ok := adapter.(harnessGatewayDefaultAdapter)
	if !ok {
		return nil, nil, ErrHarnessGatewayRefused
	}
	path := gatewayAdapter.gatewayDefaultFile(args.Home)
	if dir := args.Locations.ConfigDirectory; dir != "" {
		path = filepath.Join(dir, filepath.Base(path))
	}
	content, _, existed, err := harnessReadFile(path, ingest)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	// the config as the install's edits but the default's leave it
	undefaulted := *template
	undefaulted.gateway = gateway.clone()
	undefaulted.gateway.Default = false
	for _, file := range args.Locations.files(adapter, args.Home, "") {
		if file.path == path {
			content, err = harnessApplyTemplate(file, content, &undefaulted, ingest)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	defaulted := undefaulted
	defaulted.gateway = gateway.clone()
	replaced, err := gatewayAdapter.gatewayReplaced(path, content, existed, &defaulted, ingest.HarnessConfigDepthCount)
	if err != nil {
		return nil, nil, err
	}
	return gateway.clone(), replaced, nil
}

// Whether two gateways' inputs are the same: their canonical JSON, the seal's form.
func harnessGatewayEqual(a *HarnessGateway, b *HarnessGateway) bool {
	encodedA, errA := json.Marshal(a)
	encodedB, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(encodedA, encodedB)
}

// What the daemon's step that keeps a harness's gateway settings in step with the models key reads with (see the file
// header's in-step row).
type HarnessGatewayRefreshArgs struct {
	Harness string
	// The instance's <state>, where the seal is.
	StateDirectory string
	// ur's own absolute path: a seal naming another ur is left as it is. Nil takes the seal's own.
	Executable func() (string, error)
	Ingest     *sidecar.SidecarIngestSettings
	// The gateway's inputs the person's models key and the device's catalog give harness now, for the sealed ones:
	// only their Tiers and Models are taken, the rest staying as the install chose. An error where a tier maps no
	// model, its model is not one the catalog offers, or the key or the catalog does not read; nothing is written then.
	Render func(ctx context.Context, harness string, sealed *HarnessGateway) (*HarnessGateway, error)
}

// Renders a harness's gateway settings again where the models key or the catalog changed what they hold since the
// install sealed them, and seals them (see the file header's in-step row): answers whether it wrote. Nothing for a
// harness whose user seal holds no gateway, or names another ur; an error, and nothing written, where the render fails,
// renders what an install would refuse, or the seal no longer holds as it stands.
func RefreshHarnessGateway(ctx context.Context, args *HarnessGatewayRefreshArgs) (bool, error) {
	adapter, ok := harnessInstallAdapters[args.Harness]
	if !ok {
		return false, fmt.Errorf("%w: %q", ErrHarnessUnknown, args.Harness)
	}
	if _, ok := adapter.(harnessGatewayAdapter); !ok || args.Render == nil {
		return false, nil
	}
	ingest := args.Ingest
	seal, err := readHarnessSeal(filepath.Join(args.StateDirectory, harnessSealDirectoryName, args.Harness+".json"), ingest.HarnessConfigByteCount)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if seal.Gateway == nil || seal.ProjectDirectory != "" || seal.Harness != args.Harness {
		return false, nil
	}
	if args.Executable != nil {
		executable, err := args.Executable()
		if err != nil {
			return false, err
		}
		if !harnessSameFile(executable, seal.UrPath) {
			return false, nil
		}
	}
	if err := checkHarnessGateway(args.Harness, seal.Gateway); err != nil {
		return false, err
	}
	var overlay *claudeOverlayPlan
	readFile := harnessReadFile
	if args.Harness == claudeHookHarness {
		overlay, err = previewClaudeOverlay(seal.Home, ingest)
		if err != nil {
			return false, err
		}
		readFile = overlay.read
		if err := InspectClaudeGatewayOverlay(seal.Home, seal.UrPath, args.StateDirectory, seal.Instance, ingest); err != nil {
			return false, err
		}
	}
	rendered, err := args.Render(ctx, args.Harness, seal.Gateway.clone())
	if err != nil {
		return false, err
	}
	if rendered == nil {
		return false, fmt.Errorf("%w: the models key rendered nothing for %s", ErrHarnessGatewayRefused, args.Harness)
	}
	gateway := seal.Gateway.clone()
	gateway.Tiers, gateway.Models = rendered.Tiers, rendered.Models
	gateway = gateway.clone()
	if overlay != nil {
		if err := overlay.check(); err != nil {
			return false, err
		}
	}
	if harnessGatewayEqual(gateway, seal.Gateway) {
		return false, nil
	}
	if err := checkHarnessGateway(args.Harness, gateway); err != nil {
		return false, err
	}
	hashes := NewHarnessConfigHashes(&HarnessConfigHashesArgs{StateDirectory: args.StateDirectory, Ingest: ingest})
	if changed, err := hashes.checkSeal(seal, adapter); changed || err != nil {
		return false, errors.Join(fmt.Errorf("%w: %s's files changed since ur install sealed them, so the models key's change is not written over them: ur install %s --gateway renders it",
			ErrHarnessConfig, args.Harness, args.Harness), err)
	}
	template, err := hashes.templateOf(seal)
	if err != nil {
		return false, err
	}
	template.gateway = gateway
	installArgs := &HarnessInstallArgs{
		Locations:      seal.Locations,
		Harness:        seal.Harness,
		Agent:          seal.Agent,
		Instance:       seal.Instance,
		Home:           seal.Home,
		UrPath:         seal.UrPath,
		StateDirectory: args.StateDirectory,
		CloudKeyFile:   seal.CloudKeyFile,
		RecordRequired: seal.RecordRequired,
		Telemetry:      template.telemetry,
		Enclave:        seal.SkillEnclave,
		SupportSkill:   seal.SupportSkill,
		Gateway:        gateway,
		Ingest:         ingest,
	}
	// the seal's own template but the gateway, so only the gateway's settings change: the check above holds the rest
	plan := &HarnessInstallPlan{args: installArgs, template: template, overlay: overlay}
	for _, file := range harnessInstallFiles(adapter, seal.Home, "", template) {
		filePlan, err := planHarnessFileWithRead(file, template, ingest, readFile)
		if err != nil {
			return false, fmt.Errorf("%s: %w", file.path, err)
		}
		filePlan.sealed = true
		plan.Files = append(plan.Files, filePlan)
	}
	plan.Seal, err = newHarnessSeal(installArgs, template, adapter)
	if err != nil {
		return false, err
	}
	if err := plan.Write(); err != nil {
		return false, err
	}
	return true, nil
}

// The gateway's own files of an install, for a harness and template that hold them.
func harnessGatewayFiles(adapter harnessInstallAdapter, home string, template *harnessTemplate) []*harnessFile {
	if template.gateway == nil {
		return nil
	}
	gatewayAdapter, ok := adapter.(harnessGatewayAdapter)
	if !ok {
		return nil
	}
	files := gatewayAdapter.gatewayFiles(home)
	if _, codex := adapter.(*codexInstallAdapter); codex && template.locations.ConfigDirectory != "" {
		for _, file := range files {
			file.path = filepath.Join(template.locations.ConfigDirectory, filepath.Base(file.path))
		}
	}
	return files
}

// One of the gateway's own files: ur's whole, its bytes the rendering's.
type harnessGatewayOwnFile struct {
	render func(template *harnessTemplate) ([]byte, error)
}

func (self *harnessGatewayOwnFile) template(template *harnessTemplate) (any, error) {
	rendering, err := self.render(template)
	if err != nil {
		return nil, err
	}
	return harnessSkillEntries(rendering), nil
}

func (self *harnessGatewayOwnFile) nextEdit(content []byte, template *harnessTemplate, maxDepth int) (*harnessEdit, error) {
	rendering, err := self.render(template)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(content, rendering) {
		return nil, nil
	}
	return &harnessEdit{start: 0, end: len(content), text: string(rendering)}, nil
}

func (self *harnessGatewayOwnFile) extract(content []byte, template *harnessTemplate, maxDepth int) (any, error) {
	return harnessSkillEntries(content), nil
}

func (self *harnessGatewayOwnFile) competing(content []byte, template *harnessTemplate, maxDepth int) (int, error) {
	// the gateway's files answer for no ur tool
	return 0, nil
}

// The replaced-values file's format version, and its place under <state>.
const (
	harnessGatewayReplacedVersion       = 1
	harnessGatewayReplacedDirectoryName = "gateway"
)

// What --default replaced in a harness's own config, for ur uninstall --gateway to restore (see the file header).
type harnessGatewayReplaced struct {
	Version int    `json:"version"`
	Harness string `json:"harness"`
	// The config's path when it was replaced.
	Path string `json:"path"`
	// The config did not exist before the first --default.
	Absent bool `json:"absent,omitempty"`
	// Each key the default sets, in the order it sets them.
	Keys []*harnessGatewayReplacedKey `json:"keys"`
	// The bytes Codex's provider tables were appended after, which the restore takes out with them.
	TablesPrefix string `json:"tables_prefix"`
}

// One key as it stood before the first --default: its text, or absent.
type harnessGatewayReplacedKey struct {
	// Codex's root key, or the path of Claude Code's setting.
	Key string `json:"key"`
	// Codex's statement from its key to the end of its line, its comment included, without the newline; Claude Code's
	// value, left out for an object with members of its own.
	Text   string `json:"text,omitempty"`
	Absent bool   `json:"absent,omitempty"`
}

// Where the replaced values of harness's default live under stateDirectory.
func harnessGatewayReplacedPath(stateDirectory string, harness string) string {
	return filepath.Join(stateDirectory, harnessGatewayReplacedDirectoryName, harness+".replaced.json")
}

// The replaced values under stateDirectory for harness: nil and no error where none were kept.
func readHarnessGatewayReplaced(stateDirectory string, harness string, byteCount int64) (*harnessGatewayReplaced, error) {
	file, err := os.Open(harnessGatewayReplacedPath(stateDirectory, harness))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, byteCount+1))
	if err != nil {
		return nil, err
	}
	if byteCount < int64(len(content)) {
		return nil, fmt.Errorf("%w: the replaced values past %d bytes", ErrHarnessConfig, byteCount)
	}
	replaced := &harnessGatewayReplaced{}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(replaced); err != nil || replaced.Version != harnessGatewayReplacedVersion || replaced.Harness != harness {
		return nil, fmt.Errorf("%w: the replaced values do not read", ErrHarnessConfig)
	}
	return replaced, nil
}

// Writes the replaced values under stateDirectory, private.
func writeHarnessGatewayReplaced(stateDirectory string, replaced *harnessGatewayReplaced) error {
	encoded, err := json.MarshalIndent(replaced, "", "  ")
	if err != nil {
		return err
	}
	return harnessWriteFile(harnessGatewayReplacedPath(stateDirectory, replaced.Harness), append(encoded, '\n'), 0o600, true)
}

// What ur uninstall --gateway takes.
type HarnessGatewayUninstallArgs struct {
	Harness string
	// The instance selected by the caller, as named in the install seal.
	Instance string
	// The person's home, absolute.
	Home string
	// The instance's <state>, where the seal and the replaced values are.
	StateDirectory string
	// ur's absolute path, which the seal must name.
	UrPath string
	Ingest *sidecar.SidecarIngestSettings
}

// One file of an uninstall: its bytes before and after, or its removal.
type HarnessGatewayFilePlan struct {
	Path    string
	Existed bool
	Before  []byte
	// nil with Remove.
	After  []byte
	Remove bool
	Mode   os.FileMode
}

// Whether the plan changes the file.
func (self *HarnessGatewayFilePlan) Changed() bool {
	if self.Remove {
		return self.Existed
	}
	return !self.Existed || !bytes.Equal(self.Before, self.After)
}

// An uninstall planned: each file's change, the seal it writes and the replaced values it drops.
type HarnessGatewayUninstallPlan struct {
	args *HarnessGatewayUninstallArgs
	// For the separate Claude overlay, retain the install identity seen at preview.
	sourceSeal []byte
	overlay    *claudeOverlayPlan
	Files      []*HarnessGatewayFilePlan
	// The harness's install sealed again without the gateway.
	Seal *HarnessSeal
	// The gateway's port and agent the uninstall takes out, which the caller's grant revocation names.
	Gateway *HarnessGateway
}

// Plans ur uninstall --gateway for a user install of args.Harness whose seal holds the gateway: what --default replaced
// restored, the gateway's own files removed, the seal again without the gateway. Writes nothing. Refused where the
// harness's user seal holds no gateway, or names another ur.
func PlanHarnessGatewayUninstall(args *HarnessGatewayUninstallArgs) (*HarnessGatewayUninstallPlan, error) {
	adapter, ok := harnessInstallAdapters[args.Harness]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrHarnessUnknown, args.Harness)
	}
	_, ok = adapter.(harnessGatewayAdapter)
	if !ok {
		return nil, HarnessGatewayRefusal(args.Harness)
	}
	ingest := args.Ingest
	seal, err := readHarnessSeal(filepath.Join(args.StateDirectory, harnessSealDirectoryName, args.Harness+".json"), ingest.HarnessConfigByteCount)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: ur is not installed in %s", ErrHarnessConfig, args.Harness)
	}
	if err != nil {
		return nil, err
	}
	// The install template omits the default instance from its seal.
	instance := args.Instance
	if instance == sidecar.DefaultSidecarSettings().Instance {
		instance = ""
	}
	if seal.Harness != args.Harness || seal.Home != args.Home || seal.Instance != instance || seal.ProjectDirectory != "" {
		return nil, harnessConfigError("the gateway seal is for another install")
	}
	if seal.Gateway == nil {
		return nil, fmt.Errorf("%w: the gateway is not installed in %s", ErrHarnessConfig, args.Harness)
	}
	if seal.UrPath != args.UrPath {
		return nil, fmt.Errorf("%w: %s was installed by another ur, %s", ErrHarnessConfig, args.Harness, seal.UrPath)
	}
	if err := checkHarnessGateway(args.Harness, seal.Gateway); err != nil {
		return nil, harnessConfigError("the install seal contains invalid gateway settings")
	}
	// A caller may reuse its argument object after the plan: Write checks the scope the plan was made for.
	scope := *args
	plan := &HarnessGatewayUninstallPlan{args: &scope, Gateway: seal.Gateway.clone()}
	// the seal's own inputs with its telemetry pair, so a harness that exports keeps the exporter's entries sealed
	hashes := NewHarnessConfigHashes(&HarnessConfigHashesArgs{StateDirectory: args.StateDirectory, Ingest: ingest})
	template, err := hashes.templateOf(seal)
	if err != nil {
		return nil, err
	}
	readFile := harnessReadFile
	if args.Harness == claudeHookHarness {
		plan.overlay, err = previewClaudeOverlay(args.Home, ingest)
		if err != nil {
			return nil, err
		}
		readFile = plan.overlay.read
		encoded, err := json.MarshalIndent(seal, "", "  ")
		if err != nil {
			return nil, err
		}
		plan.sourceSeal = append(encoded, '\n')
		if err := plan.checkClaudeInstall(); err != nil {
			return nil, err
		}
	}
	if seal.Gateway.Default {
		defaults, ok := adapter.(harnessGatewayDefaultAdapter)
		if !ok {
			return nil, ErrHarnessGatewayRefused
		}
		path := defaults.gatewayDefaultFile(seal.Home)
		if dir := seal.Locations.ConfigDirectory; dir != "" {
			path = filepath.Join(dir, filepath.Base(path))
		}
		file, err := planHarnessGatewayRestore(defaults, path, args)
		if err != nil {
			return nil, err
		}
		if file != nil {
			plan.Files = append(plan.Files, file)
		}
	}
	for _, file := range harnessGatewayFiles(adapter, seal.Home, template) {
		before, mode, existed, err := readFile(file.path, ingest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		plan.Files = append(plan.Files, &HarnessGatewayFilePlan{Path: file.path, Existed: existed, Before: before, Remove: true, Mode: mode})
	}
	template.gateway = nil
	installArgs := &HarnessInstallArgs{
		Locations:        seal.Locations,
		Harness:          seal.Harness,
		Agent:            seal.Agent,
		Instance:         seal.Instance,
		ProjectDirectory: seal.ProjectDirectory,
		Home:             seal.Home,
		UrPath:           seal.UrPath,
		StateDirectory:   args.StateDirectory,
		Ingest:           ingest,
	}
	plan.Seal, err = newHarnessSeal(installArgs, template, adapter)
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// The restore of the config --default edited at path, from the values it replaced: nil where the file is gone, its
// removal where it did not exist before and holds nothing once restored. Refused where the values were not kept.
func planHarnessGatewayRestore(adapter harnessGatewayDefaultAdapter, path string, args *HarnessGatewayUninstallArgs) (*HarnessGatewayFilePlan, error) {
	ingest := args.Ingest
	replaced, err := readHarnessGatewayReplaced(args.StateDirectory, args.Harness, ingest.HarnessConfigByteCount)
	if err != nil {
		return nil, err
	}
	if replaced == nil || replaced.Path != path {
		return nil, fmt.Errorf("%w: the values the gateway's default replaced in %s were not kept, so they cannot be restored: edit the file by hand",
			ErrHarnessConfig, path)
	}
	before, mode, existed, err := harnessReadFile(path, ingest)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !existed {
		return nil, nil
	}
	after, err := adapter.gatewayRestore(before, replaced, ingest.HarnessConfigDepthCount)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	file := &HarnessGatewayFilePlan{Path: path, Existed: true, Before: before, After: after, Mode: mode}
	if replaced.Absent && len(after) == 0 {
		file.After, file.Remove = nil, true
	}
	return file, nil
}

// The template a seal's inputs render, without reading its telemetry pair: the uninstall's own, which keeps every
// input but the gateway. A seal naming a port keeps it; the next install reads the pair again.
func harnessTemplateOfSeal(seal *HarnessSeal, ingest *sidecar.SidecarIngestSettings) *harnessTemplate {
	template := newHarnessTemplate(seal.Harness, seal.UrPath, seal.Agent, seal.Instance, seal.OutwardTools, ingest)
	template.locations = seal.Locations
	template.cloudKeyFile = seal.CloudKeyFile
	template.recordRequired = seal.RecordRequired
	template.skillEnclave = seal.SkillEnclave
	template.supportSkill = seal.SupportSkill
	template.plugin = seal.Plugin
	template.gateway = seal.Gateway.clone()
	return template
}

// Match the current seal and overlay both at preview and after confirmation.
// Removing the gateway must also keep the original telemetry configuration.
func (self *HarnessGatewayUninstallPlan) checkClaudeInstall() error {
	if self.overlay == nil {
		return claudeOverlayChanged()
	}
	if err := self.overlay.check(); err != nil {
		return err
	}
	args := self.args
	raw, err := readClaudeGatewayFile(args.StateDirectory, filepath.Join(harnessSealDirectoryName, claudeHookHarness+".json"), args.Ingest.HarnessConfigByteCount)
	if err != nil || !bytes.Equal(raw, self.sourceSeal) {
		return harnessConfigError("the Claude install changed since the gateway removal was planned")
	}
	if err := InspectClaudeGatewayOverlay(args.Home, args.UrPath, args.StateDirectory, args.Instance, args.Ingest); err != nil {
		return err
	}
	hashes := NewHarnessConfigHashes(&HarnessConfigHashesArgs{StateDirectory: args.StateDirectory, Ingest: args.Ingest})
	var seal HarnessSeal
	if err := json.Unmarshal(raw, &seal); err != nil {
		return err
	}
	if changed, err := hashes.checkSeal(&seal, harnessInstallAdapters[claudeHookHarness]); err != nil || changed {
		return harnessConfigError("the Claude install no longer matches its configuration seal")
	}
	return nil
}

// Whether the plan changes anything.
func (self *HarnessGatewayUninstallPlan) Changed() bool {
	return true
}

// Every changed file's unified diff, a removed file's from its bytes to none.
func (self *HarnessGatewayUninstallPlan) Diff() string {
	diff := strings.Builder{}
	for _, file := range self.Files {
		if !file.Changed() {
			continue
		}
		before := "a" + filepath.ToSlash(file.Path)
		after := "b" + filepath.ToSlash(file.Path)
		if !file.Existed {
			before = "/dev/null"
		}
		if file.Remove {
			after = "/dev/null"
		}
		diff.WriteString(harnessUnifiedDiff(before, after, file.Before, file.After, self.args.Ingest.HarnessDiffContextLineCount))
	}
	return diff.String()
}

// Writes the plan: the restored config and the removals, each file only where it holds what the plan read, then the
// seal without the gateway, then the replaced values dropped. A file changed since the plan stops the write before the
// seal, naming it.
func (self *HarnessGatewayUninstallPlan) Write() error {
	if self.overlay != nil {
		// the overlay is the plan's last file, after Claude Code's own settings where --default changed them
		last := len(self.Files) - 1
		if last < 0 || self.Files[last] == nil || 0 < last && !self.Gateway.Default {
			return claudeOverlayChanged()
		}
		if err := self.checkClaudeInstall(); err != nil {
			return err
		}
		for _, file := range self.Files[:last] {
			if err := self.writeFile(file); err != nil {
				return err
			}
		}
		if err := self.overlay.remove(self.Files[last]); err != nil {
			return err
		}
		if err := writeHarnessSealChecked(self.args.StateDirectory, self.Seal, self.overlay.check); err != nil || !self.Gateway.Default {
			return err
		}
		return self.dropReplaced()
	}
	for _, file := range self.Files {
		if err := self.writeFile(file); err != nil {
			return err
		}
	}
	if err := writeHarnessSeal(self.args.StateDirectory, self.Seal); err != nil {
		return err
	}
	return self.dropReplaced()
}

// Writes or removes one file as planned, refused where it no longer holds what the plan read.
func (self *HarnessGatewayUninstallPlan) writeFile(file *HarnessGatewayFilePlan) error {
	if !file.Changed() {
		return nil
	}
	now, _, existed, err := harnessReadFile(file.Path, self.args.Ingest)
	if err != nil {
		return fmt.Errorf("%s: %w", file.Path, err)
	}
	if existed != file.Existed || !bytes.Equal(now, file.Before) {
		return fmt.Errorf("%s changed since the plan: run ur uninstall %s --gateway again", file.Path, self.args.Harness)
	}
	if file.Remove || file.After == nil {
		if err := os.Remove(file.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s: %w", file.Path, err)
		}
		return nil
	}
	if err := harnessWriteFile(file.Path, file.After, file.Mode, true); err != nil {
		return fmt.Errorf("%s: %w", file.Path, err)
	}
	return nil
}

// Drops the values --default replaced, once they are back.
func (self *HarnessGatewayUninstallPlan) dropReplaced() error {
	err := os.Remove(harnessGatewayReplacedPath(self.args.StateDirectory, self.args.Harness))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
