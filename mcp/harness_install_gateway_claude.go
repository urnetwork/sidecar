//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Claude Code's separate gateway settings (DESIGN-COMPUTE §8.8, §21.7 and QD-1525).
// The install and the launcher agree on one user-level file. The settings in
// .claude/settings.json, including the person's own helper, stay in place.
package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// The overlay's file name in ~/.claude, which ur claude passes to claude --settings.
const claudeGatewayOverlayName = "ur-settings.json"

// The overlay's path under home, which ur claude passes to claude --settings.
func ClaudeGatewaySettingsPath(home string) string {
	return filepath.Join(home, ".claude", claudeGatewayOverlayName)
}

// Claude Code's three model slots, each a tier of models.harness.claude.
func (*claudeInstallAdapter) gatewayTiers() []string {
	return []string{sidecar.HarnessModelsTierOpus, sidecar.HarnessModelsTierSonnet, sidecar.HarnessModelsTierHaiku}
}

// The overlay alone: Claude Code's own settings take no gateway entry unless --default, whose entries are part of its
// settings file (harness_install_gateway_claude_default.go).
func (*claudeInstallAdapter) gatewayFiles(home string) []*harnessFile {
	return []*harnessFile{{
		path: ClaudeGatewaySettingsPath(home),
		mode: 0o600,
		kind: &harnessGatewayOwnFile{render: claudeGatewaySettings},
	}}
}

// An existing overlay can be replaced only by its own sealed install. Keep
// the dedicated file private. An ordinary reinstall must keep the same agent.
func checkClaudeGatewayDestination(args *HarnessInstallArgs, gateway *HarnessGateway) error {
	if !filepath.IsAbs(args.Home) || !filepath.IsAbs(args.StateDirectory) || args.Agent != gateway.Agent || args.ProjectDirectory != "" || args.CloudKeyFile != "" {
		return harnessConfigError("the Claude gateway needs the current user's install and matching grant agent")
	}
	directory := filepath.Join(args.Home, ".claude")
	if info, err := os.Lstat(directory); !os.IsNotExist(err) && (err != nil || !info.IsDir()) {
		return harnessConfigError("Claude's settings directory is not a local directory")
	}
	if _, err := os.Lstat(ClaudeGatewaySettingsPath(args.Home)); os.IsNotExist(err) {
		return nil
	}
	return InspectClaudeGatewayOverlay(args.Home, args.UrPath, args.StateDirectory, args.Instance, args.Ingest)
}

// The environment variables Claude Code, started through the overlay by ur claude, does not inherit: every one the
// overlay's env sets, so the sealed values hold whichever of its environment and its settings Claude Code prefers, and
// those that would take its credential, provider or models from elsewhere (an API key or auth token before the
// overlay's apiKeyHelper, a cloud provider's switch, a model no tier of the overlay names). A plain claude keeps them.
func ClaudeGatewayLaunchEnvironmentNames() []string {
	return []string{
		"ANTHROPIC_BASE_URL",
		"ANTHROPIC_DEFAULT_OPUS_MODEL",
		"ANTHROPIC_DEFAULT_SONNET_MODEL",
		"ANTHROPIC_DEFAULT_HAIKU_MODEL",
		"CLAUDE_CODE_MAX_CONTEXT_TOKENS",
		"CLAUDE_CODE_ATTRIBUTION_HEADER",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
		"CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
		"CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK",
		"ANTHROPIC_API_KEY",
		"ANTHROPIC_AUTH_TOKEN",
		"ANTHROPIC_MODEL",
		"ANTHROPIC_SMALL_FAST_MODEL",
		"CLAUDE_CODE_SUBAGENT_MODEL",
		"CLAUDE_CODE_USE_BEDROCK",
		"CLAUDE_CODE_USE_VERTEX",
		"CLAUDE_CODE_USE_FOUNDRY",
	}
}

// The helper is a shell command. Use the same grant, network and instance
// arguments as the Codex credential command, quoting each word separately.
func claudeGatewayHelper(template *harnessTemplate) string {
	words := []string{harnessShellQuote(template.urPath)}
	for _, arg := range codexGatewayAuthArgs(template) {
		words = append(words, harnessShellQuote(arg))
	}
	return strings.Join(words, " ")
}

// The gateway's settings for Claude Code, as its settings files name them.
type claudeGatewayEntries struct {
	ApiKeyHelper string                    `json:"apiKeyHelper"`
	Env          map[string]string         `json:"env"`
	Permissions  *claudeGatewayPermissions `json:"permissions"`
}

// The deny list, which turns Claude Code's own hosted search off (§21.7).
type claudeGatewayPermissions struct {
	Deny []string `json:"deny"`
}

// The overlay's bytes: the gateway's settings and nothing else, the same with --default as without.
func claudeGatewaySettings(template *harnessTemplate) ([]byte, error) {
	entries, err := claudeGatewayEntriesOf(template)
	if err != nil {
		return nil, err
	}
	encoded, err := harnessJsonEncode(entries, "", "  ")
	if err != nil {
		return nil, err
	}
	return []byte(encoded + "\n"), nil
}

// The settings template renders, checked whole. A single window covers all three slots. Haiku's smaller limit, if any,
// is enforced on its own requests by the Messages front (§8.5).
func claudeGatewayEntriesOf(template *harnessTemplate) (*claudeGatewayEntries, error) {
	if template == nil || template.harness != claudeHookHarness || template.gateway == nil {
		return nil, harnessConfigError("no Claude gateway to render")
	}
	if !filepath.IsAbs(template.urPath) || !utf8.ValidString(template.urPath) || strings.ContainsAny(template.urPath, "\x00\r\n") ||
		!utf8.ValidString(template.instance) || strings.ContainsAny(template.instance, "\x00\r\n") {
		return nil, harnessConfigError("invalid Claude gateway helper path or instance")
	}
	gateway := template.gateway
	if gateway.Port < 1 || gateway.Port > 65535 || gateway.NetworkId == (sidecar.Id{}) {
		return nil, harnessConfigError("no Claude gateway listener or grant network")
	}
	if gateway.Agent != "" {
		if _, err := sidecar.ParseSidecarAgent(gateway.Agent); err != nil {
			return nil, err
		}
	}

	tiers := (&claudeInstallAdapter{}).gatewayTiers()
	if len(gateway.Tiers) != len(tiers) {
		return nil, harnessConfigError("Claude needs exactly the opus, sonnet and haiku tiers")
	}
	infer := sidecar.DefaultInferSettings()
	for i, model := range gateway.Models {
		if model == nil || model.ContextWindow <= 0 || (i > 0 && gateway.Models[i-1].Name >= model.Name) {
			return nil, harnessConfigError("Claude needs complete catalog entries in unique name order")
		}
		name, err := sidecar.InferParseModelName(model.Name, infer)
		if err != nil || name.IsAlias() {
			return nil, harnessConfigError("Claude needs a canonical model name with its effort")
		}
	}
	for _, tier := range tiers {
		model := gateway.model(gateway.Tiers[tier])
		if model == nil || !model.Tools {
			return nil, harnessConfigError("Claude's %s tier needs a catalog model that calls tools", tier)
		}
	}
	opus := gateway.model(gateway.Tiers[sidecar.HarnessModelsTierOpus])
	sonnet := gateway.model(gateway.Tiers[sidecar.HarnessModelsTierSonnet])
	return &claudeGatewayEntries{
		ApiKeyHelper: claudeGatewayHelper(template),
		Permissions:  &claudeGatewayPermissions{Deny: []string{claudeGatewayDenyRule}},
		Env: map[string]string{
			"ANTHROPIC_BASE_URL":                        "http://127.0.0.1:" + strconv.Itoa(gateway.Port),
			"ANTHROPIC_DEFAULT_OPUS_MODEL":              opus.Name,
			"ANTHROPIC_DEFAULT_SONNET_MODEL":            sonnet.Name,
			"ANTHROPIC_DEFAULT_HAIKU_MODEL":             gateway.Tiers[sidecar.HarnessModelsTierHaiku],
			"CLAUDE_CODE_MAX_CONTEXT_TOKENS":            strconv.FormatInt(min(opus.ContextWindow, sonnet.ContextWindow), 10),
			"CLAUDE_CODE_ATTRIBUTION_HEADER":            "0",
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":  "1",
			"CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS":    "1",
			"CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK": "1",
		},
	}, nil
}

// Read only an expected local path under an anchored directory. The install
// status reader checks each component, the opened handle and the final entry.
// The seal and the overlay must both be private regular files.
func readClaudeGatewayFile(directory, relative string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(directory) || !filepath.IsLocal(relative) || limit <= 0 {
		return nil, harnessConfigError("invalid Claude gateway file scope")
	}
	before, err := os.Lstat(directory)
	if err != nil || !before.IsDir() {
		return nil, harnessConfigError("missing Claude gateway directory")
	}
	root, err := openClaudeGatewayRoot(directory)
	if err != nil {
		return nil, harnessConfigError("cannot open Claude gateway directory")
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(before, opened) {
		return nil, harnessConfigError("Claude gateway directory changed")
	}
	info := claudeGatewayFileInfo(root, relative)
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() <= 0 || info.Size() > limit {
		return nil, harnessConfigError("missing or invalid private Claude gateway file")
	}
	data, ok := readCheckedClaudeGatewayFile(root, relative, info, limit)
	if !ok {
		return nil, harnessConfigError("Claude gateway file changed or cannot be read")
	}
	return data, nil
}

// Checks the exact installed overlay against the
// current instance's user seal. No path from the seal is opened. This checks
// the overlay only. It cannot establish the precedence of other settings.
func InspectClaudeGatewayOverlay(home, executable, state, instance string, ingest *sidecar.SidecarIngestSettings) error {
	if ingest == nil || !filepath.IsAbs(home) || !filepath.IsAbs(executable) {
		return harnessConfigError("missing Claude gateway install scope")
	}
	raw, err := readClaudeGatewayFile(state, filepath.Join(harnessSealDirectoryName, claudeHookHarness+".json"), ingest.HarnessConfigByteCount)
	if err != nil {
		return err
	}
	var seal HarnessSeal
	if err := json.Unmarshal(raw, &seal); err != nil {
		return harnessConfigError("unreadable Claude gateway seal")
	}
	// Accept exactly writeHarnessSeal's encoding, including a single final
	// newline. Duplicate, unknown and trailing fields cannot be normalized away.
	canonical, err := json.MarshalIndent(&seal, "", "  ")
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || seal.Version != harnessSealVersion ||
		seal.Harness != claudeHookHarness || seal.Home != home || seal.UrPath != executable ||
		seal.ProjectDirectory != "" || seal.CloudKeyFile != "" || seal.Gateway == nil || seal.Agent != seal.Gateway.Agent {
		return harnessConfigError("the Claude gateway seal does not match this install")
	}
	template := newHarnessTemplate(claudeHookHarness, executable, seal.Agent, instance, seal.OutwardTools, ingest)
	if template.instance != seal.Instance {
		return harnessConfigError("the Claude gateway seal belongs to another instance")
	}
	template.gateway = seal.Gateway
	expected, err := claudeGatewaySettings(template)
	if err != nil {
		return err
	}

	// Follow the active installer layout, including the skills covered by this version of the seal.
	template.supportSkill = seal.SupportSkill
	files := harnessInstallFiles(&claudeInstallAdapter{}, home, "", template)
	if len(seal.Files) != len(files) {
		return harnessConfigError("invalid Claude gateway seal layout")
	}
	hashes := make([][sha256.Size]byte, len(files))
	for i, file := range files {
		entry := seal.Files[i]
		if entry == nil || entry.Path != file.path || len(entry.Sha256) != 2*sha256.Size {
			return harnessConfigError("unexpected Claude gateway seal entry")
		}
		if _, err := hex.Decode(hashes[i][:], []byte(entry.Sha256)); err != nil || hex.EncodeToString(hashes[i][:]) != entry.Sha256 {
			return harnessConfigError("invalid Claude gateway seal hash")
		}
	}
	sum := harnessConfigSha256(hashes)
	if hex.EncodeToString(sum[:]) != seal.ConfigSha256 {
		return harnessConfigError("invalid Claude gateway seal aggregate")
	}
	hash, err := harnessEntriesSha256(harnessSkillEntries(expected))
	if err != nil || files[len(files)-1].path != ClaudeGatewaySettingsPath(home) || hashes[len(files)-1] != hash {
		return harnessConfigError("Claude gateway overlay is not sealed to this template")
	}
	actual, err := readClaudeGatewayFile(home, filepath.Join(".claude", claudeGatewayOverlayName), ingest.HarnessConfigByteCount)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return harnessConfigError("Claude gateway settings changed since installation")
	}
	return nil
}
