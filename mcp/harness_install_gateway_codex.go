//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Codex's gateway settings (DESIGN-COMPUTE §8.8, §8.5, §21.7; R-GW-2, R-CCTX-10; GW-M12-07; [Rpt:bb]'s
// gateway_harness_compat.md, which read openai/codex at 5f645d73):
//
//	profile   ~/.codex/ur.config.toml, which `codex --profile ur` overlays onto ~/.codex/config.toml (Codex 0.134 on),
//	          so the person's own OpenAI setup stays as it is: model_provider ur, models.harness.codex.model's canonical
//	          name, model_catalog_json naming ur-models.json by its absolute path, web_search disabled (§21.7, CO-26),
//	          and the ur provider: base_url on the gateway's loopback port, wire_api responses, the stream timeout,
//	          capabilities.external_web_access false, so no hosted search or page opening even under --yolo, and the auth
//	          command, ur's absolute path with gateway token --harness codex, --network naming the grant's network by
//	          its id (and --agent, --instance where the install names them), which Codex runs with no stdin for each
//	          token. It must be the user's file: a project's .codex/config.toml ignores providers
//	catalog   ~/.codex/ur-models.json, from the catalog: each written model by its canonical name, its context window,
//	          the one effort its name carries as its only reasoning level (a canonical name carries its effort, so
//	          Codex's model_reasoning_effort changes nothing for it), its input modalities, Codex's default shell tool,
//	          no apply_patch tool type, so the freeform apply_patch is never offered (§8.5), and no search tool. The
//	          wrapper, {"models": [...]}, and the field values are read from codex-rs's ModelInfo at 5f645d73, which
//	          the release's live conformance run pins (§8.13)
//	default   with --default the same root keys and provider tables in ~/.codex/config.toml, by exact edits: the
//	          provider tables appended as mcp_servers.ur's are (codexTablesEdit), then each root key's statement
//	          replaced where it stands with another value, the absent ones inserted together at the file's start. A
//	          config defining a provider named ur that no --default of ur's wrote is refused rather than replaced. The
//	          restore takes the provider tables out with the bytes they were appended after, then puts each root key's
//	          statement back as it stood, or takes out the one inserted
//
// Every model name written is one the caller took from the catalog with its entry (harness_install_gateway.go's models
// row); no file holds a token.

package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The profile `codex --profile <name>` selects, and the gateway's own files under ~/.codex.
const (
	CodexGatewayProfileName     = "ur"
	codexGatewayProfileFileName = "ur.config.toml"
	codexGatewayModelsFileName  = "ur-models.json"
)

// The provider's id and its values, and the root keys' values: Codex's format values.
const (
	codexGatewayProviderId        = "ur"
	codexGatewayProviderName      = "URnetwork compute"
	codexGatewayWireApi           = "responses"
	codexGatewayWebSearchDisabled = "disabled"
	// Codex's ConfigShellToolType for its own shell tool
	codexGatewayShellType = "default"
)

// The root keys the gateway sets, in the order they are written.
const (
	codexGatewayKeyModelProvider = "model_provider"
	codexGatewayKeyModel         = "model"
	codexGatewayKeyModelCatalog  = "model_catalog_json"
	codexGatewayKeyWebSearch     = "web_search"
)

// The table path of the gateway's provider.
var codexGatewayProviderKeys = []string{"model_providers", codexGatewayProviderId}

// Codex's tiers: the one model of models.harness.codex (§16.4).
func (self *codexInstallAdapter) gatewayTiers() []string {
	return []string{sidecar.HarnessModelsTierModel}
}

// The profile and the model catalog, the person's own files.
func (self *codexInstallAdapter) gatewayFiles(home string) []*harnessFile {
	directory := filepath.Join(home, ".codex")
	return []*harnessFile{
		{path: filepath.Join(directory, codexGatewayProfileFileName), mode: 0o600, kind: &harnessGatewayOwnFile{
			render: func(template *harnessTemplate) ([]byte, error) { return codexGatewayProfile(home, template) },
		}},
		{path: filepath.Join(directory, codexGatewayModelsFileName), mode: 0o600, kind: &harnessGatewayOwnFile{render: codexGatewayModels}},
	}
}

// ~/.codex/config.toml.
func (self *codexInstallAdapter) gatewayDefaultFile(home string) string {
	return filepath.Join(home, ".codex", "config.toml")
}

// One root key's value.
type codexGatewayRootValue struct {
	key   string
	value string
}

// The root keys' values, in order.
func codexGatewayRoot(home string, template *harnessTemplate) []*codexGatewayRootValue {
	gateway := template.gateway
	directory := template.locations.ConfigDirectory
	if directory == "" {
		directory = filepath.Join(home, ".codex")
	}
	return []*codexGatewayRootValue{
		{key: codexGatewayKeyModelProvider, value: codexGatewayProviderId},
		{key: codexGatewayKeyModel, value: gateway.Tiers[sidecar.HarnessModelsTierModel]},
		{key: codexGatewayKeyModelCatalog, value: filepath.Join(directory, codexGatewayModelsFileName)},
		{key: codexGatewayKeyWebSearch, value: codexGatewayWebSearchDisabled},
	}
}

// The root keys' statements, each ending in a newline.
func codexGatewayRootText(home string, template *harnessTemplate) string {
	text := strings.Builder{}
	for _, root := range codexGatewayRoot(home, template) {
		text.WriteString(root.key + " = " + harnessTomlString(root.value) + "\n")
	}
	return text.String()
}

// The auth command's arguments: gateway token for the harness, the agent the install names, the grant's network, and
// the instance the install names.
func codexGatewayAuthArgs(template *harnessTemplate) []string {
	args := []string{"gateway", "token", "--harness", template.harness}
	if template.gateway.Agent != "" {
		args = append(args, "--agent", template.gateway.Agent)
	}
	args = append(args, "--network", template.gateway.NetworkId.String())
	if template.instance != "" {
		args = append(args, "--instance", template.instance)
	}
	return args
}

// The gateway's base URL on its loopback port.
func codexGatewayBaseUrl(gateway *HarnessGateway) string {
	return "http://127.0.0.1:" + strconv.Itoa(gateway.Port) + "/v1"
}

// The provider's tables as one object, the shape codexOwnedEntries reads them in.
func codexGatewayProvider(template *harnessTemplate) map[string]any {
	gateway := template.gateway
	return map[string]any{
		"name":                   codexGatewayProviderName,
		"base_url":               codexGatewayBaseUrl(gateway),
		"wire_api":               codexGatewayWireApi,
		"stream_idle_timeout_ms": gateway.StreamIdleTimeoutMillis,
		"capabilities":           map[string]any{"external_web_access": false},
		"auth":                   map[string]any{"command": template.urPath, "args": codexGatewayAuthArgs(template)},
	}
}

// The provider's tables, each line ending in a newline, a blank line between tables.
func codexGatewayProviderBlock(template *harnessTemplate) string {
	gateway := template.gateway
	name := strings.Join(codexGatewayProviderKeys, ".")
	args := []string{}
	for _, arg := range codexGatewayAuthArgs(template) {
		args = append(args, harnessTomlString(arg))
	}
	text := strings.Builder{}
	text.WriteString("[" + name + "]\n")
	text.WriteString("name = " + harnessTomlString(codexGatewayProviderName) + "\n")
	text.WriteString("base_url = " + harnessTomlString(codexGatewayBaseUrl(gateway)) + "\n")
	text.WriteString("wire_api = " + harnessTomlString(codexGatewayWireApi) + "\n")
	text.WriteString("stream_idle_timeout_ms = " + strconv.FormatInt(gateway.StreamIdleTimeoutMillis, 10) + "\n")
	text.WriteString("\n[" + name + ".capabilities]\n")
	text.WriteString("external_web_access = false\n")
	text.WriteString("\n[" + name + ".auth]\n")
	text.WriteString("command = " + harnessTomlString(template.urPath) + "\n")
	text.WriteString("args = [" + strings.Join(args, ", ") + "]\n")
	return text.String()
}

// The profile's bytes (see the file header).
func codexGatewayProfile(home string, template *harnessTemplate) ([]byte, error) {
	if template.gateway == nil {
		return nil, harnessConfigError("no gateway to render")
	}
	text := "# ur's gateway profile (DESIGN-COMPUTE §8.8), written by ur install codex --gateway: run codex --profile " +
		CodexGatewayProfileName + "\n"
	text += codexGatewayRootText(home, template) + "\n" + codexGatewayProviderBlock(template)
	return []byte(text), nil
}

// Codex's ReasoningEffort for one of §6.3's efforts: its own words, none for off and xhigh, its highest, for max.
func codexGatewayEffort(effort string) string {
	switch sidecar.InferEffort(effort) {
	case sidecar.InferEffortOff:
		return "none"
	case sidecar.InferEffortMax:
		return string(sidecar.InferEffortXhigh)
	}
	return effort
}

// One reasoning level of a ModelInfo.
type codexGatewayReasoningLevel struct {
	Effort      string `json:"effort"`
	Description string `json:"description"`
}

// One ModelInfo of the catalog file, its fields in codex-rs's names and order.
type codexGatewayModelInfo struct {
	Slug                              string                        `json:"slug"`
	DisplayName                       string                        `json:"display_name"`
	DefaultReasoningLevel             *string                       `json:"default_reasoning_level"`
	SupportedReasoningLevels          []*codexGatewayReasoningLevel `json:"supported_reasoning_levels"`
	SupportsReasoningSummaryParameter bool                          `json:"supports_reasoning_summary_parameter"`
	ShellType                         string                        `json:"shell_type"`
	ApplyPatchToolType                *string                       `json:"apply_patch_tool_type"`
	SupportsSearchTool                bool                          `json:"supports_search_tool"`
	ExperimentalSupportedTools        []string                      `json:"experimental_supported_tools"`
	ContextWindow                     int64                         `json:"context_window"`
	MaxContextWindow                  int64                         `json:"max_context_window"`
	InputModalities                   []string                      `json:"input_modalities"`
}

// The catalog file's bytes (see the file header).
func codexGatewayModels(template *harnessTemplate) ([]byte, error) {
	if template.gateway == nil {
		return nil, harnessConfigError("no gateway to render")
	}
	infos := []*codexGatewayModelInfo{}
	for _, model := range template.gateway.Models {
		info := &codexGatewayModelInfo{
			Slug:                       model.Name,
			DisplayName:                model.Name,
			SupportedReasoningLevels:   []*codexGatewayReasoningLevel{},
			ShellType:                  codexGatewayShellType,
			ExperimentalSupportedTools: []string{},
			ContextWindow:              model.ContextWindow,
			MaxContextWindow:           model.ContextWindow,
			InputModalities:            []string{string(sidecar.InferModalityText)},
		}
		if model.Effort != "" && sidecar.InferEffort(model.Effort) != sidecar.InferEffortOff {
			effort := codexGatewayEffort(model.Effort)
			info.DefaultReasoningLevel = &effort
			info.SupportedReasoningLevels = append(info.SupportedReasoningLevels, &codexGatewayReasoningLevel{
				Effort:      effort,
				Description: "the effort " + model.Name + " names",
			})
			info.SupportsReasoningSummaryParameter = true
		}
		if model.Images {
			info.InputModalities = append(info.InputModalities, string(sidecar.InferModalityImage))
		}
		infos = append(infos, info)
	}
	encoded, err := json.MarshalIndent(map[string]any{"models": infos}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// The root keys of document's root table, by key: each value of a one-key statement.
func codexRootValues(document *harnessTomlDocument) map[string]*harnessTomlValue {
	values := map[string]*harnessTomlValue{}
	for _, value := range document.tables[0].values {
		if len(value.keys) == 1 {
			if _, ok := values[value.keys[0]]; !ok {
				values[value.keys[0]] = value
			}
		}
	}
	return values
}

// The end of a statement's text, before the newline ending its line: past its value, any space and comment.
func codexStatementEnd(content []byte, value *harnessTomlValue, maxDepth int) (int, error) {
	reader := &harnessTomlReader{content: content, position: value.start, maxDepth: maxDepth}
	if _, err := reader.key(); err != nil {
		return 0, err
	}
	reader.skipSpace()
	if reader.position == len(content) || content[reader.position] != '=' {
		return 0, harnessConfigError("a key with no = at byte %d", reader.position)
	}
	reader.position += 1
	reader.skipSpace()
	if _, err := reader.value(); err != nil {
		return 0, err
	}
	reader.skipSpace()
	if reader.position < len(content) && content[reader.position] == '#' {
		reader.skipComment()
	}
	end := reader.position
	if end < len(content) && content[end] == '\n' && 0 < end && content[end-1] == '\r' {
		end -= 1
	}
	return end, nil
}

// Where root keys are inserted: the file's start, past a byte order mark.
func codexRootInsertAt(content []byte) int {
	if bytes.HasPrefix(content, []byte("\xef\xbb\xbf")) {
		return 3
	}
	return 0
}

// The bytes codexTablesEdit appends a first table after, for content ending as it does.
func codexTablesPrefix(content []byte) string {
	switch {
	case len(content) == 0:
		return ""
	case !bytes.HasSuffix(content, []byte("\n")):
		return "\n\n"
	case !bytes.HasSuffix(content, []byte("\n\n")):
		return "\n"
	}
	return ""
}

// The next edit bringing config.toml to the gateway's default (see the file header's default row), nil once it holds
// it: the provider tables first, then each root key.
func codexGatewayDefaultEdit(content []byte, document *harnessTomlDocument, home string, template *harnessTemplate, maxDepth int) (*harnessEdit, error) {
	tables, err := codexOwnedTables(document, codexGatewayProviderKeys)
	if err != nil {
		return nil, err
	}
	edit, err := codexTablesEdit(content, tables, codexGatewayProviderKeys, codexGatewayProviderBlock(template), codexGatewayProvider(template))
	if edit != nil || err != nil {
		return edit, err
	}
	values := codexRootValues(document)
	inserted := strings.Builder{}
	for _, root := range codexGatewayRoot(home, template) {
		value, ok := values[root.key]
		if !ok {
			inserted.WriteString(root.key + " = " + harnessTomlString(root.value) + "\n")
			continue
		}
		if text, isText := value.value.(string); isText && text == root.value {
			continue
		}
		end, err := codexStatementEnd(content, value, maxDepth)
		if err != nil {
			return nil, err
		}
		return &harnessEdit{start: value.start, end: end, text: root.key + " = " + harnessTomlString(root.value)}, nil
	}
	if inserted.Len() == 0 {
		return nil, nil
	}
	at := codexRootInsertAt(content)
	return &harnessEdit{start: at, end: at, text: inserted.String()}, nil
}

// What the default's root keys and provider tables hold in document, the shape codexGatewayDefaultEntries renders.
func codexGatewayDefaultFound(document *harnessTomlDocument, home string, template *harnessTemplate) (any, error) {
	tables, err := codexOwnedTables(document, codexGatewayProviderKeys)
	if err != nil {
		return nil, err
	}
	provider, err := codexOwnedEntries(tables, codexGatewayProviderKeys)
	if err != nil {
		return nil, err
	}
	values := codexRootValues(document)
	root := map[string]any{}
	for _, wanted := range codexGatewayRoot(home, template) {
		if value, ok := values[wanted.key]; ok {
			root[wanted.key] = value.value
		}
	}
	return map[string]any{"root": root, "provider": provider}, nil
}

// The default's entries as the template renders them.
func codexGatewayDefaultEntries(home string, template *harnessTemplate) map[string]any {
	root := map[string]any{}
	for _, wanted := range codexGatewayRoot(home, template) {
		root[wanted.key] = wanted.value
	}
	return map[string]any{"root": root, "provider": codexGatewayProvider(template)}
}

// Whether the template makes the gateway Codex's default.
func codexGatewayDefaulted(template *harnessTemplate) bool {
	return template != nil && template.gateway != nil && template.gateway.Default
}

// See harnessGatewayAdapter: each root key's statement as it stands or its absence, and the bytes the provider tables
// will be appended after. A provider named ur that ur did not write is refused, never replaced.
func (self *codexInstallAdapter) gatewayReplaced(path string, content []byte, existed bool, template *harnessTemplate, maxDepth int) (*harnessGatewayReplaced, error) {
	document, err := harnessParseToml(content, maxDepth)
	if err != nil {
		return nil, err
	}
	tables, err := codexOwnedTables(document, codexGatewayProviderKeys)
	if err != nil {
		return nil, err
	}
	if 0 < len(tables) {
		return nil, fmt.Errorf("%w: %s defines a provider named %s already, which ur install --default does not replace",
			ErrHarnessGatewayRefused, path, codexGatewayProviderId)
	}
	replaced := &harnessGatewayReplaced{
		Version:      harnessGatewayReplacedVersion,
		Harness:      template.harness,
		Path:         path,
		Absent:       !existed,
		TablesPrefix: codexTablesPrefix(content),
	}
	values := codexRootValues(document)
	for _, root := range codexGatewayRoot("", template) {
		value, ok := values[root.key]
		if !ok {
			replaced.Keys = append(replaced.Keys, &harnessGatewayReplacedKey{Key: root.key, Absent: true})
			continue
		}
		end, err := codexStatementEnd(content, value, maxDepth)
		if err != nil {
			return nil, err
		}
		replaced.Keys = append(replaced.Keys, &harnessGatewayReplacedKey{Key: root.key, Text: string(content[value.start:end])})
	}
	return replaced, nil
}

// See harnessGatewayAdapter: the provider tables taken out with the bytes they were appended after, where they still
// end the file, then each root key's statement put back as it stood, or the inserted one taken out with its line.
func (self *codexInstallAdapter) gatewayRestore(content []byte, replaced *harnessGatewayReplaced, maxDepth int) ([]byte, error) {
	document, err := harnessParseToml(content, maxDepth)
	if err != nil {
		return nil, err
	}
	tables, err := codexOwnedTables(document, codexGatewayProviderKeys)
	if err != nil {
		return nil, err
	}
	for i := len(tables) - 1; 0 <= i; i -= 1 {
		table := tables[i]
		start := table.start
		if i == 0 && table.end == len(content) && strings.HasSuffix(string(content[:start]), replaced.TablesPrefix) {
			start -= len(replaced.TablesPrefix)
		}
		content = harnessApplyEdit(content, &harnessEdit{start: start, end: table.end})
	}
	for i := len(replaced.Keys) - 1; 0 <= i; i -= 1 {
		key := replaced.Keys[i]
		document, err := harnessParseToml(content, maxDepth)
		if err != nil {
			return nil, err
		}
		value, ok := codexRootValues(document)[key.Key]
		switch {
		case !ok && key.Absent:
			continue
		case !ok:
			// taken out since: put back where root keys go
			at := codexRootInsertAt(content)
			content = harnessApplyEdit(content, &harnessEdit{start: at, end: at, text: key.Text + "\n"})
			continue
		}
		end, err := codexStatementEnd(content, value, maxDepth)
		if err != nil {
			return nil, err
		}
		if key.Absent {
			// the inserted statement and its newline
			if end < len(content) && content[end] == '\r' {
				end += 1
			}
			if end < len(content) && content[end] == '\n' {
				end += 1
			}
			content = harnessApplyEdit(content, &harnessEdit{start: value.start, end: end})
			continue
		}
		content = harnessApplyEdit(content, &harnessEdit{start: value.start, end: end, text: key.Text})
	}
	return content, nil
}
