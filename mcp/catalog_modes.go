//go:build !js && !ios && !android && !sdk_mobile_bind

// One catalog in two modes (DESIGN-MCP.md §51.4; D-AG-1, R-AG-2; CO-146, CO-147): the local `ur mcp` under a connected
// harness and the hosted `mcp.bringyour.com` serve the same tool names and schemas, both generated from this package's
// catalog. A tool a mode can't serve yet is listed and answers what it needs, never missing:
//
//	not_available_yet  the tool's owner has not landed it here, or its gate is closed: the answer names its milestone
//	                   or gate
//	needs_enclave      the tool needs the network's content keys, which on the hosted address only the network's MCP
//	                   enclave holds (and `ur`, which only the enclave serves): the answer names enclave_create and the
//	                   one-line `ur` install
//
// The rows are §16.5's table and §15.2's additions as catalog.go holds them (mcpCatalogDesign), the agent track's own
// (DESIGN-MCP.md change item 16, and §51.4's control-plane tools), and §15.2's rows the second pass registers
// (mcpCatalogSecondPassRows), which leave this file once mcpCatalogDesign holds them. catalog.go is not edited here:
// the second pass changes it, and this file only reads it.
//
// McpCatalogDocumentOf renders a daemon's catalog with every row's modes into McpCatalogDocument, the JSON the other
// consumers read: server/mcp embeds it to list and answer on mcp.bringyour.com, and ur.io's local `ur` MCP page builds
// its tool table from it (DESIGN-MCP.md §51.13). catalog.json beside this file is that document for a daemon with every
// switch on; TestMcpCatalogDocumentIsCurrent fails when it is stale, and UR_MCP_CATALOG_WRITE=1 rewrites it.
//
// InstallMcpCatalogPlaceholders lists, on the daemon's server, every row the daemon's catalog doesn't register, each
// answering its mode's answer, so `ur mcp`'s tools/list is the whole catalog.

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// What a mode does with a tool.
const (
	// The mode serves it now.
	McpAvailabilityServed = "served"
	// Hosted: `mcp.bringyour.com` serves it itself, since it needs no content key (§51.4's control-plane tools).
	McpAvailabilityControlPlane = "control_plane"
	// Listed; a call answers not_available_yet, naming its milestone or gate.
	McpAvailabilityNotAvailableYet = "not_available_yet"
	// Listed; a call answers needs_enclave, naming enclave_create and the one-line `ur` install.
	McpAvailabilityNeedsEnclave = "needs_enclave"
)

// The answers' code, the daemon's McpCodeUnavailable, which both modes send.
const McpCatalogAnswerCode = McpCodeUnavailable

// The answers' constant texts (D-MCP-3: no variable in an error's text; the data names the tool and what it needs).
const (
	mcpCatalogNeedsEnclaveMessage = "needs_enclave: this tool runs in your network's MCP enclave, which holds the " +
		"network's keys. Start it with enclave_create, then call this tool at the enclave's address, or through " +
		"`ur mcp --enclave <network>`; or install ur and run the whole catalog on your own device with `ur mcp`."
	mcpCatalogNotAvailableYetMessage = "not_available_yet: this tool is in the catalog but isn't available here " +
		"yet; the error's data names the milestone or gate it waits on."
)

// The one-line `ur` install a needs_enclave answer names (DESIGN-MCP.md §51.13).
const McpCatalogInstallUrl = "https://ur.io/app/install.sh"

// The tool a needs_enclave answer names.
const mcpCatalogEnclaveTool = "enclave_create"

// The catalog's document: its shape's version, where it comes from, the answers' wire, and every row.
type McpCatalogDocument struct {
	// 1 for this shape; a consumer refuses any other
	Version int                `json:"version"`
	Source  string             `json:"source"`
	Answers McpCatalogAnswers  `json:"answers"`
	Tools   []*McpCatalogEntry `json:"tools"`
}

// The answers both modes send for a tool they list but can't serve: a JSON-RPC error with Code, the constant message,
// and data {"retryable": false, "answer", "tool", "milestone"?, "gate"?, "next_tool"?, "install"?} (McpCatalogAnswerData).
type McpCatalogAnswers struct {
	Code            int64  `json:"code"`
	NeedsEnclave    string `json:"needs_enclave"`
	NotAvailableYet string `json:"not_available_yet"`
	// the tool a needs_enclave answer names
	EnclaveTool string `json:"enclave_tool"`
	// the one-line `ur` install a needs_enclave answer names
	Install string `json:"install"`
}

// An answer's data.
type McpCatalogAnswerData struct {
	Retryable bool   `json:"retryable"`
	Answer    string `json:"answer"`
	Tool      string `json:"tool"`
	Milestone string `json:"milestone,omitempty"`
	Gate      string `json:"gate,omitempty"`
	NextTool  string `json:"next_tool,omitempty"`
	Install   string `json:"install,omitempty"`
}

// One row of the catalog, with its definition and what each mode does with it.
type McpCatalogEntry struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// R, W or O (§16.6)
	Tier string `json:"tier"`
	// a W tool that may act outward (McpToolSpec.MayAct)
	MayAct bool   `json:"may_act,omitempty"`
	Group  string `json:"group"`
	// the milestone it lands at in sidecar, local mode's not_available_yet names it
	Milestone string `json:"milestone,omitempty"`
	// the gate outside the build it waits on, where it has one
	Gate string `json:"gate,omitempty"`
	// served, not_available_yet or needs_enclave
	Local string `json:"local"`
	// control_plane or needs_enclave: what `mcp.bringyour.com` does before the network has an MCP enclave; in the
	// enclave, which runs the daemon, every tool is as Local says
	Hosted string `json:"hosted"`
	// for a control_plane tool, the milestone it lands at on server main, which the hosted not_available_yet names
	// until the server serves it
	HostedMilestone string `json:"hosted_milestone,omitempty"`
	// served only in an agent-only network (§51.6)
	AgentOnly    bool                  `json:"agent_only,omitempty"`
	Description  string                `json:"description"`
	InputSchema  json.RawMessage       `json:"input_schema"`
	OutputSchema json.RawMessage       `json:"output_schema,omitempty"`
	Annotations  McpCatalogAnnotations `json:"annotations"`
}

// A row's MCP annotations, as the tool framework sets them (tool.go).
type McpCatalogAnnotations struct {
	ReadOnlyHint  bool `json:"readOnlyHint"`
	OpenWorldHint bool `json:"openWorldHint"`
}

// §51.4's control-plane tools: they need no content key, so `mcp.bringyour.com` serves them itself, by these names in
// both modes, each with the milestone it lands at on server main.
var mcpCatalogControlPlane = map[string]string{
	"providerLocations": "server main",
	"proxy_create":      "server main",
	"proxy_release":     "server main",
	"compute_balance":   "M12a",
	"buy":               "M4",
	"usage":             "M12a",
	"enclave_create":    "M14",
	"enclave_status":    "M14",
	"enclave_stop":      "M14",
}

// One row the agent track adds (DESIGN-MCP.md change item 16, §51.4), or one of §15.2's that the second pass
// registers: its tier and hints, its group and milestone, and the input schema both modes declare for it until its
// owner registers it here.
type mcpCatalogAgentRow struct {
	name        string
	title       string
	tier        McpTier
	mayAct      bool
	group       string
	milestone   string
	agentOnly   bool
	description string
	input       *jsonschema.Schema
	output      *jsonschema.Schema
}

// The network argument every tool takes (tool.go), as the agent rows declare it.
func mcpCatalogNetworkProperty() *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:        "string",
		Description: "the network to act on, by id or name; omitted, the project's or the only one",
	}
}

// An object schema of the properties, network added, with required ones.
func mcpCatalogObject(properties map[string]*jsonschema.Schema, required ...string) *jsonschema.Schema {
	all := map[string]*jsonschema.Schema{mcpNetworkArgumentName: mcpCatalogNetworkProperty()}
	for name, property := range properties {
		all[name] = property
	}
	return &jsonschema.Schema{Type: "object", Properties: all, Required: required, AdditionalProperties: mcpCatalogFalse()}
}

// The schema that admits nothing, which marshals as false.
func mcpCatalogFalse() *jsonschema.Schema {
	return &jsonschema.Schema{Not: &jsonschema.Schema{}}
}

func mcpCatalogString(description string) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "string", Description: description}
}

// The agent track's rows (DESIGN-MCP.md change item 16; §51.4, §51.6, §51.7, §51.12). providerLocations keeps the
// hosted MCP's schema of today, which takes no network: the token names it there.
var mcpCatalogAgentRows = []*mcpCatalogAgentRow{
	{
		name: "providerLocations", title: "Find provider locations", tier: McpTierRead, group: "control_plane", milestone: "M4",
		description: "Get available URnetwork VPN provider locations",
		input: &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{
			"query": mcpCatalogString("Location name to search for (e.g. 'New York', 'Tokyo', 'US East'). Supports fuzzy matching. An empty or missing query returns a list of available countries."),
		}, AdditionalProperties: mcpCatalogFalse()},
		output: mcpCatalogProviderLocationsOutput(),
	},
	{
		name: "proxy_create", title: "Create a proxy at a location", tier: McpTierOutward, group: "control_plane", milestone: "M4",
		description: "Create an HTTPS and SOCKS5 proxy for this network that leaves the network at a chosen location. " +
			"The result holds the proxy's URLs and its credential, which anyone holding it can use until the proxy " +
			"is released; it opens a client billed to the network, within the agent key's caps and locations.",
		input: mcpCatalogObject(map[string]*jsonschema.Schema{
			"location": mcpCatalogString("a place by name, as providerLocations finds it, or a location_id from providerLocations; omitted, the best available"),
		}),
	},
	{
		name: "proxy_release", title: "Release a proxy", tier: McpTierWrite, group: "control_plane", milestone: "M4",
		description: "Release a proxy proxy_create made, ending its client; its credential stops working.",
		input: mcpCatalogObject(map[string]*jsonschema.Schema{
			"proxy_id": mcpCatalogString("the proxy_id proxy_create returned"),
		}, "proxy_id"),
	},
	{
		name: "buy", title: "Buy with x402", tier: McpTierOutward, group: "control_plane", milestone: "M4",
		description: "Buy one x402 SKU for this network, within the agent key's payment cap: called without payment, " +
			"it answers the SKU's x402 terms; called again with the signed payment, it settles and applies the purchase.",
		input: mcpCatalogObject(map[string]*jsonschema.Schema{
			"sku":     mcpCatalogString("the SKU's id, as GET /x402/skus lists it"),
			"payment": mcpCatalogString("the signed x402 payment payload, base64, for the terms an earlier call answered"),
		}, "sku"),
	},
	{
		name: "usage", title: "Usage per key per day", tier: McpTierRead, group: "control_plane", milestone: "M12a",
		description: "Usage per agent key per UTC day, counts only: bytes through its proxies and exits, enclave hours, " +
			"model calls and their charges, searches, and purchases with their x402 settlement ids. Never sites, " +
			"destinations, content, DNS queries or IP addresses.",
		input: mcpCatalogObject(map[string]*jsonschema.Schema{
			"key":  mcpCatalogString("an agent key's id; omitted, the calling key's, or every key's for a role that sees charges"),
			"from": mcpCatalogString("the first UTC day, YYYY-MM-DD"),
			"to":   mcpCatalogString("the last UTC day, YYYY-MM-DD"),
		}),
	},
	{
		name: "ur", title: "Run a ur command in the MCP enclave", tier: McpTierWrite, mayAct: true, group: "ur", milestone: "M14",
		description: "Run one ur command in the network's MCP enclave and return its output, as untrusted text. It is " +
			"ur, never a shell: the command's tier and approval are those of the tool it maps to, and a command no tool " +
			"maps to is refused. Served only at the MCP enclave's own address.",
		input: mcpCatalogObject(map[string]*jsonschema.Schema{
			"args": {Type: "array", Items: &jsonschema.Schema{Type: "string"}, Description: "the command's arguments after ur, as `ur` takes them"},
		}, "args"),
	},
	{
		name: "disclosure_ack", title: "Acknowledge a disclosure", tier: McpTierOutward, group: "agent_only", milestone: "M14", agentOnly: true,
		description: "In an agent-only network only, the agent's own signed acknowledgment of a disclosure: called " +
			"without version, it returns the disclosure's whole text and version; called with that version, it " +
			"acknowledges it. Nothing is acknowledged by any other call.",
		input: mcpCatalogObject(map[string]*jsonschema.Schema{
			"disclosure": mcpCatalogString("the disclosure's id, as disclosure_required named it, e.g. enclave:cathedral"),
			"version":    mcpCatalogString("the version the earlier call returned with the whole text"),
		}, "disclosure"),
	},
	{
		name: "approval_answer", title: "Answer a run's approval", tier: McpTierOutward, group: "agent_only", milestone: "M14", agentOnly: true,
		description: "In an agent-only network only, the agent's answer to an approval its own run asked for " +
			"(approval_pending), recorded in the audit.",
		input: mcpCatalogObject(map[string]*jsonschema.Schema{
			"approval": mcpCatalogString("the approval's id, as approval_pending named it"),
			"answer":   {Type: "string", Enum: []any{"allow", "deny"}, Description: "allow or deny"},
		}, "approval", "answer"),
	},
}

// §15.2's rows that DESIGN-SECOND-PASS.md's entries register (entry 29's run tools and threads, entry 25's evs_rg and
// evs_find), at §15.2's tiers. Each leaves this list once mcpCatalogDesign holds it; until then it is listed as
// not_available_yet with a schema of network alone, and its registration's schema replaces that one.
var mcpCatalogSecondPassRows = []*mcpCatalogAgentRow{
	{name: "harness_models", tier: McpTierRead, group: "harness", milestone: "M11"},
	{name: "harness_run", tier: McpTierWrite, mayAct: true, group: "harness", milestone: "M11"},
	{name: "harness_run_wait", tier: McpTierRead, group: "harness", milestone: "M11"},
	{name: "harness_run_steer", tier: McpTierWrite, mayAct: true, group: "harness", milestone: "M11"},
	{name: "harness_run_stop", tier: McpTierWrite, group: "harness", milestone: "M11"},
	{name: "evs_rg", tier: McpTierRead, group: "storage", milestone: "M11"},
	{name: "evs_find", tier: McpTierRead, group: "storage", milestone: "M11"},
	{name: "threads_list", tier: McpTierRead, group: "threads", milestone: "M11"},
	{name: "thread_file", tier: McpTierWrite, group: "threads", milestone: "M11"},
}

// providerLocations' output as the hosted MCP declares it today (server/mcp/tools.go's ProviderLocationsResult);
// server/mcp's catalog test holds the two equal.
func mcpCatalogProviderLocationsOutput() *jsonschema.Schema {
	location := &jsonschema.Schema{
		Types: []string{"null", "object"},
		Properties: map[string]*jsonschema.Schema{
			"location_id":    {Type: "string"},
			"location_type":  {Type: "string"},
			"name":           {Type: "string"},
			"provider_count": {Type: "integer"},
			"match_distance": {Type: "integer"},
			"stable":         {Type: "boolean"},
			"strong_privacy": {Type: "boolean"},
		},
		Required:             []string{"location_id", "location_type", "name", "provider_count", "match_distance", "stable", "strong_privacy"},
		AdditionalProperties: mcpCatalogFalse(),
	}
	return &jsonschema.Schema{
		Type: "object",
		Properties: map[string]*jsonschema.Schema{
			"locations": {Types: []string{"null", "array"}, Items: location},
		},
		Required:             []string{"locations"},
		AdditionalProperties: mcpCatalogFalse(),
	}
}

// A design row's group, by its name.
func mcpCatalogGroupOf(name string) string {
	switch {
	case strings.HasPrefix(name, "evs_"):
		return "storage"
	case strings.HasPrefix(name, "mail_"):
		return "mail"
	case strings.HasPrefix(name, "socket_"), strings.HasPrefix(name, "bridge_"):
		return "ip_routing"
	case strings.HasPrefix(name, "tls_"):
		return "tls_edge"
	case strings.HasPrefix(name, "dns_"):
		return "dns"
	case strings.HasPrefix(name, "team_"), strings.HasPrefix(name, "acl_"):
		return "team"
	case strings.HasPrefix(name, "record_"), name == "run_coverage", name == "approval_status", name == "run_restore":
		return "record"
	case strings.HasPrefix(name, "directory_"):
		return "directory"
	case name == "search", strings.HasPrefix(name, "search_"), name == "web_search":
		return "search"
	case strings.HasPrefix(name, "compute_"):
		return "compute"
	case strings.HasPrefix(name, "enclave_"):
		return "enclave"
	case strings.HasPrefix(name, "agent_"):
		return "agents"
	case strings.HasPrefix(name, "calendar_"):
		return "calendar"
	case name == "listeners_list":
		return "listeners"
	case name == "connections_list", name == "service_call":
		return "connections"
	case strings.HasPrefix(name, "support_"):
		return "support"
	case strings.HasPrefix(name, "harness_"):
		return "harness"
	case name == "threads_list", name == "thread_file":
		return "threads"
	}
	return "other"
}

var mcpCatalogMilestonePattern = regexp.MustCompile(`-M([0-9]+[a-z]?)-`)

// A design row's milestone, from its owning task's id (MCP-M3-13 is M3), and its gate where §16.5's owner names one.
func mcpCatalogMilestoneOf(design *mcpCatalogDesignTool) (milestone string, gate string) {
	if design.owner == "support-skill" {
		// registered only once the release's support switch is on (DESIGN-COMPUTE §28.21)
		return "", "G-SUP-service"
	}
	if match := mcpCatalogMilestonePattern.FindStringSubmatch(design.owner); match != nil {
		return "M" + match[1], ""
	}
	return "", ""
}

// A name as a title, where its tool sets none: "evs_read" is "Evs read".
func mcpCatalogTitleOf(name string) string {
	words := strings.ReplaceAll(name, "_", " ")
	if words == "" {
		return words
	}
	return strings.ToUpper(words[:1]) + words[1:]
}

// The schema's JSON, {} for none.
func mcpCatalogSchemaJson(schema any) json.RawMessage {
	if schema == nil {
		return nil
	}
	data, err := json.Marshal(schema)
	if err != nil {
		panic(fmt.Sprintf("mcp catalog: a schema doesn't marshal: %v", err))
	}
	return data
}

// The local placeholder's schema: network alone, anything else taken, since the answer doesn't read it.
func mcpCatalogPlaceholderInput() *jsonschema.Schema {
	return &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{
		mcpNetworkArgumentName: mcpCatalogNetworkProperty(),
	}}
}

// Every row of the catalog, with each mode, for a daemon whose catalog registers what catalog does: registered tools
// with their definitions, every other row with the schema the catalog declares for it. By name.
func McpCatalogDocumentOf(catalog *McpCatalog) *McpCatalogDocument {
	registered := map[string]*mcpCatalogTool{}
	if catalog != nil {
		for _, tool := range catalog.sorted() {
			registered[tool.tool.Name] = tool
		}
	}
	entries := map[string]*McpCatalogEntry{}
	for index := range mcpCatalogDesign {
		design := &mcpCatalogDesign[index]
		milestone, gate := mcpCatalogMilestoneOf(design)
		entries[design.name] = &McpCatalogEntry{
			Name:      design.name,
			Title:     mcpCatalogTitleOf(design.name),
			Tier:      design.tier.String(),
			MayAct:    design.mayAct,
			Group:     mcpCatalogGroupOf(design.name),
			Milestone: milestone,
			Gate:      gate,
		}
	}
	rows := slices.Concat(mcpCatalogAgentRows, mcpCatalogSecondPassRows)
	declared := map[string]*mcpCatalogAgentRow{}
	for _, row := range rows {
		if _, inDesign := entries[row.name]; inDesign {
			// the second pass registered it: catalog.go's row stands
			continue
		}
		declared[row.name] = row
		title := row.title
		if title == "" {
			title = mcpCatalogTitleOf(row.name)
		}
		entries[row.name] = &McpCatalogEntry{
			Name:        row.name,
			Title:       title,
			Tier:        row.tier.String(),
			MayAct:      row.mayAct,
			Group:       row.group,
			Milestone:   row.milestone,
			AgentOnly:   row.agentOnly,
			Description: row.description,
		}
	}
	document := &McpCatalogDocument{
		Version: 1,
		Source:  "sidecar/mcp/catalog.go, rendered by sidecar/mcp/catalog_modes.go",
		Answers: McpCatalogAnswers{
			Code:            McpCatalogAnswerCode,
			NeedsEnclave:    mcpCatalogNeedsEnclaveMessage,
			NotAvailableYet: mcpCatalogNotAvailableYetMessage,
			EnclaveTool:     mcpCatalogEnclaveTool,
			Install:         McpCatalogInstallUrl,
		},
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		entry := entries[name]
		tier := mcpCatalogTierOf(entry.Tier)
		openWorld := tier == McpTierOutward || entry.MayAct
		entry.Annotations = McpCatalogAnnotations{ReadOnlyHint: tier == McpTierRead, OpenWorldHint: openWorld}
		if hostedMilestone, controlPlane := mcpCatalogControlPlane[name]; controlPlane {
			entry.Hosted = McpAvailabilityControlPlane
			entry.HostedMilestone = hostedMilestone
		} else {
			entry.Hosted = McpAvailabilityNeedsEnclave
		}
		tool, isRegistered := registered[name]
		switch {
		case name == "ur":
			// served only at the MCP enclave's own address (§51.7)
			entry.Local = McpAvailabilityNeedsEnclave
		case isRegistered:
			entry.Local = McpAvailabilityServed
		default:
			entry.Local = McpAvailabilityNotAvailableYet
		}
		switch {
		case isRegistered:
			entry.Description = tool.tool.Description
			if tool.tool.Title != "" {
				entry.Title = tool.tool.Title
			}
			entry.InputSchema = mcpCatalogSchemaJson(tool.tool.InputSchema)
			entry.OutputSchema = mcpCatalogSchemaJson(tool.tool.OutputSchema)
		case declared[name] != nil && declared[name].input != nil:
			entry.InputSchema = mcpCatalogSchemaJson(declared[name].input)
			if declared[name].output != nil {
				entry.OutputSchema = mcpCatalogSchemaJson(declared[name].output)
			}
		default:
			entry.InputSchema = mcpCatalogSchemaJson(mcpCatalogPlaceholderInput())
		}
		if entry.Description == "" {
			entry.Description = mcpCatalogPlaceholderDescription(entry)
		}
		document.Tools = append(document.Tools, entry)
	}
	return document
}

// The description of a row no owner has registered yet: constant per row (D-MCP-3).
func mcpCatalogPlaceholderDescription(entry *McpCatalogEntry) string {
	waits := entry.Milestone
	if waits == "" {
		waits = entry.Gate
	}
	return fmt.Sprintf("%s (%s tool, tier %s). Listed so the catalog is whole; not available yet (%s).",
		entry.Title, strings.ReplaceAll(entry.Group, "_", " "), entry.Tier, waits)
}

func mcpCatalogTierOf(letter string) McpTier {
	switch letter {
	case "R":
		return McpTierRead
	case "W":
		return McpTierWrite
	case "O":
		return McpTierOutward
	}
	return 0
}

// The answer a mode sends for entry, which it lists but can't serve: needs_enclave or not_available_yet, as the JSON-RPC
// error both modes send.
func McpCatalogAnswerError(entry *McpCatalogEntry, answer string) *jsonrpc.Error {
	data := McpCatalogAnswerData{Retryable: false, Answer: answer, Tool: entry.Name}
	message := mcpCatalogNotAvailableYetMessage
	switch answer {
	case McpAvailabilityNeedsEnclave:
		message = mcpCatalogNeedsEnclaveMessage
		data.NextTool = mcpCatalogEnclaveTool
		data.Install = McpCatalogInstallUrl
	default:
		data.Answer = McpAvailabilityNotAvailableYet
		data.Milestone = entry.Milestone
		data.Gate = entry.Gate
	}
	encoded, _ := json.Marshal(&data)
	return &jsonrpc.Error{Code: McpCatalogAnswerCode, Message: message, Data: encoded}
}

// Lists every row catalog doesn't register on server's go-sdk Servers, each answering its local mode's answer, so the
// daemon's tools/list is the whole catalog (§51.4: "never missing"). Call after catalog.Install(server).
func InstallMcpCatalogPlaceholders(catalog *McpCatalog, server *McpServer) {
	document := McpCatalogDocumentOf(catalog)
	placeholders := []*gomcp.Tool{}
	answers := map[string]*jsonrpc.Error{}
	for _, entry := range document.Tools {
		if entry.Local == McpAvailabilityServed {
			continue
		}
		tool, err := mcpCatalogToolOf(entry)
		if err != nil {
			panic(fmt.Sprintf("mcp catalog %q: %v", entry.Name, err))
		}
		placeholders = append(placeholders, tool)
		answers[entry.Name] = McpCatalogAnswerError(entry, entry.Local)
	}
	server.Install(func(server *gomcp.Server) {
		for _, tool := range placeholders {
			answer := answers[tool.Name]
			server.AddTool(tool, func(ctx context.Context, request *gomcp.CallToolRequest) (*gomcp.CallToolResult, error) {
				return nil, answer
			})
		}
	})
}

// A row as the go-sdk tool a mode lists.
func mcpCatalogToolOf(entry *McpCatalogEntry) (*gomcp.Tool, error) {
	input := &jsonschema.Schema{}
	if err := json.Unmarshal(entry.InputSchema, input); err != nil {
		return nil, fmt.Errorf("input schema: %w", err)
	}
	openWorld := entry.Annotations.OpenWorldHint
	tool := &gomcp.Tool{
		Name:        entry.Name,
		Title:       entry.Title,
		Description: entry.Description,
		InputSchema: input,
		Annotations: &gomcp.ToolAnnotations{ReadOnlyHint: entry.Annotations.ReadOnlyHint, OpenWorldHint: &openWorld},
	}
	if 0 < len(entry.OutputSchema) {
		output := &jsonschema.Schema{}
		if err := json.Unmarshal(entry.OutputSchema, output); err != nil {
			return nil, fmt.Errorf("output schema: %w", err)
		}
		tool.OutputSchema = output
	}
	return tool, nil
}
