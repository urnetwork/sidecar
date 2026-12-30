package cli

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

var (
	skillInlineCode    = regexp.MustCompile("`([^`\n]+)`")
	skillBareCommand   = regexp.MustCompile(`\bur[ \t]+[a-z][a-z0-9-]*(?:[ \t]+[^ \t\r\n,;()]+)*`)
	skillArgument      = regexp.MustCompile(`<[^<>]+>`)
	skillOptionalValue = regexp.MustCompile(`--[a-z-]+\[=[^\]]*\]`)
	skillIdentifier    = regexp.MustCompile(`\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b`)
)

// Answer codes and argument or result fields that the current skills mention.
var skillAnswerCodes = []string{
	"approval_pending", "disclosure_required", "no_link", "rate_limited", "read_only_link", "reconcile_required",
	"scope_required", "search_off", "use_tool",
}
var skillDataFields = []string{"ref_mode", "reply_to", "repo_id"}

func skillCommandRegistered(command string) bool {
	// where the shell puts the answer is no argument of ur
	command, _, _ = strings.Cut(skillArgument.ReplaceAllString(command, "example"), " > ")
	args := strings.Fields(command)
	if len(args) < 2 || args[0] != urProgramName {
		return false
	}
	registered := urCommands[args[1]]
	if registered == nil {
		return false
	}
	// docopt has no form for an option whose value may be left out, so the usage is read as the command writes the option
	usage := skillOptionalValue.ReplaceAllStringFunc(registered.usage, func(option string) string {
		name, _, _ := strings.Cut(option, "[=")
		if slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(arg, name+"=") }) {
			return name + "=<value>"
		}
		return name
	})
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	_, err := parser.ParseArgs("Usage:\n"+usage+"\n", args[1:], "")
	return err == nil
}

func unknownSkillSurfaceReferences(text string, toolRegistered func(string) bool) []string {
	var unknown []string
	checkCommand := func(command string) {
		if !skillCommandRegistered(command) {
			unknown = append(unknown, command)
		}
	}
	for _, span := range skillInlineCode.FindAllStringSubmatch(text, -1) {
		if strings.HasPrefix(span[1], "ur ") {
			checkCommand(span[1])
		}
	}
	prose := skillInlineCode.ReplaceAllString(text, " ")
	for _, command := range skillBareCommand.FindAllString(prose, -1) {
		if strings.HasPrefix(command, "ur or ") {
			// A mention of the product in the support skill's unchanged prose.
			continue
		}
		checkCommand(strings.TrimRight(command, ".!?"))
	}
	for _, name := range skillIdentifier.FindAllString(text, -1) {
		if !toolRegistered(name) && !slices.Contains(skillAnswerCodes, name) && !slices.Contains(skillDataFields, name) {
			unknown = append(unknown, name)
		}
	}
	slices.Sort(unknown)
	return slices.Compact(unknown)
}

func TestSkillSurface(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	settings.Skill.Installed = append(settings.Skill.Installed,
		sidecar.SkillApprovalsName, sidecar.SkillNetworkName, sidecar.SkillSharingName, sidecar.SkillPublishName,
		sidecar.SkillMailName, sidecar.SkillSearchName, sidecar.SkillModelsName, sidecar.SkillCalendarName, sidecar.SkillProgramsName,
		sidecar.SkillConnectionsName, sidecar.SupportSkillName, sidecar.SkillEnclavesName,
		sidecar.SkillGoName,
	)
	settings.Support.ServiceEnabled = true
	server := mcp.NewMcpServer(nil, mcp.NewMcpServerSettings(settings, ""))
	mcpTools := mcp.NewDaemonMcpCatalog(server, nil).Names()
	hasTool := func(name string) bool {
		return slices.Contains(mcpTools, name) || sidecar.HarnessToolRegistered(name)
	}
	set := sidecar.SkillSet(settings)
	for _, skill := range set {
		for _, profile := range sidecar.SkillProfiles() {
			text, err := skill.Text(profile, set)
			if err != nil {
				t.Fatal(err)
			}
			if unknown := unknownSkillSurfaceReferences(text, hasTool); len(unknown) != 0 {
				t.Errorf("%s/%s refers to unknown commands or tools: %q", skill.Name, profile, unknown)
			}
		}
	}
	planted := "Try `ur web-search`, `ur skill-unknown`, `ur mount unknown <dir>`, `ur mount add <dir> --unknown` or `unknown_tool`."
	want := []string{"unknown_tool", "ur mount add <dir> --unknown", "ur mount unknown <dir>", "ur skill-unknown", "ur web-search"}
	if got := unknownSkillSurfaceReferences(planted, hasTool); !slices.Equal(got, want) {
		t.Errorf("planted references reported as %q, want %q", got, want)
	}
}

// The approvals, network, sharing, publishing, enclaves and Go apps' skills name these daemon MCP tools for an attached harness's session:
// the catalog must have each, and each skill must still name the tools it is checked for here.
func TestSkillReachToolsMatchTheMcpCatalog(t *testing.T) {
	server := mcp.NewMcpServer(nil, mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), ""))
	names := mcp.NewDaemonMcpCatalog(server, nil).Names()
	for skill, tools := range map[string][]string{
		sidecar.SkillApprovalsName: {"mail_send", "approval_status"},
		sidecar.SkillNetworkName:   {"bridge_list", "bridge_expose", "bridge_forward", "bridge_close", sidecar.ListenersToolName, "acl_check"},
		sidecar.SkillSharingName:   {"socket_list", "socket_status", "socket_listen", "socket_unlisten"},
		sidecar.SkillPublishName:   {"tls_publish", "tls_unpublish"},
		sidecar.SkillEnclavesName:  {"enclave_list", "enclave_create", "enclave_start", "enclave_exec"},
		sidecar.SkillGoName:        {sidecar.HarnessToolGoBuild, sidecar.HarnessToolGoRun},
	} {
		settings := sidecar.DefaultSidecarSettings()
		settings.Skill.Installed = append(settings.Skill.Installed, skill)
		set := sidecar.SkillSet(settings)
		index := slices.IndexFunc(set, func(entry *sidecar.SidecarSkill) bool { return entry.Name == skill })
		if index < 0 {
			t.Fatalf("the selected %s skill is missing", skill)
		}
		text, err := set[index].Text(sidecar.SkillProfileInstalled, set)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range tools {
			if !slices.Contains(names, tool) {
				t.Errorf("the MCP catalog lacks %s, which %s names", tool, skill)
			}
			if !strings.Contains(text, "`"+tool+"`") {
				t.Errorf("%s no longer names %s", skill, tool)
			}
		}
	}
}

// sidecar-search and sidecar-calendar tell an MCP session which of their tools it has: the index search, web search
// and the calendar tools, but no web_fetch, which only the Harness runs (DESIGN-COMPUTE §22.8, Q-FETCH-5); the daemon's
// catalog and the Harness's registry must agree with them.
func TestSkillSearchAndCalendarMatchTheMcpCatalog(t *testing.T) {
	server := mcp.NewMcpServer(nil, mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), ""))
	names := mcp.NewDaemonMcpCatalog(server, nil).Names()
	for _, tool := range []string{
		"search", "search_agents", "search_status", sidecar.WebSearchToolName,
		sidecar.CalendarToolList, sidecar.CalendarToolAdd, sidecar.CalendarToolUpdate, sidecar.CalendarToolDelete,
	} {
		if !slices.Contains(names, tool) {
			t.Errorf("the MCP catalog lacks %s, which the search or calendar skill names for MCP sessions", tool)
		}
	}
	if slices.Contains(names, sidecar.WebFetchToolName) {
		t.Errorf("the MCP catalog has %s, which the search skill says MCP sessions lack", sidecar.WebFetchToolName)
	}
	for _, tool := range []string{
		sidecar.HarnessToolSearch, sidecar.WebSearchToolName, sidecar.WebFetchToolName,
		sidecar.CalendarToolList, sidecar.CalendarToolAdd, sidecar.CalendarToolUpdate, sidecar.CalendarToolDelete,
	} {
		if !sidecar.HarnessToolRegistered(tool) {
			t.Errorf("the Harness does not register %s", tool)
		}
	}
}

// sidecar-connections tells an MCP session that it has connections_list and service_call but no connection_request,
// which only a Harness with a person attached runs (DESIGN-COMPUTE §25.9, Q-CONN-12): the daemon's catalog and the
// Harness's registry must agree with it.
func TestSkillConnectionsMatchesTheMcpCatalog(t *testing.T) {
	server := mcp.NewMcpServer(nil, mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), ""))
	names := mcp.NewDaemonMcpCatalog(server, nil).Names()
	for _, tool := range []string{sidecar.ServiceToolConnectionsList, sidecar.ServiceToolCall} {
		if !slices.Contains(names, tool) {
			t.Errorf("the MCP catalog lacks %s, which the connections skill names for MCP sessions", tool)
		}
	}
	if slices.Contains(names, sidecar.ServiceToolConnectionRequest) {
		t.Errorf("the MCP catalog has %s, which the connections skill says MCP sessions lack", sidecar.ServiceToolConnectionRequest)
	}
	if !sidecar.HarnessToolRegistered(sidecar.ServiceToolConnectionRequest) {
		t.Errorf("the Harness does not register %s", sidecar.ServiceToolConnectionRequest)
	}
}

// Keep the attached instruction surface exact. Each registered
// method must be one of the reviewed five commands.
func TestSkillModelsMatchTheMcpCatalog(t *testing.T) {
	server := mcp.NewMcpServer(nil, mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), ""))
	names := mcp.NewDaemonMcpCatalog(server, nil).Names()
	models := sidecar.SkillsNamed([]string{sidecar.SkillModelsName})
	if len(models) != 1 {
		t.Fatal("missing models skill")
	}
	text, err := models[0].Text(sidecar.SkillProfileInstalled, models)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"harness_models", "harness_run", "harness_run_wait", "harness_run_steer", "harness_run_stop"} {
		if !strings.Contains(text, "`"+name+"`") || !slices.Contains(names, name) || !sidecar.HarnessToolRegistered(name) {
			t.Fatal("missing attached command", name)
		}
	}
	if !sidecar.HarnessToolRegistered("models_list") || slices.Contains(names, "models_list") ||
		!strings.Contains(text, "Only the native Harness provides `models_list`.") {
		t.Fatal("the native model directory was missing or advertised over MCP")
	}
	for _, name := range []string{"harness_models_list", "infer", "harness_run_answer"} {
		if slices.Contains(names, name) || strings.Contains(text, "`"+name+"`") {
			t.Fatal("unreviewed instruction", name)
		}
	}
}
