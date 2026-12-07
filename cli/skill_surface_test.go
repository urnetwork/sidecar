package main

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
	skillInlineCode  = regexp.MustCompile("`([^`\n]+)`")
	skillBareCommand = regexp.MustCompile(`\bur[ \t]+[a-z][a-z0-9-]*(?:[ \t]+[^ \t\r\n,;()]+)*`)
	skillArgument    = regexp.MustCompile(`<[^<>]+>`)
	skillIdentifier  = regexp.MustCompile(`\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b`)
)

// Answer codes and argument or result fields that the current skills mention.
var skillAnswerCodes = []string{"approval_pending", "disclosure_required", "rate_limited"}
var skillDataFields = []string{"ref_mode", "reply_to", "repo_id"}

func skillCommandRegistered(command string) bool {
	args := strings.Fields(skillArgument.ReplaceAllString(command, "example"))
	if len(args) < 2 || args[0] != urProgramName {
		return false
	}
	registered := urCommands[args[1]]
	if registered == nil {
		return false
	}
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	_, err := parser.ParseArgs("Usage:\n"+registered.usage+"\n", args[1:], "")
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
		sidecar.SkillApprovalsName, sidecar.SkillMailName, sidecar.SupportSkillName,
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
	planted := "Try `ur skill-unknown`, `ur mount unknown <dir>`, `ur mount add <dir> --unknown` or `unknown_tool`."
	want := []string{"unknown_tool", "ur mount add <dir> --unknown", "ur mount unknown <dir>", "ur skill-unknown"}
	if got := unknownSkillSurfaceReferences(planted, hasTool); !slices.Equal(got, want) {
		t.Errorf("planted references reported as %q, want %q", got, want)
	}
}
