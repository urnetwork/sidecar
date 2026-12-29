//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// skill_read over MCP (DESIGN-COMPUTE §20.9, §20.10; second-pass entry 29 item 2; HARNESS-818 T24; QD-1869): the body of
// one skill of the release's set, which an installed harness's agent reads when its task reaches an area the core skill
// lists, as the Harness's own skill_read answers (sidecar.SkillRead):
//
//	tier     R, with the release's own text: trust own, source release, nothing read from a network
//	set      sidecar.SkillSet over the daemon's skill settings and its support switch (McpServerSettings.Skill and
//	         Support), the set ur install writes
//	profile  installed, the rendering ur install writes; an install in an enclave renders installed-enclave once the
//	         CLI reads the daemon's enclave bit (HARNESS-818 T18's deferral), and this tool with it
//	network  none: a release read (McpToolSpec.Release) resolves no network and checks no grant, so it answers on a
//	         Locked, Unenrolled or Revoked daemon, and its one argument is name
//
// Its row in §16.5's design table is a compute row, registered here and still listed unbuilt until the review phase
// prunes the list (CONTRACTS C-29). Errors are constant texts by code, never a name (I-13).

package mcp

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The tool's name (§20.10), the Harness's too.
const mcpToolSkillRead = sidecar.HarnessToolSkillRead

// The source a result names.
const mcpSkillReadSourceName = "release"

// The tool's description: constant (D-MCP-3).
const mcpSkillReadDescription = "Read one of sidecar's integration skills by name: the release's own text of an area " +
	"skill, such as sidecar-mail or sidecar-git, or of the core skill, sidecar, whose list names the others. Read a " +
	"skill before you work in its area."

var errMcpSkillReadUnknown = NewMcpError(McpCodeInvalidArguments,
	"no skill of that name in this release's set: read sidecar, whose list names the others", false)

// skill_read's argument.
type mcpSkillReadIn struct {
	// The skill's name, as the core skill's list gives it.
	Name string `json:"name" jsonschema:"the skill's name, such as sidecar-mail"`
}

// skill_read's answer.
type mcpSkillReadOut struct {
	Name string `json:"name"`
	// The body after the skill's front matter.
	Text string `json:"text"`
}

// Registers skill_read on the daemon's catalog.
func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		addSkillReadTool(catalog, server.settings)
	})
}

// Selects the daemon's release skills for skill_read and its startup instructions.
func mcpSkillSet(settings *McpServerSettings) []*sidecar.SidecarSkill {
	return sidecar.SkillSet(&sidecar.SidecarSettings{Skill: settings.Skill, Support: settings.Support})
}

// Registers skill_read on catalog over settings' skill set, taken now, as the catalog's tool list is: a set that
// changes reaches the next daemon's sessions.
func addSkillReadTool(catalog *McpCatalog, settings *McpServerSettings) {
	set := mcpSkillSet(settings)
	AddTool(catalog, &McpToolSpec[mcpSkillReadIn]{
		Name:        mcpToolSkillRead,
		Tier:        McpTierRead,
		Description: mcpSkillReadDescription,
		Release:     true,
	}, func(ctx context.Context, call *McpCall, in *mcpSkillReadIn, result *McpResult) (*mcpSkillReadOut, error) {
		return mcpSkillRead(set, in, result)
	})
}

// One read of set (the file's comment).
func mcpSkillRead(set []*sidecar.SidecarSkill, in *mcpSkillReadIn, result *McpResult) (*mcpSkillReadOut, error) {
	if in == nil || in.Name == "" {
		return nil, mcpArgumentsRefused(`"name" is a skill's name.`)
	}
	body, err := sidecar.SkillRead(set, in.Name, sidecar.SkillProfileInstalled)
	switch {
	case errors.Is(err, sidecar.ErrSkillReadUnknown):
		return nil, errMcpSkillReadUnknown
	case err != nil:
		return nil, errMcpFailed
	}
	result.SetSource(mcpSkillReadSourceName)
	return &mcpSkillReadOut{Name: in.Name, Text: body}, nil
}
