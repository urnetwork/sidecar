//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// skill_find over MCP (DESIGN-COMPUTE §60.4), as the Harness's own answers (sidecar's harness_tool_skill_find.go): an agent
// finds a skill by what its work needs and opens one by its name, among the person's own, the release's and, where the
// session has it on, SkillHub's library on this device.
const mcpToolSkillFind = "skill_find"

const mcpSkillFindDescription = "Find a skill: a short guide by people who have done such work before. Give needed to get the three that fit best, " +
	"then name to read one. Worth a look before work with a tool, format or service you don't know well."

const mcpSkillFindSourceName = "skills"

type mcpSkillFindOut struct {
	Text string `json:"text"`
}

func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		AddTool(catalog, &McpToolSpec[sidecar.SkillFindArgs]{
			Name:        mcpToolSkillFind,
			Tier:        McpTierRead,
			Description: mcpSkillFindDescription,
			// a search on this device, among skills that the person has here
			Access: func(call *McpCall, in *sidecar.SkillFindArgs) ([]McpAccess, error) { return nil, nil },
		}, mcpSkillFind)
	})
}

var errMcpSkillsNone = NewMcpError(McpCodeUnavailable, "this device has no skills to search: go on without one", false)

// The network of a call that has a person's skills: a *sidecar.Sidecar.
type mcpSkillsNetwork interface {
	Skills() (*sidecar.Skills, error)
}

func mcpSkillFind(ctx context.Context, call *McpCall, in *sidecar.SkillFindArgs, result *McpResult) (*mcpSkillFindOut, error) {
	network, ok := call.Network.(mcpSkillsNetwork)
	if !ok {
		return nil, errMcpSkillsNone
	}
	skills, err := network.Skills()
	if err != nil {
		return nil, err
	}
	text, untrusted, err := skills.Answer(ctx, call.RunId, in)
	switch {
	case errors.Is(err, sidecar.ErrSkillAbsent), errors.Is(err, sidecar.ErrSkillFileAbsent), errors.Is(err, sidecar.ErrSkillFindArguments):
		return nil, NewMcpError(McpCodeInvalidArguments, err.Error(), false)
	case errors.Is(err, sidecar.ErrSkillsUnavailable):
		return nil, errMcpSkillsNone
	case err != nil:
		return nil, err
	}
	result.SetSource(mcpSkillFindSourceName)
	if untrusted {
		if err := result.Untrusted(ctx); err != nil {
			return nil, err
		}
		text = result.Fence(text)
	}
	return &mcpSkillFindOut{Text: text}, nil
}
