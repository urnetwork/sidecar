//go:build !ios_extension && !sidecar_http

// skill_read in the Harness (DESIGN-COMPUTE §20.9's "The Harness", §20.10; HARNESS-818 T24; QD-1869): the body of one
// skill of the Harness's set, R, parallel and trusted, for both profiles. Every Harness has it: it registers here, and
// the small set names it (HarnessSettings.SmallToolNames), so a lean agent and one past its budget have it too.
//
//	set      SkillSet over the Harness's SkillSettings and its support switch (HarnessArgs.Support), taken when the
//	         Harness is built, so a set that changes later reaches the next Harness's agents
//	list     an agent whose tools hold skill_read gets the set's skills other than the core, each by name and
//	         description, in one system section after the core's (harnessSkillReadSection), which the tool budget
//	         counts once, as any tool's skill; sidecar-support's body is read through it like every area's
//	profile  the core reads as the calling agent's Harness profile renders it (SkillProfileForHarness), and for ur skills
//	         read in a shell as ur install writes it: whoever reads it there runs in another harness
//	argument only a name, so nothing outside the release's text can be read through it

package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
)

// HarnessToolSkillRead names the native skill reader (DESIGN-COMPUTE §20.10).
const HarnessToolSkillRead = "skill_read"

const harnessSkillReadSchema = `{"type":"object","properties":{"name":{"type":"string","minLength":1}},"required":["name"],"additionalProperties":false}`

var errHarnessSkillReadArguments = errors.New("skill_read takes one nonempty string argument named name")

// The system section that lists the set's skills after the core's. Its name sorts before the person's instructions'
// (harnessPersonInstructionsSection), so the list follows the core directly (session_render_harness.go).
const harnessSkillReadSection = "integration_skills"

// The list section's opening line.
const harnessSkillReadSectionLead = "Integration skills: each covers one area of sidecar. Before you work in an area, " +
	"read its skill with skill_read by its name."

// Registers the reader for every Harness (QD-1869). A host that passes HarnessArgs.Tools names its own map, which
// HarnessSkillReadSpec joins.
func init() {
	RegisterHarnessTool(HarnessSkillReadSpec())
}

// The native skill reader's registration, which init registers and a host's own HarnessArgs.Tools may name.
func HarnessSkillReadSpec() *HarnessToolSpec {
	return &HarnessToolSpec{
		Name:     HarnessToolSkillRead,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil {
				return nil, ErrHarnessRunInvalid
			}
			set := SkillSet(&SidecarSettings{
				Skill:   harness.skillSettings,
				Support: &SupportSettings{ServiceEnabled: harness.support != nil},
			})
			section, err := harnessSkillReadSkill(set)
			if err != nil {
				return nil, err
			}
			tool := &harnessSkillReadTool{set: set, section: section}
			if skill, ok := harness.skill.(*AgentsHarnessSkill); ok && skill != nil {
				tool.managesEnclaves = skill.managesEnclaves
			}
			return tool, nil
		},
	}
}

// The section listing set's skills other than the core, each by its name and description in the release's order; nil
// where the set holds no other skill. A description that does not read is an error, so the tool is left out rather
// than list a skill it cannot describe.
func harnessSkillReadSkill(set []*SidecarSkill) (*HarnessToolSkill, error) {
	lines := []string{harnessSkillReadSectionLead}
	for _, skill := range set {
		if skill == nil || skill.Name == SkillName {
			continue
		}
		description, err := skill.Description()
		if err != nil {
			return nil, fmt.Errorf("the %s skill: %w", skill.Name, err)
		}
		lines = append(lines, fmt.Sprintf("- %s: %s", skill.Name, description))
	}
	if len(lines) == 1 {
		return nil, nil
	}
	return &HarnessToolSkill{Name: harnessSkillReadSection, Text: strings.Join(lines, "\n")}, nil
}

// A reader for the release skills selected when the Harness is created.
type harnessSkillReadTool struct {
	set []*SidecarSkill
	// the list of set's skills the tool comes with, nil for none (harnessSkillReadSkill)
	section         *HarnessToolSkill
	managesEnclaves func() bool
}

var _ harnessToolSkillSource = (*harnessSkillReadTool)(nil)

// The list section this Harness's set gives the reader.
func (self *harnessSkillReadTool) toolSkill() *HarnessToolSkill {
	return self.section
}

// The tool's published name.
func (*harnessSkillReadTool) Name() string {
	return HarnessToolSkillRead
}

// Tells the model how to ask for an embedded skill by name.
func (*harnessSkillReadTool) Description() string {
	return "Read a Sidecar integration skill by name from the release's embedded skill set."
}

// The schema for the tool's single required name argument.
func (*harnessSkillReadTool) Schema() []byte {
	return []byte(harnessSkillReadSchema)
}

// Allows independent reads to run in parallel.
func (*harnessSkillReadTool) Mode() string {
	return HarnessToolParallel
}

// The read tier for this tool.
func (*harnessSkillReadTool) Tier() string {
	return HarnessToolTierRead
}

// Returns the selected release body for the calling Harness profile.
func (self *harnessSkillReadTool) Execute(ctx context.Context, _ string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, ErrHarnessRunInvalid
	}
	var input struct {
		Name string `json:"name"`
	}
	if err := jsonv2.Unmarshal(args, &input, jsonv2.RejectUnknownMembers(true)); err != nil || input.Name == "" {
		return nil, errHarnessSkillReadArguments
	}
	profile := call.Profile()
	managesEnclaves := profile == HarnessProfileEnclave && self.managesEnclaves != nil && self.managesEnclaves()
	skillProfile, err := SkillProfileForHarness(profile, managesEnclaves)
	if err != nil {
		return nil, err
	}
	if call.Run().terminalCommand() {
		skillProfile = SkillProfileInstalled
	}
	if body, ok := call.taught.skill(input.Name); ok {
		return &HarnessToolResult{Text: body, Trust: HarnessToolTrusted}, nil
	}
	body, err := SkillRead(self.set, input.Name, skillProfile)
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: body, Trust: HarnessToolTrusted}, nil
}
