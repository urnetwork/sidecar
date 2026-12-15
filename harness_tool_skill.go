//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
)

// HarnessToolSkillRead names the native skill reader (DESIGN-COMPUTE §20.10).
const HarnessToolSkillRead = "skill_read"

const harnessSkillReadSchema = `{"type":"object","properties":{"name":{"type":"string","minLength":1}},"required":["name"],"additionalProperties":false}`

var errHarnessSkillReadArguments = errors.New("skill_read takes one nonempty string argument named name")

// HarnessSkillReadSpec enables skill_read when a host includes it in HarnessArgs.Tools under HarnessToolSkillRead.
func HarnessSkillReadSpec() *HarnessToolSpec {
	return &HarnessToolSpec{
		Name:     HarnessToolSkillRead,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil {
				return nil, ErrHarnessRunInvalid
			}
			tool := &harnessSkillReadTool{set: SkillSet(&SidecarSettings{
				Skill:   harness.skillSettings,
				Support: &SupportSettings{ServiceEnabled: harness.support != nil},
			})}
			if skill, ok := harness.skill.(*AgentsHarnessSkill); ok && skill != nil {
				tool.managesEnclaves = skill.managesEnclaves
			}
			return tool, nil
		},
	}
}

// A reader for the release skills selected when the Harness is created.
type harnessSkillReadTool struct {
	set             []*SidecarSkill
	managesEnclaves func() bool
}

// Name returns the tool's published name.
func (*harnessSkillReadTool) Name() string {
	return HarnessToolSkillRead
}

// Description tells the model which names it can ask the tool to read.
func (*harnessSkillReadTool) Description() string {
	return "Read a Sidecar integration skill by name from the release's embedded skill set."
}

// Schema declares the tool's single required name argument.
func (*harnessSkillReadTool) Schema() []byte {
	return []byte(harnessSkillReadSchema)
}

// Mode lets independent reads run in parallel.
func (*harnessSkillReadTool) Mode() string {
	return HarnessToolParallel
}

// Tier classifies the tool as a read.
func (*harnessSkillReadTool) Tier() string {
	return HarnessToolTierRead
}

// Execute returns the release's skill body scoped to the calling Harness profile.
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
	body, err := SkillRead(self.set, input.Name, skillProfile)
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: body, Trust: HarnessToolTrusted}, nil
}
