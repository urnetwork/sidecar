//go:build !ios_extension && !sidecar_http

package sidecar

import (
	_ "embed"
	"slices"
)

//go:embed skill/sidecar-git/SKILL.md
var skillGitText string

const SkillGitName = "sidecar-git"

// SidecarSkill describes an integration skill compiled into ur (DESIGN-COMPUTE §20.9).
type SidecarSkill struct {
	Name       string
	WhenToRead string
	source     string
	feature    func(*SidecarSettings) bool
}

// Skills with embedded text, in the order of §20.9's table.
var sidecarSkills = []SidecarSkill{
	{Name: SkillName, WhenToRead: "for agent identity, summaries, and threads", source: skillTextSource},
	{Name: SkillGitName, WhenToRead: "for repository discovery, Git access, and file-mode storage", source: skillGitText},
	{
		Name:       SupportSkillName,
		WhenToRead: "to report a problem to URnetwork support or read its replies",
		source:     supportSkillText,
		feature: func(settings *SidecarSettings) bool {
			return settings != nil && settings.Support != nil && settings.Support.ServiceEnabled
		},
	},
}

// SkillSet returns the release skills allowed by the device's network tiers and feature switches.
// A caller that has no device settings gets the release defaults.
func SkillSet(settings *SidecarSettings) []*SidecarSkill {
	var selection *SkillSettings
	if settings != nil {
		selection = settings.Skill
	}
	if selection == nil {
		selection = DefaultSkillSettings()
	}
	networkTiers := selection.NetworkTiers
	if len(networkTiers) == 0 {
		networkTiers = []string{"free"}
	}
	var skills []*SidecarSkill
	for _, skill := range sidecarSkills {
		if !slices.Contains(selection.Installed, skill.Name) || skill.feature != nil && !skill.feature(settings) {
			continue
		}
		allowed := selection.Tiers[skill.Name]
		if slices.ContainsFunc(networkTiers, func(tier string) bool { return slices.Contains(allowed, tier) }) {
			skills = append(skills, &skill)
		}
	}
	return skills
}

// Text renders the whole SKILL.md. Only the core varies with the profile and the available skills.
func (self *SidecarSkill) Text(profile SkillProfile, set []*SidecarSkill) (string, error) {
	if self.Name == SkillName {
		return SkillTextForSet(profile, set)
	}
	return self.source, nil
}

// HarnessToolRegistered reports whether the release builds a Harness tool, even if a host disables it.
func HarnessToolRegistered(name string) bool {
	_, ok := harnessToolSpecs[name]
	return ok
}
