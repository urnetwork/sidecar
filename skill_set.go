//go:build !ios_extension && !sidecar_http

package sidecar

import (
	_ "embed"
	"slices"
)

//go:embed skill/sidecar-git/SKILL.md
var skillGitText string

const SkillGitName = "sidecar-git"

//go:embed skill/sidecar-programs/SKILL.md
var skillProgramsText string

// The programs' area (DESIGN-COMPUTE §29): its directory and the exact name a reader takes.
const SkillProgramsName = "sidecar-programs"

// The names QuotaLimits.Tier reports for Community, Pro and Team.
var skillQuotaTiers = []string{"free", "pro", "team"}

// An integration skill compiled into ur (DESIGN-COMPUTE §20.9).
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
		Name:       SkillProgramsName,
		WhenToRead: "for the program list and pages, and the actions that are the person's",
		source:     skillProgramsText,
	},
	{
		Name:       SupportSkillName,
		WhenToRead: "to report a problem to URnetwork support or read its replies",
		source:     supportSkillText,
		feature: func(settings *SidecarSettings) bool {
			return settings != nil && settings.Support != nil && settings.Support.ServiceEnabled
		},
	},
}

// Selects release skills according to the device's network tiers and feature switches.
// With no known network tiers, a skill must be allowed on every tier.
func SkillSet(settings *SidecarSettings) []*SidecarSkill {
	var selection *SkillSettings
	if settings != nil {
		selection = settings.Skill
	}
	if selection == nil {
		selection = DefaultSkillSettings()
	}
	installed := selection.Installed
	tiers := selection.Tiers
	if installed == nil || tiers == nil {
		defaults := DefaultSkillSettings()
		if installed == nil {
			installed = defaults.Installed
		}
		if tiers == nil {
			tiers = defaults.Tiers
		}
	}
	var skills []*SidecarSkill
	for _, skill := range sidecarSkills {
		if !slices.Contains(installed, skill.Name) || skill.feature != nil && !skill.feature(settings) {
			continue
		}
		if skillAllowedByTiers(selection.NetworkTiers, tiers[skill.Name]) {
			skills = append(skills, &skill)
		}
	}
	return skills
}

// The release's skills with these names, in the release's order, as an install recorded them; a name the release does
// not hold selects nothing. Tiers and switches are not applied: the names say what was installed.
func SkillsNamed(names []string) []*SidecarSkill {
	var skills []*SidecarSkill
	for _, skill := range sidecarSkills {
		if slices.Contains(names, skill.Name) {
			skills = append(skills, &skill)
		}
	}
	return skills
}

// Reports whether any known network tier allows the skill, or every tier when the device knows none.
func skillAllowedByTiers(networks, allowed []string) bool {
	if len(networks) != 0 {
		return slices.ContainsFunc(networks, func(tier string) bool {
			return slices.Contains(skillQuotaTiers, tier) && slices.Contains(allowed, tier)
		})
	}
	for _, tier := range skillQuotaTiers {
		if !slices.Contains(allowed, tier) {
			return false
		}
	}
	return true
}

// Renders the whole SKILL.md. The core selects profile sections and lists the available skills.
func (self *SidecarSkill) Text(profile SkillProfile, set []*SidecarSkill) (string, error) {
	if self.Name == SkillName {
		return SkillTextForSet(profile, set)
	}
	return self.source, nil
}

// Reports whether the release builds the named Harness tool. Host settings control availability separately.
func HarnessToolRegistered(name string) bool {
	_, ok := harnessToolSpecs[name]
	return ok
}
