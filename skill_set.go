//go:build !ios_extension && !sidecar_http

package sidecar

import (
	_ "embed"
	"errors"
	"slices"
	"strings"
)

//go:embed skill/sidecar-git/SKILL.md
var skillGitText string

const SkillGitName = "sidecar-git"

//go:embed skill/sidecar-approvals/SKILL.md
var skillApprovalsText string

const SkillApprovalsName = "sidecar-approvals"

//go:embed skill/sidecar-network/SKILL.md
var skillNetworkText string

// The private network area's (DESIGN §17's bridge, DESIGN-COMPUTE §26's listeners) directory and exact reader name.
const SkillNetworkName = "sidecar-network"

//go:embed skill/sidecar-sharing/SKILL.md
var skillSharingText string

// The sockets and share links area's (DESIGN §9) directory and exact reader name.
const SkillSharingName = "sidecar-sharing"

//go:embed skill/sidecar-publish/SKILL.md
var skillPublishText string

// The TLS edge publishing area's (DESIGN §13, its sign-in of owner decisions 811 to 813) directory and exact reader
// name.
const SkillPublishName = "sidecar-publish"

//go:embed skill/sidecar-mail/SKILL.md
var skillMailText string

// The Mail area's directory and exact reader name.
const SkillMailName = "sidecar-mail"

//go:embed skill/sidecar-search/SKILL.md
var skillSearchText string

// The search area's (the indexes, web search and web fetch: DESIGN-COMPUTE §21, §22; DESIGN §16.10) directory and
// exact reader name.
const SkillSearchName = "sidecar-search"

//go:embed skill/sidecar-models/SKILL.md
var skillModelsText string

// The area skill for a person's models and attached sessions.
const SkillModelsName = "sidecar-models"

//go:embed skill/sidecar-calendar/SKILL.md
var skillCalendarText string

// The calendar area's (DESIGN-COMPUTE §23) directory and exact reader name.
const SkillCalendarName = "sidecar-calendar"

//go:embed skill/sidecar-programs/SKILL.md
var skillProgramsText string

// The programs' area (DESIGN-COMPUTE §29): its directory and the exact name a reader takes.
const SkillProgramsName = "sidecar-programs"

//go:embed skill/sidecar-connections/SKILL.md
var skillConnectionsText string

// The connected services' area (DESIGN-COMPUTE §25): its directory and the exact name a reader takes.
const SkillConnectionsName = "sidecar-connections"

//go:embed skill/sidecar-enclaves/SKILL.md
var skillEnclavesText string

// The enclaves' area (DESIGN-COMPUTE §11, owner decision 817): its directory and the exact name a reader takes.
const SkillEnclavesName = "sidecar-enclaves"

//go:embed skill/sidecar-go/SKILL.md
var skillGoText string

// The Go apps' area (DESIGN-COMPUTE §58): its directory and the exact name a reader takes.
const SkillGoName = "sidecar-go"

// The names QuotaLimits.Tier reports for Community, Pro and Team.
var skillQuotaTiers = []string{"free", "pro", "team"}

// An integration skill compiled into ur (DESIGN-COMPUTE §20.9).
type SidecarSkill struct {
	Name       string
	WhenToRead string
	source     string
	feature    func(*SidecarSettings) bool
}

// Skills with embedded text, in the order of §20.9's table. A function, so that a program which reads no skill, as ur.io's
// storage program, has neither their texts nor the Harness's tools, which one of them asks after.
func sidecarSkills() []SidecarSkill {
	return []SidecarSkill{
		{Name: SkillName, WhenToRead: "for agent identity, summaries, and threads", source: skillTextSource},
		{Name: SkillGitName, WhenToRead: "to back up code or fetch projects kept in sidecar", source: skillGitText},
		{Name: SkillApprovalsName, WhenToRead: "when something needs or awaits the person's yes", source: skillApprovalsText},
		{
			Name:       SkillNetworkName,
			WhenToRead: "to reach another machine's services, or learn why you can't",
			source:     skillNetworkText,
		},
		{
			Name:       SkillSharingName,
			WhenToRead: "to give people files or access, or take it back",
			source:     skillSharingText,
		},
		{
			Name:       SkillPublishName,
			WhenToRead: "to put a local page or app on the web",
			source:     skillPublishText,
		},
		{Name: SkillMailName, WhenToRead: "to check the person's mail or send a message", source: skillMailText},
		{Name: SkillSearchName, WhenToRead: "to find things beyond this folder, or on the web", source: skillSearchText},
		{Name: SkillModelsName, WhenToRead: "to hand work to another AI model", source: skillModelsText,
			feature: func(*SidecarSettings) bool { return skillRunToolsPresent(HarnessToolRegistered) }},
		{Name: SkillCalendarName, WhenToRead: "for listing and changing calendar events", source: skillCalendarText},
		{
			Name:       SkillProgramsName,
			WhenToRead: "for what agents did or do, and scheduled agent work",
			source:     skillProgramsText,
		},
		{
			Name:       SkillConnectionsName,
			WhenToRead: "to use or link the person's other online accounts",
			source:     skillConnectionsText,
		},
		{
			Name:       SupportSkillName,
			WhenToRead: "to tell URnetwork about a problem or read its answer",
			source:     supportSkillText,
			feature: func(settings *SidecarSettings) bool {
				return settings != nil && settings.Support != nil && settings.Support.ServiceEnabled
			},
		},
		{Name: SkillEnclavesName, WhenToRead: "to run something away from this computer", source: skillEnclavesText},
		{Name: SkillGoName, WhenToRead: "to write the person a small app in Go", source: skillGoText},
	}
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
	for _, skill := range sidecarSkills() {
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
	for _, skill := range sidecarSkills() {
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

// A skill whose front matter holds no description this reader takes.
var errSkillDescription = errors.New("the skill's front matter holds no description")

// The description its front matter gives, as YAML reads it, in the two forms the release's skills use: a plain value,
// its indented continuation lines folded in with single spaces, or a folded block (">-" or ">"), its indented lines
// joined the same way, a ">" block's trailing newline dropped. Anything else is errSkillDescription, which the set's
// test holds every skill clear of (TestSkillDescriptionsReadAsYaml).
func (self *SidecarSkill) Description() (string, error) {
	text, opens := strings.CutPrefix(self.source, "---\n")
	front, _, closes := strings.Cut(text, "\n---\n")
	if !opens || !closes {
		return "", errSkillDescription
	}
	lines := strings.Split(front, "\n")
	for i, line := range lines {
		value, found := strings.CutPrefix(line, "description:")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		parts := []string{}
		folded := value == ">-" || value == ">"
		if !folded {
			if value == "" || strings.ContainsAny(value[:1], "|>'\"[{&*!%@`#") {
				return "", errSkillDescription
			}
			parts = append(parts, value)
		}
		for _, next := range lines[i+1:] {
			if !strings.HasPrefix(next, " ") {
				break
			}
			parts = append(parts, strings.TrimSpace(next))
		}
		description := strings.Join(parts, " ")
		// a plain value ends at ": " or " #", which a folded block takes as text
		if description == "" || !folded && (strings.Contains(description, ": ") || strings.Contains(description, " #")) {
			return "", errSkillDescription
		}
		return description, nil
	}
	return "", errSkillDescription
}

// Reports whether the release builds the named Harness tool. Host settings control availability separately.
func HarnessToolRegistered(name string) bool {
	_, ok := harnessToolSpecs[name]
	return ok
}

// Keep the models instructions out of any build missing an attached
// operation. The MCP inventory controls check the same five names.
func skillRunToolsPresent(registered func(string) bool) bool {
	for _, name := range []string{"harness_models", "harness_run", "harness_run_wait", "harness_run_steer", "harness_run_stop"} {
		if !registered(name) {
			return false
		}
	}
	return true
}
