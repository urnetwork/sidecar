//go:build !ios_extension && !sidecar_http

// The sidecar skill's text (DESIGN-COMPUTE §20.9, R-SKILL-1, R-CCTX-16; SKILL-M11-06): skill/sidecar/SKILL.md in the
// Agent Skills format, its front matter naming sidecar, as its directory does, and describing it, compiled in and
// versioned with ur. The Harness puts SkillText first in every agent's system prompt, before the person's and the
// project's instructions (HARN's to place), and ur install installs a rendering beside the MCP entry for each harness
// it sets up (mcp/harness_install_skill.go).
//
//	profiles  each section of the source follows a line <!-- sidecar:profiles <profile>... -->, naming the profiles
//	          whose rendering holds it, until the next such line; the front matter is in every one. A rendering is the
//	          front matter and its profile's sections, the marker lines dropped
//	local     the local Harness: the managing lines, never the being-managed ones
//	enclave   an enclave's Harness: the being-managed lines and the enclave's own, never the managing ones
//	managing  an enclave agent that a rule lets manage another enclave (Q-HARN-9, QD-1323): enclave's lines and the
//	          managing ones too
//	installed an external harness, which manages no Harness: neither the managing nor the being-managed lines
//	installed-enclave  a harness installed in an enclave: installed's, with the being-managed and enclave lines, since
//	          threads reach it, though it reads them only at its next turn
//	bound     the installed rendering uses the core's word cap. The other profiles use SkillSettings.TextWordCount
//	          until their remaining area lines move. SkillTextForSet includes the selected skill inventory
//	seal      SkillTextSha256 hashes a rendering's bytes, never the source's, so an install seals what it wrote
//
// Nothing here writes to the team directory (Q-SKILL-5, QD-1355): the text keeps summaries in the agents repo.
//
// On the compute legs. Package-level functions are safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
)

//go:embed skill/sidecar/SKILL.md
var skillTextSource string

// The skill's name, as its front matter and its directory give it.
const SkillName = "sidecar"

// Until the existing installation and Harness paths take a skill set, keep the front matter they already use.
const legacySkillFrontMatter = `---
name: sidecar
description: Who you are among your person's agents in URnetwork's sidecar, and how to work with them: your name and
  status, your work summaries, your inbox and the threads you are in, finding and messaging other agents, reviewing
  their work, and the rules for web search, mail and calendar, connected services and disclosures. Read it before
  any other instruction.
---`

var legacySkillBody = strings.NewReplacer(
	// The previous installer seals predate private inputs. Only a new
	// skill-set rendering advertises the enclave dialog.
	"- Never request secrets in chat. Use `ur bash` in an enclave with `--password-stdin < ⟦ask:password:Docker Hub⟧`.\n"+
		"  Only sidecar's private dialog accepts the value. Echoes are redacted.\n", "",
	"- managing harnesses: agent_launch with", "- managing harnesses: harness_list shows your member's enclaves, their Harnesses and agents; agent_launch with",
	"ask your person to connect it and say why", "ask with connection_request and say why",
)

// Which agents a rendering of the skill is for (§20.9).
type SkillProfile string

const (
	// The local Harness, on the person's device.
	SkillProfileLocal SkillProfile = "local"
	// An enclave's Harness.
	SkillProfileEnclave SkillProfile = "enclave"
	// An enclave agent a rule lets manage another enclave.
	SkillProfileManaging SkillProfile = "managing"
	// An external harness ur install sets up.
	SkillProfileInstalled SkillProfile = "installed"
	// An external harness installed in an enclave.
	SkillProfileInstalledEnclave SkillProfile = "installed-enclave"
)

// Every profile, in the order the design lists them.
func SkillProfiles() []SkillProfile {
	return []SkillProfile{SkillProfileLocal, SkillProfileEnclave, SkillProfileManaging, SkillProfileInstalled, SkillProfileInstalledEnclave}
}

// A profile no rendering is made for.
var ErrSkillProfileUnknown = errors.New("not a profile of the sidecar skill")

// The line that opens a section and names its profiles.
const (
	skillProfileMarkerPrefix = "<!-- sidecar:profiles "
	skillProfileMarkerSuffix = " -->"
)

// The source cut into its front matter and its sections, each with its profiles.
type skillTextSection struct {
	profiles []SkillProfile
	lines    []string
}

// The source's front matter's lines and its sections, an error for a source that holds no front matter or a marker
// naming no profile: a build error, which SkillText's test holds against.
func skillTextParts(source string) ([]string, []*skillTextSection, error) {
	lines := strings.Split(strings.TrimSuffix(source, "\n"), "\n")
	if len(lines) == 0 || lines[0] != "---" {
		return nil, nil, errors.New("the skill's source opens with no front matter")
	}
	end := slices.Index(lines[1:], "---")
	if end < 0 {
		return nil, nil, errors.New("the skill's front matter does not close")
	}
	front := lines[:end+2]
	sections := []*skillTextSection{}
	for _, line := range lines[end+2:] {
		if names, found := strings.CutPrefix(line, skillProfileMarkerPrefix); found {
			names, closed := strings.CutSuffix(names, skillProfileMarkerSuffix)
			section := &skillTextSection{}
			for _, name := range strings.Fields(names) {
				if !slices.Contains(SkillProfiles(), SkillProfile(name)) {
					return nil, nil, fmt.Errorf("a section names profile %q", name)
				}
				section.profiles = append(section.profiles, SkillProfile(name))
			}
			if !closed || len(section.profiles) == 0 {
				return nil, nil, errors.New("a section marker names no profile")
			}
			sections = append(sections, section)
			continue
		}
		if len(sections) == 0 {
			return nil, nil, errors.New("text before the first section's marker")
		}
		sections[len(sections)-1].lines = append(sections[len(sections)-1].lines, line)
	}
	return front, sections, nil
}

// Renders the legacy core text for existing Harness and installer callers.
func SkillText(profile SkillProfile) (string, error) {
	text, err := renderCoreSkillText(profile, nil, legacySkillFrontMatter)
	return legacySkillBody.Replace(text), err
}

// Renders the core sections for the profile and lists the selected area skills from the release's table.
func SkillTextForSet(profile SkillProfile, set []*SidecarSkill) (string, error) {
	return renderCoreSkillText(profile, set, "")
}

// Renders the profile and lists selected area skills in release order. The caller may supply legacy front matter.
func renderCoreSkillText(profile SkillProfile, set []*SidecarSkill, frontMatterOverride string) (string, error) {
	if !slices.Contains(SkillProfiles(), profile) {
		return "", fmt.Errorf("%w: %q", ErrSkillProfileUnknown, profile)
	}
	front, sections, err := skillTextParts(skillTextSource)
	if err != nil {
		return "", err
	}
	lines := slices.Clone(front)
	if frontMatterOverride != "" {
		lines = []string{frontMatterOverride}
	}
	for _, section := range sections {
		if slices.Contains(section.profiles, profile) {
			lines = append(lines, section.lines...)
		}
	}
	for _, skill := range sidecarSkills {
		if skill.Name == SkillName || !slices.ContainsFunc(set, func(entry *SidecarSkill) bool {
			return entry != nil && entry.Name == skill.Name
		}) {
			continue
		}
		lines = append(lines, fmt.Sprintf("- Read `%s` %s.", skill.Name, skill.WhenToRead))
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// The rendering a Harness of profile gives its agents (§20.9; SKILL-M14-01): the local Harness's, with the managing
// lines and never the being-managed ones, or an enclave's, with the being-managed lines and, where a rule lets that
// enclave manage another (Q-HARN-9, QD-1323), the managing lines too. ErrSkillProfileUnknown for a profile that is
// neither.
func SkillProfileForHarness(profile HarnessProfile, managesEnclaves bool) (SkillProfile, error) {
	switch profile {
	case HarnessProfileLocal:
		return SkillProfileLocal, nil
	case HarnessProfileEnclave:
		if managesEnclaves {
			return SkillProfileManaging, nil
		}
		return SkillProfileEnclave, nil
	}
	return "", fmt.Errorf("%w: %q", ErrSkillProfileUnknown, profile)
}

// SHA-256 of profile's rendering's bytes: what an install seals (§20.9).
func SkillTextSha256(profile SkillProfile) ([sha256.Size]byte, error) {
	text, err := SkillText(profile)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256([]byte(text)), nil
}

// The words a rendering holds, as its bound counts them: runs of non-space bytes.
func skillTextWordCount(text string) int {
	return len(strings.Fields(text))
}
