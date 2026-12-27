//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrSkillReadUnknown means the name is absent from the selected release skills.
var ErrSkillReadUnknown = errors.New("unknown skill")

// Returns the rendered body for an exact name in the selected release skill set.
func SkillRead(set []*SidecarSkill, name string, profile SkillProfile) (string, error) {
	if !slices.Contains(SkillProfiles(), profile) {
		return "", fmt.Errorf("%w: %q", ErrSkillProfileUnknown, profile)
	}
	var selected *SidecarSkill
	var available []*SidecarSkill
	skills := sidecarSkills()
	for i := range skills {
		skill := &skills[i]
		if !slices.ContainsFunc(set, func(entry *SidecarSkill) bool {
			return entry != nil && entry.Name == skill.Name && entry.source == skill.source
		}) {
			continue
		}
		available = append(available, skill)
		if skill.Name == name {
			selected = skill
		}
	}
	if selected == nil {
		if len(available) == 0 {
			return "", fmt.Errorf("%w (no skills are available)", ErrSkillReadUnknown)
		}
		names := make([]string, len(available))
		for i, skill := range available {
			names[i] = skill.Name
		}
		return "", fmt.Errorf("%w (available skills: %s)", ErrSkillReadUnknown, strings.Join(names, ", "))
	}
	text, err := selected.Text(profile, available)
	if err != nil {
		return "", err
	}
	text, opens := strings.CutPrefix(text, "---\n")
	_, body, closes := strings.Cut(text, "\n---\n")
	if !opens || !closes {
		return "", fmt.Errorf("invalid front matter in skill %q", selected.Name)
	}
	return body, nil
}
