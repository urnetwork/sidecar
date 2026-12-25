//go:build !ios_extension && !sidecar_http

// The release checks each skill's source and the repeated word budget before a trial (§31.14.1).
// Its signed record contains the parsed name, the situation and the deferred body.
package sidecar

import (
	"errors"
	"strings"
)

// A skill line names one situation. Its body is available only through the native skill reader.
type HarnessTeacherSkill struct {
	Name       string `json:"name"`
	WhenToRead string `json:"when_to_read"`
	Body       string `json:"body"`
}

// Names must be single path components that the command grammar can address without quoting.
var harnessTeacherSkillName = &lazyRegexp{expression: `^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`}

// Reserve all integration names, including every skill hidden by the current tier. They come from the word counts, which
// name every skill (TestSkillSetIsTheDesigns): sidecarSkills would link the skills' texts into each program with settings.
func (self *HarnessTeacherContent) validateSkills() error {
	seen := map[string]bool{}
	for name := range DefaultSkillSettings().WordCounts {
		seen[name] = true
	}
	for _, skill := range self.Skills {
		line := strings.TrimSpace(skill.WhenToRead)
		if !harnessTeacherSkillName.MatchString(skill.Name) || seen[skill.Name] || strings.TrimSpace(skill.Body) == "" || strings.ContainsAny(skill.WhenToRead, "\r\n") || strings.Trim(strings.ReplaceAll(strings.ToLower(line), strings.ToLower(skill.Name), ""), " -:.,\t`") == "" {
			return errors.New("a teacher skill needs a unique name, a one-line situation and a body")
		}
		seen[skill.Name] = true
	}
	return nil
}

// Only the names and situations are visible before the model asks for a skill.
func (self *HarnessTeacherContent) prompt() string {
	var text strings.Builder
	text.WriteString(self.Workflow)
	for _, example := range self.Examples {
		text.WriteString("\nWorked example\n" + example)
	}
	for _, skill := range self.Skills {
		text.WriteString("\nSkill " + skill.Name + " — " + skill.WhenToRead)
	}
	return text.String()
}

// Give the handler a comparable snapshot. A provider change cannot slip in a body under a line
// that described another pack, or make a strong-only pack available at weak strength.
func (self *harnessAgent) taughtPack(selection *InferCatalogResolution) HarnessTeacherPack {
	if self.controls.TeacherPack.enabled(!self.weakHarness()) && self.taught == selection.Entry.Amplifiers.TeacherPack {
		if content := self.taught.content(); content != nil && content.Effort == selection.Effort {
			return self.taught
		}
	}
	return HarnessTeacherPack{}
}

// Carry the admitted snapshot through early reads and delayed workers.
// Neither may consult a previous turn's verdict or a later turn's selection.
type harnessTeacherPackKey struct{}

// Consult only the signed, immutable content. Unknown names stay with the release reader.
func (self HarnessTeacherPack) skill(name string) (string, bool) {
	if content := self.content(); content != nil {
		for _, skill := range content.Skills {
			if skill.Name == name {
				return skill.Body, true
			}
		}
	}
	return "", false
}
