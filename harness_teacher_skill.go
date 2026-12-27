//go:build !ios_extension && !sidecar_http

// The release checks each skill's source and the repeated word budget before a trial (§31.14.1).
// Its signed record contains the parsed name, the situation and the deferred body.
package sidecar

import (
	"errors"
	"strings"
	"unicode"
)

// A skill line names one situation. Its body is available only through the native skill reader.
type HarnessTeacherSkill struct {
	Name       string `json:"name"`
	WhenToRead string `json:"when_to_read"`
	Body       string `json:"body"`
}

// Whether the skill's line says when to read it: one line that holds more than the skill's own name, however the name is
// spaced, cased or quoted there.
func (self *HarnessTeacherSkill) NamesSituation() bool {
	if strings.ContainsAny(self.WhenToRead, "\r\n") {
		return false
	}
	name := harnessTeacherLetters(self.Name)
	return name != "" && strings.ReplaceAll(harnessTeacherLetters(self.WhenToRead), name, "") != ""
}

// The letters and digits of text alone, in lower case.
func harnessTeacherLetters(text string) string {
	return strings.Map(func(letter rune) rune {
		if unicode.IsLetter(letter) || unicode.IsDigit(letter) {
			return unicode.ToLower(letter)
		}
		return -1
	}, text)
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
		if !harnessTeacherSkillName.MatchString(skill.Name) || seen[skill.Name] || strings.TrimSpace(skill.Body) == "" || !skill.NamesSituation() {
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
