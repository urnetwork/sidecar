//go:build !ios_extension && !sidecar_http

// The support skill's text (DESIGN-COMPUTE §28.4): skill/sidecar-support/SKILL.md in the Agent Skills format, its
// front matter naming sidecar-support, as its directory does. It is compiled in beside the sidecar skill, the Harness
// lists it after the sidecar skill in every agent's system prompt, and ur install installs it beside the sidecar skill
// for each harness it sets up. Until G-SUP-service passes, no Harness carries it and no install writes it (§28.21):
// SupportSkillText answers it, and its consumers check SupportSettings.ServiceEnabled first.

package sidecar

import (
	_ "embed"
	"strings"
)

//go:embed skill/sidecar-support/SKILL.md
var supportSkillText string

// The skill's name, as its front matter and its directory give it.
const SupportSkillName = "sidecar-support"

// The skill's SKILL.md, whole.
func SupportSkillText() string {
	return supportSkillText
}

// The skill's word count, which §28.4 bounds at 600: what its test holds.
func supportSkillWordCount() int {
	return len(strings.Fields(supportSkillText))
}
