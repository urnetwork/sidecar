//go:build !ios_extension && !sidecar_http

// The support skill's text (DESIGN-COMPUTE §28.4): skill/sidecar-support/SKILL.md in the Agent Skills format, its
// front matter naming sidecar-support, as its directory does. It is compiled in beside the sidecar skill, the Harness
// lists it after the sidecar skill in every agent's system prompt, and ur install installs it beside the sidecar skill
// for each harness it sets up. While the release's switch is off, no Harness carries it and no install writes it
// (§28.21): SupportSkillText answers it, and its consumers check SupportSettings.ServiceEnabled first.

package sidecar

import (
	_ "embed"
	"strings"
)

//go:embed skill/sidecar-support/SKILL.md
var supportSkillText string

// The skill's name, as its front matter and its directory give it.
const SupportSkillName = "sidecar-support"

// The front matter existing Harness and installer callers used for support before the integration skill set.
const legacySupportSkillFrontMatter = `---
name: sidecar-support
description: Talk with URnetwork's support team for your person: report a problem with sidecar, ur, the Harness
  or the apps, ask a question, follow up, and read support's replies. Use it when something of URnetwork's fails
  or behaves unexpectedly and you cannot fix it, or when your person asks you to contact support.
---`

// The selected Support skill's final section follows the original legacy body.
const supportSkillSendSection = "\n## Send a message\n"

// Renders the legacy support text for existing Harness and installer callers.
func SupportSkillText() string {
	_, body, _ := strings.Cut(supportSkillText, "\n---\n")
	legacyBody, _, _ := strings.Cut(body, supportSkillSendSection)
	return legacySupportSkillFrontMatter + "\n" + legacyBody
}
