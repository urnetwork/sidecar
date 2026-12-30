//go:build !ios_extension && !sidecar_http

package sidecar

import (
	_ "embed"
	"strings"
)

// The short text on ur that is in every session from its start (DESIGN-COMPUTE §60.7a, CO-224): what a model trained on
// bash would type for each kind of work, and what to use here. A skill has to be opened, and often isn't. An attached
// harness gets it from its session-start hook (mcp's hook_threads.go).
//
//go:embed skill_standing.md
var skillStandingText string

// Without the line feed at its end.
func SkillStandingText() string {
	return strings.TrimSpace(skillStandingText)
}

// The same for our Harness's agents on a model that runs on this device (harness_local_text.go), which know ur by ur_bash
// and a few tools, and by a smaller window. It is written by what the shipped models do with it (bench/session).
//
//go:embed skill_standing_local.md
var skillStandingLocalText string

// Without the line feed at its end.
func SkillStandingLocalText() string {
	return strings.TrimSpace(skillStandingLocalText)
}
