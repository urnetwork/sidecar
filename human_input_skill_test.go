//go:build !ios_extension && !sidecar_http

// Every current rendering shows an enclave stand-in. Legacy installer
// receipts still verify the previous bytes.
package sidecar

import (
	"strings"
	"testing"
)

// Verify that every current profile shows the private channel.
func TestHumanInputSkill(t *testing.T) {
	set := SkillSet(nil)
	for _, profile := range SkillProfiles() {
		body, err := SkillTextForSet(profile, set)
		if err != nil || !strings.Contains(body, "Never request secrets in chat") ||
			!strings.Contains(body, "--password-stdin < ⟦ask:password:Docker Hub⟧") {
			t.Fatalf("missing private input guidance for %s", profile)
		}
	}
}
