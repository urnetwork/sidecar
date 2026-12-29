//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

// The standing instructions an enclave's agents start with.

import (
	"context"
	"errors"
	"testing"
)

// An agents' enclave has no member store of its own. What its agents start with is its sponsor's config, as the daemon
// that serves them reads it, and nothing where none serves.
func TestHarnessInstructionsOfAnEnclavesSponsor(t *testing.T) {
	const file = `{"version":1,"instructions":"Be brief.","agent_mentors":{"login-fixer":{"model":"big"}}}`
	owner := &Sidecar{settings: DefaultSidecarSettings()}
	role := &enclaveHarnessRole{}
	owner.settings.Harness.container = role
	if _, err := owner.HarnessInstructions(t.Context()); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("an enclave no daemon serves gives instructions: %v", err)
	}
	object, err := parseHarnessConfig([]byte(file), DefaultModelsKeySettings())
	if err != nil {
		t.Fatal(err)
	}
	read := &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceFile, data: []byte(file), object: object}
	role.active = &enclaveHarnessService{ctx: t.Context(), read: func(context.Context) (*MemberHarnessConfigRead, error) { return read, nil }}
	instructions, err := owner.HarnessInstructions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if instructions.Text != "Be brief." || instructions.Deadline == nil || instructions.mentors == nil || instructions.mentors.agents["login-fixer"].Model != "big" {
		t.Fatalf("an agent there starts with %+v and the mentors %+v", instructions, instructions.mentors)
	}
	read = &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}
	if instructions, err = owner.HarnessInstructions(t.Context()); err != nil || instructions.Text != "" || instructions.mentors != nil {
		t.Fatalf("a sponsor with no config gives %+v, %v", instructions, err)
	}
}
