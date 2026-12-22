//go:build !ios_extension && !sidecar_http && !js

// Guard the native launch path for a template reserved for the vault.
package sidecar

import (
	"errors"
	"testing"
)

// The full native Harness must have no registered skill, agent or model
// call after an attempted ordinary launch of the installed template.
func TestProgramTemplateVaultNoAgent(t *testing.T) {
	version, _ := testTemplateHealthVersion(t)
	world := newTestProgramRunWorld(t, version.Program, nil)
	_, err := world.run.Start(t.Context(), &ProgramRunArgs{Program: version.Program.Id, Confirmed: true})
	if !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatal(err)
	}
	world.nothingStarted(t, "template")
}
