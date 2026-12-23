//go:build !ios_extension && !sidecar_http && !js

// How an import's room gets its harness driven (DESIGN-COMPUTE §43.11): by the enclave's own Harness, as an agent whose
// loop is the pack's Claude Code or Codex (harness_driven.go).
package sidecar

import (
	"context"
)

// The Harness is looked up at each start, as the room is hosted before the agents' container and its Harness run.
type harnessImportDriver struct {
	harness func() (*Harness, error)
}

// The driver for the import's room this enclave hosts, on its own Harness.
func (self *Sidecar) ProgramImportDriver() ProgramImportDriver {
	return &harnessImportDriver{harness: self.Harness}
}

// See ProgramImportDriver.
func (self *harnessImportDriver) StartImport(ctx context.Context, start *ProgramImportDriverStart) (ProgramImportDriven, error) {
	if start == nil {
		return nil, ErrHarnessDrivenStart
	}
	harness, err := self.harness()
	if err != nil {
		return nil, err
	}
	driven, err := harness.StartDriven(ctx, &HarnessDrivenStart{
		Name: start.Name, Harness: start.Harness, Model: start.Model, Container: start.Container, User: start.User, Home: start.Home,
		Workspace: start.Workspace, Environment: start.Environment, Check: start.Check,
	})
	if err != nil {
		// never a nil *HarnessDriven in the interface, which would read as a started import
		return nil, err
	}
	return driven, nil
}
