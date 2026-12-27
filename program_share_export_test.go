//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"io"
	"time"
)

// Writes program's unsigned format-1 archive as a share's frozen file is written, through an archive staging held in
// memory, for the share tests outside the package: the same bytes at every call.
func ProgramShareArchiveForTest(ctx context.Context, program *Program, created time.Time, output io.Writer) error {
	stage, err := newAgentxStaging(nil, DefaultProgramSettings())
	if err != nil {
		return err
	}
	err = stage.write(ctx, output, program, created, nil, DefaultProgramSettings())
	if closeErr := stage.Close(); err == nil {
		err = closeErr
	}
	return err
}

// When the program that version belongs to was made, as the manifest of its export says.
func ProgramExportCreatedForTest(ctx context.Context, store *ProgramStore, vaultId Id, version *ProgramVersion) (time.Time, error) {
	return programExportCreated(ctx, store, vaultId, version)
}
