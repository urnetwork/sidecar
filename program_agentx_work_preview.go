//go:build !ios_extension && !sidecar_http

// Previews a program's declared starting plan from the same unsigned archive as its execution definition.

package sidecar

import (
	"context"
	"crypto/sha256"
	"io"
)

// An untrusted archive review: the checked definition, its declared starting plan if any, and the execution digest a
// standing approval of that definition would cover, when the definition can have one.
type agentxWorkPreview struct {
	archive         *agentxArchive
	declaredWork    *AgentWorkPlan
	executionSha256 *[sha256.Size]byte
}

// Reads an untrusted archive for an export or import review sheet (PROG-M13-08, PROG-M13-10) through the device's
// bounded staging, as readProgramAgentx does, and answers the declared plan with the digest that binds it. Nothing is
// written to the workspace, the vault or a review, and a preview is handed on only once the staging is removed.
func (self *Sidecar) previewProgramAgentx(ctx context.Context, input io.Reader) (*agentxWorkPreview, error) {
	var preview *agentxWorkPreview
	err := self.withProgramAgentxStaging(ctx, func(ctx context.Context, stage *agentxStaging, settings *ProgramSettings) error {
		var err error
		preview, err = stage.preview(ctx, input, settings)
		return err
	})
	if err != nil {
		return nil, err
	}
	return preview, nil
}

// Reads a private preview and disposes of all staged files before releasing it.
func (self *agentxStaging) preview(ctx context.Context, input io.Reader, settings *ProgramSettings) (preview *agentxWorkPreview, err error) {
	if err := self.begin(ctx); err != nil {
		return nil, err
	}
	defer func() {
		err = self.finish(err)
		if err != nil {
			preview = nil
		}
	}()
	return readAgentxStagedWorkPreview(input, settings, self)
}

// Reads an unsigned archive for review in memory.
func readAgentxWorkPreview(input io.Reader, settings *ProgramSettings) (*agentxWorkPreview, error) {
	return readAgentxStagedWorkPreview(input, settings, nil)
}

// Verifies the entire archive as import does before handing off its untrusted definition and declared plan. A legacy
// archive whose budget the execution manifest cannot represent previews without a digest; one with a declaration was
// refused by the reader.
func readAgentxStagedWorkPreview(input io.Reader, settings *ProgramSettings, stage *agentxStaging) (*agentxWorkPreview, error) {
	archive, err := readAgentxStagedArchive(input, settings, stage)
	if err != nil {
		return nil, err
	}
	return agentxWorkPreviewOf(archive), nil
}

// The declared plan of a verified archive, and its execution digest where the manifest can represent it.
func agentxWorkPreviewOf(archive *agentxArchive) *agentxWorkPreview {
	preview := &agentxWorkPreview{archive: archive, declaredWork: archive.definition.DeclaredWork}
	if execution, err := programManifestSha256WithWork(archive.definition, archive.work); err == nil {
		preview.executionSha256 = &execution
	}
	return preview
}
