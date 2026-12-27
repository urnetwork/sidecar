//go:build !sidecar_http && !ios_extension

// The programs of a takeout: Programs/<name>.agentx for each one in the person's own vault, the file that an export of it
// writes (program_export_sheet.go), with its history where that can be exported and without it else. The export's own scans
// take keys and passwords out of it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

type takeoutProgramsSection struct {
	sidecar *Sidecar
}

func (self *takeoutProgramsSection) partKind() TakeoutPartKind {
	return TakeoutPartPrograms
}

func (self *takeoutProgramsSection) walk(ctx context.Context, walk takeoutWalk) error {
	store, err := self.sidecar.ProgramStore()
	if errors.Is(err, ErrComputeComponentUnavailable) {
		return nil
	}
	if err != nil {
		return err
	}
	versions, err := store.List(ctx)
	if err != nil {
		if ctx.Err() != nil || takeoutAway(err) {
			return err
		}
		walk.unread(takeoutPartFolder(TakeoutPartPrograms), err)
		return nil
	}
	if len(versions) == 0 {
		return nil
	}
	export, err := self.sidecar.ProgramExport()
	if err != nil {
		walk.unread(takeoutPartFolder(TakeoutPartPrograms), err)
		return nil
	}
	if err := walk.visit(takeoutPartReadme(TakeoutPartPrograms)); err != nil {
		return err
	}
	versions = slices.Clone(versions)
	slices.SortFunc(versions, func(a *ProgramVersion, b *ProgramVersion) int {
		return slices.Compare(a.Program.Id[:], b.Program.Id[:])
	})
	for _, version := range versions {
		name := fmt.Sprintf("%s/%s %s.agentx", takeoutPartFolder(TakeoutPartPrograms), takeoutPlainName(promptLine(version.Program.Name)), takeoutShortId(version.Program.Id))
		if err := walk.visit(&takeoutItem{
			key: takeoutKey(TakeoutPartPrograms, fmt.Sprintf("%x", version.Program.Id[:])), name: newTakeoutNames().path(name), stamp: version.EntryId.String(),
			time: time.UnixMilli(version.PushTimeMillis), packed: true,
			write: func(ctx context.Context, out io.Writer) error {
				return takeoutProgramWrite(ctx, export, version.Program.Id, out)
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

// Exports a program as the person's own act, which the takeout is.
func takeoutProgramWrite(ctx context.Context, export *ProgramExport, programId Id, out io.Writer) error {
	review, err := export.Review(ctx, &ProgramExportArgs{ProgramId: programId, History: true}, true)
	if err != nil && ctx.Err() == nil && !takeoutAway(err) {
		review, err = export.Review(ctx, &ProgramExportArgs{ProgramId: programId}, true)
	}
	if err != nil {
		return err
	}
	_, err = export.Export(ctx, review.ReviewId, out, true)
	return err
}
