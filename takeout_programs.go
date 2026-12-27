//go:build !sidecar_http && !ios_extension

// The programs of a takeout: Programs/<name>.agentx for each one in the person's own vault, the file that an export of it
// writes (program_export_sheet.go), with its history where that can be exported and without it else. The export's own scans
// take keys and passwords out of it. index.csv says what was taken out of each, and why a history isn't there.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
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
		return takeoutNoComponent(walk, TakeoutPartPrograms, err)
	}
	if err != nil {
		return err
	}
	versions, err := store.List(ctx)
	if err != nil {
		return err
	}
	if len(versions) == 0 {
		return nil
	}
	export, err := self.sidecar.ProgramExport()
	if err != nil {
		return takeoutNoComponent(walk, TakeoutPartPrograms, err)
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
		note := ""
		if err := walk.visit(&takeoutItem{
			key: takeoutKey(TakeoutPartPrograms, fmt.Sprintf("%x", version.Program.Id[:])), name: newTakeoutNames().path(name), stamp: version.EntryId.String(),
			time: time.UnixMilli(version.PushTimeMillis), packed: true,
			write: func(ctx context.Context, out io.Writer) (err error) {
				note, err = takeoutProgramWrite(ctx, export, version.Program.Id, out)
				return err
			},
			note: func() string { return note },
		}); err != nil {
			return err
		}
	}
	return nil
}

// Exports a program as the person's own act, which the takeout is, and says what isn't in the file.
func takeoutProgramWrite(ctx context.Context, export *ProgramExport, programId Id, out io.Writer) (note string, err error) {
	review, err := export.Review(ctx, &ProgramExportArgs{ProgramId: programId, History: true}, true)
	withoutHistory := error(nil)
	if err != nil && ctx.Err() == nil && !takeoutAway(err) {
		withoutHistory = err
		review, err = export.Review(ctx, &ProgramExportArgs{ProgramId: programId}, true)
	}
	if err != nil {
		return "", err
	}
	if _, err = export.Export(ctx, review.ReviewId, out, true); err != nil {
		return "", err
	}
	return takeoutProgramNote(review, withoutHistory), nil
}

// What a file of a program lacks, "" for nothing: counts by rule, and never what was taken out.
func takeoutProgramNote(review *ProgramExportReview, withoutHistory error) string {
	notes := []string{}
	if 0 < len(review.Removed) {
		rules := []string{}
		for _, removed := range review.Removed {
			rules = append(rules, fmt.Sprintf("%s: %d", removed.Rule, removed.Count))
		}
		notes = append(notes, fmt.Sprintf("%d keys, passwords or personal details were taken out (%s)", review.RemovedCount, strings.Join(rules, ", ")))
	}
	if withoutHistory != nil {
		notes = append(notes, "its history isn't in it: "+promptLine(withoutHistory.Error()))
	}
	return strings.Join(notes, "; ")
}
