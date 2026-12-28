//go:build !sidecar_http && !ios_extension

// The programs of a takeout: Programs/<name>.agentx for each one in the person's own vault, the file that an export of it
// writes (program_export_sheet.go), with its history where that can be exported and without it else. The export's own scans
// take keys and passwords out of it. index.csv says what was taken out of each, and why a history isn't there.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// The programs' part of a takeout.
type takeoutProgramsSection struct {
	sidecar *Sidecar
}

// Says that this section is the programs.
func (self *takeoutProgramsSection) partKind() TakeoutPartKind {
	return TakeoutPartPrograms
}

// Visits each program of the person's own vault as an export file, with its history where that can be exported.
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
	erased, err := self.erased(ctx)
	if err != nil {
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
			key: takeoutKey(TakeoutPartPrograms, fmt.Sprintf("%x", version.Program.Id[:])), name: newTakeoutNames().path(name), stamp: version.EntryId.String(), erased: erased(version.Program.Id),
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

// Whether the sessions that a program's history is made of (program_history_read.go) have lost text, as a text that changes
// with it: the file has that text. The first session is in it for a log that was cut before. A session that comes changes
// nothing, or a program at work would be copied for ever.
func (self *takeoutProgramsSection) erased(ctx context.Context) (func(programId Id) string, error) {
	// what can't tell its sessions can't export them either
	none := func(Id) string { return "" }
	storage, err := self.sidecar.SessionStorage()
	if err != nil {
		if takeoutAway(err) {
			return nil, err
		}
		return none, nil
	}
	cards, err := self.sidecar.programListAgents(ctx)
	if err != nil {
		if ctx.Err() != nil || takeoutAway(err) {
			return nil, err
		}
		return none, nil
	}
	sizes, err := storage.Sizes(ctx, &SessionSizesFilter{})
	if err != nil {
		return nil, err
	}
	return func(programId Id) string { return takeoutProgramErased(programId, cards, sizes.Runs) }, nil
}

// What of a program's history was erased or dropped, as one mark that changes when more of it goes.
func takeoutProgramErased(programId Id, cards []*ProgramListAgent, runs []*SessionRunSize) string {
	var first *SessionRunSize
	lost := []string{}
	for _, run := range runs {
		if run.AgentId == nil || !slices.ContainsFunc(cards, func(card *ProgramListAgent) bool { return card.Program == programId && card.AgentId == *run.AgentId }) {
			continue
		}
		if first == nil || cmp.Or(cmp.Compare(run.FirstMillis, first.FirstMillis), run.RunId.Cmp(first.RunId)) < 0 {
			first = run
		}
		if 0 < run.ErasedCount || 0 < run.DroppedCount {
			// a history can have what is left of a session that lost a part, so each further loss counts
			lost = append(lost, fmt.Sprintf("%s:%d:%d", run.RunId, run.ErasedCount, run.DroppedCount))
		}
	}
	if first == nil {
		return ""
	}
	slices.Sort(lost)
	return strings.Join(append([]string{first.RunId.String(), fmt.Sprint(first.FirstMillis)}, lost...), " ")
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
