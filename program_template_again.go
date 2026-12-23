//go:build !ios_extension && !sidecar_http

// Installing a template again whose first run left no branch (DESIGN-COMPUTE §41.29). One approval is one install, so the
// person's next one is another version of the same program, on the same schedule, under an approval of its own:
//
//	waits    not approved yet: the same preview is the same request, and a newer preview takes its place
//	stopped  or its pull request wasn't approved: only the person's own word starts it again, once they saw why
//	went on  still going, or done: nothing is installed twice, and only an update changes what stands
//
// The new version names the schedule entry it comes after, so its approval is never the earlier one's.
package sidecar

import (
	"context"
	"fmt"
)

// A version that never reached its branch, for the one that takes its place.
type programTemplateAgain struct {
	version *ProgramVersion
	// The ended install, nil for a version that was never approved after no other.
	after *Id
}

// The ended install a selection comes after, zero for none.
func (self *ProgramTemplateSelection) after() Id {
	if self.After == nil {
		return Id{}
	}
	return *self.After
}

// The newest install that the version's person asked for with this choice, nil where no approval of it was filed.
func (self *ProgramStanding) templateVersionInstall(ctx context.Context, version *ProgramVersion) (*programTemplateInstallEnd, error) {
	template := version.Program.Template
	installs, err := self.templateScheduleInstalls(ctx, template.Selection.ScheduleId)
	if err != nil {
		return nil, err
	}
	for i := len(installs) - 1; 0 <= i; i-- {
		if install := installs[i]; install.program == version.Program.Id && install.release == template.Sha256 && install.preview == template.Selection.PreviewSha256 && install.after == template.Selection.after() {
			return install, nil
		}
	}
	return nil, nil
}

// Whether the install ended and left no branch.
func (self *programTemplateInstallEnd) undelivered() bool {
	return self != nil && self.outcome != "" && self.outcome != ProgramScheduleRunning && !self.delivered()
}

// The member's version for this very preview, or the one that a new version takes the place of. Both are nil for a
// first install, and for an update of what stands.
func (self *ProgramStanding) templateSaved(ctx context.Context, versions []*ProgramVersion, request *ProgramTemplateRequest, preview *ProgramTemplatePreview, previous *ProgramVersion) (*ProgramVersion, *programTemplateAgain, error) {
	var saved *ProgramVersion
	var again *programTemplateAgain
	for _, version := range versions {
		template := version.Program.Template
		if template == nil || template.Id != preview.Template || template.Selection == nil || template.Selection.Repository != preview.Repository {
			continue
		}
		selected := template.Selection
		theirs := version.Program.Trusted && version.Program.matchesTemplateOrigin()
		same := theirs && selected.PreviewSha256 == preview.PreviewSha256
		if saved != nil || again != nil {
			return nil, nil, ErrProgramVersionConflict
		}
		if theirs && !selected.DraftChange && selected.Update == request.Update {
			install, err := self.templateVersionInstall(ctx, version)
			if err != nil {
				return nil, nil, err
			}
			switch {
			case install == nil && !same:
				again = &programTemplateAgain{version: version, after: selected.After}
				continue
			case install.undelivered() && request.Again:
				again = &programTemplateAgain{version: version, after: &install.entry}
				continue
			case install.undelivered() && !same:
				return nil, nil, install.stopped()
			}
		}
		switch {
		case same:
			saved = version
		case previous == nil || previous.EntryId != version.EntryId:
			return nil, nil, ErrProgramVersionConflict
		}
	}
	return saved, again, nil
}

// Why the install left no branch, in its record's words.
func (self *programTemplateInstallEnd) stopped() error {
	if self.words == "" {
		return ErrProgramTemplateInstallStopped
	}
	return fmt.Errorf("%w: %s", ErrProgramTemplateInstallStopped, self.words)
}

// The version that an update is measured against: the newest one, or the one behind an update that is only drafted or
// left no branch.
func (self *ProgramStanding) templateUpdated(ctx context.Context, store *ProgramStore, version *ProgramVersion, request *ProgramTemplateRequest) (*ProgramVersion, error) {
	selected := version.Program.Template.Selection
	if !selected.Update {
		return version, nil
	}
	if request.PreviewSha256 == "" || request.PreviewSha256 != selected.PreviewSha256 {
		install, err := self.templateVersionInstall(ctx, version)
		if err != nil {
			return nil, err
		}
		if install != nil && !install.undelivered() {
			return version, nil
		}
	}
	if selected.From == nil {
		return version, nil
	}
	view, err := store.standingView(ctx, version.Program.Id)
	if err != nil {
		return nil, err
	}
	if !view.complete || view.current == nil || view.current.EntryId != version.EntryId {
		return nil, ErrProgramVersionConflict
	}
	before := view.versions[*selected.From]
	if before == nil || before.Program.Template == nil || before.Program.Template.Selection == nil || before.Program.Template.Id != request.Template ||
		before.Program.Template.Selection.Repository != selected.Repository {
		return nil, ErrProgramVersionConflict
	}
	return before, nil
}
