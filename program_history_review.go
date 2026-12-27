//go:build !ios_extension && !sidecar_http

// Bind the editor's accepted program and the person's separate archive choices to the same final
// review in export and share. A release reconstructs the projection and checks it against that choice.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"
)

// Display-only fields and a private check over the signed versions. No history plaintext is cached.
type programArchiveReview struct {
	expires time.Time
	history bool
	counts  []*ProgramShareCount
	binary  []ProgramExportBinary
	goal    string
	read    func(context.Context) (*programHistoryArchive, error)
}

// An editor's citation set refers to one exact projection. Withdrawal or a new redaction invalidates it.
func programEditorProjection(words []programEditorText) [sha256.Size]byte {
	data, _ := json.Marshal(words)
	return sha256.Sum256(data)
}

// A selected proposal must be the result of this person's acceptance on this controller. It is
// immutable at this point. Any selection refers to that proposal's own list, with no default-all.
func (self *ProgramExport) acceptedEditor(ctx context.Context, args *ProgramExportArgs, source *programExportSource) (*programEditorHeld, error) {
	if args.Proposal == "" {
		if len(args.Citations) != 0 {
			return nil, errProgramEditor
		}
		return nil, nil
	}
	self.stateLock.Lock()
	held := self.editors[args.Proposal]
	valid := held != nil && !held.busy && held.accepted != (Id{}) && held.accepted == source.version &&
		held.proposal != nil && held.proposal.Id == args.ProgramId && held.parent.scope.generation == source.scope.generation
	self.stateLock.Unlock()
	if !valid || !self.editorCurrent(ctx, held, false) || args.History != (len(args.Citations) != 0) {
		return nil, errProgramEditor
	}
	for _, id := range args.Citations {
		if !slices.ContainsFunc(held.citations, func(c ProgramEditorCitation) bool { return c.Id == id }) {
			return nil, errProgramEditor
		}
	}
	return held, nil
}

// Review history only after validating both the requested kind and the exact accepted source.
// A goal typed directly on a legacy share cannot invoke an editor.
func (self *ProgramExport) reviewArchive(ctx context.Context, args *ProgramExportArgs, source *programExportSource, review *programExportReview, sheet *programExportSheet) error {
	if review.definition.Kind == ProgramKindDerived && args.History && args.Proposal == "" {
		return errProgramEditor
	}
	if !args.History && len(args.Binary)+len(args.Citations) != 0 {
		return errProgramExportUnavailable
	}
	if !args.History && args.Proposal == "" {
		return nil
	}
	if args.History && self.history == nil {
		return ErrProgramExportHistoryUnavailable
	}
	if source.version == (Id{}) || review.definition.Id != args.ProgramId || !review.current(ctx) {
		return errProgramExportUnavailable
	}
	frozen := *args
	frozen.Binary = slices.Clone(args.Binary)
	frozen.Citations = slices.Clone(args.Citations)
	held, err := self.acceptedEditor(ctx, &frozen, source)
	if err != nil {
		return err
	}
	extra := &programArchiveReview{}
	parent := review
	if held != nil {
		extra.goal = held.shown.Goal
		parent = held.parent
		if parent.expires.Before(review.expires) {
			review.expires = parent.expires
		}
	}
	extra.expires = review.expires
	version := source.version
	review.version = version
	read := func(ctx context.Context) (*programHistoryArchive, error) {
		if !review.current(ctx) || listenersSidecarTagged(self.host) {
			return nil, errProgramExportUnavailable
		}
		live, err := self.read(ctx, frozen.ProgramId)
		if err != nil || live == nil || live.program == nil || live.program.Id != frozen.ProgramId ||
			live.version != version || live.scope == nil || live.scope.generation != review.scope.generation {
			return nil, errProgramExportUnavailable
		}
		if held != nil {
			current, err := self.acceptedEditor(ctx, &frozen, live)
			if err != nil || current != held {
				return nil, errProgramEditor
			}
			goal, err := self.editorText(ctx, review, extra.goal)
			if err != nil || goal != extra.goal {
				return nil, errProgramEditor
			}
		}
		if !frozen.History {
			return &programHistoryArchive{}, nil
		}
		history, err := self.history(ctx, parent)
		if err != nil {
			return nil, err
		}
		if history == nil || !review.current(ctx) || (held != nil && held.projected != programEditorProjection(history.words())) {
			return nil, errProgramExportUnavailable
		}
		return self.archive(ctx, review, &frozen, history)
	}
	archive, err := read(ctx)
	if err != nil {
		return err
	}
	extra.history = len(archive.runs) > 0
	extra.binary = slices.Clone(archive.binary)
	extra.counts = programArchiveCounts(review.definition, archive.counts)
	for rule, count := range archive.removed {
		sheet.removedByRule[rule] += count
	}
	if held != nil {
		for rule, count := range held.goalRemoved {
			sheet.removedByRule[rule] += count
		}
	}
	remaining := review.limits.matchMaxCount
	for _, count := range sheet.removedByRule {
		if count < 0 || count > remaining {
			return errProgramExportUnavailable
		}
		remaining -= count
	}
	digest := archive.digest
	extra.read = func(ctx context.Context) (*programHistoryArchive, error) {
		live, err := read(ctx)
		if err != nil || live.digest != digest || !review.current(ctx) {
			return nil, errProgramExportUnavailable
		}
		return live, nil
	}
	review.archive = extra
	return nil
}

// Sort all displayed counts once, as the canonical kind-28 card requires.
func programArchiveCounts(program *Program, counts map[string]int) []*ProgramShareCount {
	list := []*ProgramShareCount{
		{Category: "agents", Count: uint32(len(program.Agents))},
		{Category: "edges", Count: uint32(len(program.Edges))},
		{Category: "inputs", Count: uint32(len(program.Inputs))},
	}
	for category, count := range counts {
		list = append(list, &ProgramShareCount{Category: category, Count: uint32(count)})
	}
	slices.SortFunc(list, func(a, b *ProgramShareCount) int { return cmp.Compare(a.Category, b.Category) })
	return list
}

// A definition-only legacy review carries no additional members, disclosure or capability.
func (self *programExportReview) prepared(ctx context.Context) (*agentxPreparedMembers, *programHistoryArchive, error) {
	if self.archive == nil {
		return nil, nil, nil
	}
	fresh, err := self.archive.read(ctx)
	if err != nil {
		return nil, nil, err
	}
	return &fresh.members, fresh, nil
}
