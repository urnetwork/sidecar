//go:build !ios_extension && !sidecar_http

// A program's history (QD-2057). A run's local file selects it as a candidate, never its authority.
// Require the same local native-run proof used by the program store, the verified session view and
// the local run's marks. Review and proposal do no export and never open a private attachment.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"
)

// The compact identity of a checked run. Agent names refer to the reviewed definition.
type programHistoryRun struct {
	agent   string
	agentId Id
	runId   Id
	first   uint64
}

// A detached projection exists only while collecting a preview or writing a staged archive.
// Its private receipt callback is never passed to a tool.
type programHistorySet struct {
	nodes    []*programHistoryNode
	omitted  int
	private  int
	disclose func(context.Context, Id, []Id) error
}

// A detached node's text and individually reviewable files. The raw entry id never leaves the controller.
type programHistoryNode struct {
	word     programEditorText
	runId    Id
	entryIds []Id
	parent   string
	millis   int64
	category string
	removed  map[string]int
	files    []programHistoryFile
}

// Only these detached words and their citation ids go to the editor.
func (self *programHistorySet) words() []programEditorText {
	words := make([]programEditorText, 0, len(self.nodes))
	for _, node := range self.nodes {
		if node.word.Text != "" {
			words = append(words, node.word)
		}
	}
	return words
}

// Find the program's local runs in their verified writer order, at most limit of them. A run's own file names its
// program and its agent (programRunAgentName); its session entries carry the Harness's id for the agent, which no agent
// card holds. A stale or incomplete log cannot prove absence, so the runs are of what this read's own sync read, which
// no other read cut off beside it leaves incomplete.
func (self *ProgramStore) historyRuns(ctx context.Context, vaultId Id, runs *RunStore, program *Program, limit int) ([]*programHistoryRun, error) {
	writer := self.record.writer.sidecarId
	// every run this device wrote, its agent id zero where its entries name more than one
	written := map[Id]*programHistoryRun{}
	complete := false
	if err := self.record.Reader().syncPinned(ctx, vaultId, func(log *recordReadLog, _ *recordPins) {
		if log == nil || !log.complete || log.pins == nil {
			return
		}
		for _, entry := range log.ordered {
			if entry.Kind() != RecordKindSessionEntry {
				continue
			}
			h := entry.Header.Header
			if recordIdOf(h.GetWriterSidecarId()) != writer {
				continue
			}
			id, agentId := recordIdOf(h.GetRunId()), recordIdOf(h.GetAgentId())
			if id == (Id{}) || ctx.Err() != nil {
				return
			}
			if prev := written[id]; prev != nil {
				if prev.agentId != agentId {
					prev.agentId = Id{}
				}
				prev.first = min(prev.first, h.GetSeq())
				continue
			}
			written[id] = &programHistoryRun{agentId: agentId, runId: id, first: h.GetSeq()}
		}
		complete = true
	}); err != nil {
		return nil, err
	}
	if !complete {
		return nil, errProgramExportUnavailable
	}
	out := []*programHistoryRun{}
	for _, run := range written {
		name, err := self.historyRunAgent(ctx, runs, run.runId, program)
		if err != nil {
			return nil, err
		}
		if name == "" {
			continue
		}
		if run.agentId == (Id{}) || len(out) >= limit {
			return nil, errProgramExportUnavailable
		}
		run.agent = name
		out = append(out, run)
	}
	slices.SortFunc(out, func(a, b *programHistoryRun) int {
		return cmp.Or(cmp.Compare(a.first, b.first), a.runId.Cmp(b.runId))
	})
	return out, nil
}

// The agent a run of the program names in its file, "" for a run of another program or of none. A run of the program
// whose file is gone took its marks with it, so nothing can show it is not private and the export is refused.
func (self *ProgramStore) historyRunAgent(ctx context.Context, runs *RunStore, runId Id, program *Program) (string, error) {
	run, err := runs.Get(runId)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		binding, err := self.programRunBinding(ctx, runId)
		if errors.Is(err, ErrProgramRunUnavailable) {
			// no program's run: a gateway's or a hook's, whose root is not the Harness's
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if binding != nil && binding.programId == program.Id {
			return "", errProgramExportUnavailable
		}
		return "", nil
	}
	if err != nil {
		return "", errProgramExportUnavailable
	}
	if !run.NativeHarness || run.Program == nil || *run.Program != program.Id {
		return "", nil
	}
	name := programRunAgentName(run, program)
	if name == "" {
		return "", errProgramExportUnavailable
	}
	return name, nil
}

// Check the source and all run associations before exposing any projected node. Do not substitute
// another writer, a running agent's current prompt, or a caller-supplied session for this read.
func (self *Sidecar) programHistory(ctx context.Context, review *programExportReview) (*programHistorySet, error) {
	redactor, ok := any(self).(programEditorRedactor)
	if !ok || review == nil || !review.current(ctx) || review.scope.host != self || listenersSidecarTagged(self) {
		return nil, errProgramExportUnavailable
	}
	if _, _, err := redactor.programHistoryText([]byte("[]")); err != nil {
		return nil, errProgramExportUnavailable
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	vault, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	runs, err := self.Runs()
	if err != nil {
		return nil, err
	}
	return store.projectHistory(ctx, review, vault, runs, redactor)
}

// Recover live-only safety marks too. A run can be marked in memory even when a local durable
// update is still pending, or failed. Reading only the previously sealed file would lose that mark.
func programHistoryRunFile(runs *RunStore, id Id) (*RunFile, error) {
	run, err := runs.Get(id)
	if err != nil || !run.NativeHarness {
		return nil, errProgramExportUnavailable
	}
	runs.applyMemoryTaint(run)
	runs.applyMemoryMarks(run)
	return run, nil
}

// Every run is of an agent the definition names, but a private one's, which gives the archive neither its history nor an
// agent (program_launched.go).
func checkProgramHistoryAgents(runs *RunStore, definition *Program, candidates []*programHistoryRun) error {
	for _, candidate := range candidates {
		if slices.ContainsFunc(definition.Agents, func(agent ProgramAgent) bool { return agent.Spec.Name == candidate.agent }) {
			continue
		}
		run, err := programHistoryRunFile(runs, candidate.runId)
		if err != nil || len(run.Marks) == 0 {
			return errProgramExportUnavailable
		}
	}
	return nil
}

// Separate the local enrollment from verification of the personal vault and source runs.
func (self *ProgramStore) projectHistory(ctx context.Context, review *programExportReview, vault programVaultScope, runs *RunStore, project programHistoryProjector) (*programHistorySet, error) {
	store := self
	candidates, err := store.historyRuns(ctx, vault.vaultId, runs, review.definition, review.settings.EntryMaxCount)
	if err != nil {
		return nil, err
	}
	if err := checkProgramHistoryAgents(runs, review.definition, candidates); err != nil {
		return nil, err
	}
	matching, err := review.matcher()
	if err != nil {
		return nil, err
	}
	defer clearProgramExportMatcher(matching)
	out := &programHistorySet{}
	scan := &programHistoryScan{matcher: matching, project: project, remaining: review.limits.matchMaxCount,
		bytes: min(review.settings.ExpandedMaxByteCount, review.limits.definitionMaxByteCount), nodes: review.settings.EntryMaxCount}
	for _, candidate := range candidates {
		if !review.current(ctx) {
			return nil, errProgramExportUnavailable
		}
		binding, err := store.programRunBinding(ctx, candidate.runId)
		if err != nil || binding == nil || binding.programId != review.definition.Id || binding.agentId != candidate.agentId {
			return nil, errProgramExportUnavailable
		}
		run, err := programHistoryRunFile(runs, candidate.runId)
		if err != nil || !run.NativeHarness {
			return nil, errProgramExportUnavailable
		}
		if len(run.Marks) != 0 {
			out.private++
			continue
		}
		view, err := store.record.SessionReader().Open(ctx, vault.vaultId, candidate.runId)
		if err != nil {
			return nil, err
		}
		// A concurrent append after the first proof must not add a different agent or root
		// to the selected view. Reconcile its complete entry set under the same verified head.
		if err := store.checkHistoryView(ctx, view, binding); err != nil {
			return nil, err
		}
		if err := scan.addRun(ctx, out, candidate, run, view, store.record.writer.sidecarId, binding.rootEntry); err != nil {
			return nil, err
		}
		current, err := programHistoryRunFile(runs, candidate.runId)
		if err != nil || len(current.Marks) != 0 || current.Tainted != run.Tainted {
			return nil, errProgramExportUnavailable
		}
	}
	current, err := store.readableVaultScope()
	if err != nil || current.vaultId != vault.vaultId || current.memberId != vault.memberId || !review.current(ctx) {
		return nil, errProgramExportUnavailable
	}
	out.disclose = func(ctx context.Context, runId Id, ids []Id) error {
		if !review.current(ctx) || len(ids) == 0 {
			return errProgramExportUnavailable
		}
		current, err := programHistoryRunFile(runs, runId)
		if err != nil || len(current.Marks) != 0 {
			return errProgramExportUnavailable
		}
		args := &RecordExportArgs{LogId: vault.vaultId, RunId: &runId, Kinds: []RecordKind{RecordKindSessionEntry, RecordKindSessionBlob}, Bodies: true, Format: RecordExportFormatPi, Confirmed: true}
		_, err = store.record.export.recordExportIds(ctx, args, len(ids), func(i int) Id { return ids[i] })
		return err
	}
	return out, nil
}

// Require a coherent view. A private mark on any node protects the whole run and any same_as references.
func (self *programHistoryScan) addRun(ctx context.Context, out *programHistorySet, candidate *programHistoryRun, run *RunFile, view *SessionRunView, writer, root Id) error {
	if view.RunId != run.RunId || len(view.Nodes) == 0 || len(view.Nodes) > self.nodes {
		return errProgramExportUnavailable
	}
	self.nodes -= len(view.Nodes)
	nodes := slices.Clone(view.Nodes)
	slices.SortFunc(nodes, func(a, b *SessionReadNode) int { return cmp.Compare(a.Seq, b.Seq) })
	if nodes[0].EntryId != root || nodes[0].Seq != candidate.first {
		return errProgramExportUnavailable
	}
	for _, node := range nodes {
		if node.Invalid != nil || node.WriterSidecarId != writer || node.Source != RecordSourceObserved || node.Body == nil ||
			len(node.Body.ProtoReflect().GetUnknown()) != 0 {
			return errProgramExportUnavailable
		}
		if node.Body.GetMarks() != 0 {
			out.private++
			return nil
		}
	}
	for _, node := range nodes {
		item, ok := view.itemOf(node)
		if !ok {
			return errProgramExportUnavailable
		}
		detached, err := self.detach(ctx, candidate, run.Tainted, node, item)
		if err != nil {
			return err
		}
		if detached == nil {
			out.omitted++
		} else {
			out.nodes = append(out.nodes, detached)
		}
	}
	return nil
}

// Verify that the freshly opened session contains exactly the caller's checked entries, including
// the same root. Neither a concurrent append nor an open of another run can widen this read.
func (self *ProgramStore) checkHistoryView(ctx context.Context, view *SessionRunView, binding *programRunBinding) error {
	nodes := map[Id]uint64{}
	for _, node := range view.Nodes {
		nodes[node.EntryId] = node.Seq
	}
	return self.viewProgramRun(ctx, view.LogId, view.RunId, func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error {
		if root.EntryId != binding.rootEntry || root.Leaf != binding.rootLeaf || len(entries) != len(nodes) {
			return errProgramExportUnavailable
		}
		for _, entry := range entries {
			if seq, ok := nodes[entry.EntryId]; !ok || seq != entry.Header.Header.GetSeq() || recordIdOf(entry.Header.Header.GetAgentId()) != binding.agentId {
				return errProgramExportUnavailable
			}
		}
		current, err := checkedProgramRun(ctx, log, view.RunId, root.Leaf, root, entries, nil)
		if err != nil || current == nil || *current != *binding {
			return errProgramExportUnavailable
		}
		return nil
	})
}
