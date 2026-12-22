//go:build !ios_extension && !sidecar_http

// The agents a prompt program's runs launched, for its export and its share (DESIGN-COMPUTE §29.4: a prompt program's
// manifest is the specs of the agents its run launched; §29.8, QD-1647). The vault's definition of a prompt program
// names the agent the person prompted and no other, since a launch writes no version, so a review reads the others from
// this device's runs:
//
//	which         the runs this device's Harness launched in the program, as their run files name them (RunFile.Launch),
//	              each proved a run of the program by its signed root. A run marked private gives no agent, as it gives
//	              no history (§29.7), nor does one the vault does not hold: pruned, erased or not pushed yet
//	spec          the launch's model, profile and tools from the run file, and its instructions, the run's first prompt,
//	              from the record, so an erased prompt is in no later export, and none where the launch gave none or the
//	              run stopped before it. No budget: a launched agent's comes out of the agent that launched it (§7.9)
//	name          the one it registered; of several runs under one name the newest
//	edges         launches, from the agent whose run launched it
//
// A run another device or an enclave launched is on that device alone, as its history is (program_history_read.go).

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
)

// One agent a run of the program launched, as its newest run names it.
type programLaunchedAgent struct {
	agent       ProgramAgent
	parentRunId Id
	// The run's first entry's place in its writer's stream, which orders the program's runs.
	first uint64
}

// The name program's definition has for the agent of run: a prompt program names each agent as it registered, and any
// other the agent its run was asked for.
func programRunAgentName(run *RunFile, program *Program) string {
	if program.Kind == ProgramKindPrompt && run.Launch != nil {
		return run.Launch.Name
	}
	return run.AgentName
}

// A copy of program with the agents its runs launched (the file header), or program itself where it is no prompt
// program or launched none.
func (self *ProgramStore) withLaunchedAgents(ctx context.Context, vaultId Id, runs *RunStore, program *Program) (*Program, error) {
	if program.Kind != ProgramKindPrompt {
		return program, nil
	}
	files, err := runs.readableRuns(ctx)
	if err != nil {
		return nil, err
	}
	runNames := map[Id]string{}
	launched := map[string]*programLaunchedAgent{}
	for _, file := range files {
		if !file.NativeHarness || file.Program == nil || *file.Program != program.Id {
			continue
		}
		name := programRunAgentName(file, program)
		runNames[file.RunId] = name
		if file.Launch == nil || name == "" {
			continue
		}
		found, err := self.launchedAgent(ctx, vaultId, runs, program.Id, file)
		if err != nil {
			return nil, err
		}
		if found != nil && (launched[name] == nil || launched[name].first < found.first) {
			launched[name] = found
		}
	}
	for _, agent := range program.Agents {
		delete(launched, agent.Spec.Name)
	}
	if len(launched) == 0 {
		return program, nil
	}
	whole := program.clone()
	names := map[string]bool{}
	for _, agent := range whole.Agents {
		names[agent.Spec.Name] = true
	}
	ordered := []*programLaunchedAgent{}
	for name, found := range launched {
		names[name] = true
		ordered = append(ordered, found)
	}
	slices.SortFunc(ordered, func(a *programLaunchedAgent, b *programLaunchedAgent) int {
		return cmp.Or(cmp.Compare(a.first, b.first), strings.Compare(a.agent.Spec.Name, b.agent.Spec.Name))
	})
	for _, found := range ordered {
		whole.Agents = append(whole.Agents, found.agent)
		edge := ProgramEdge{From: runNames[found.parentRunId], To: found.agent.Spec.Name, Kind: ProgramEdgeLaunches}
		if names[edge.From] && !slices.Contains(whole.Edges, edge) {
			whole.Edges = append(whole.Edges, edge)
		}
	}
	return whole, nil
}

// The agent of one launched run, nil where the run is private or the vault holds no proof of it or not its entries whole.
func (self *ProgramStore) launchedAgent(ctx context.Context, vaultId Id, runs *RunStore, programId Id, file *RunFile) (*programLaunchedAgent, error) {
	run, err := programHistoryRunFile(runs, file.RunId)
	if err != nil {
		return nil, err
	}
	if len(run.Marks) != 0 {
		return nil, nil
	}
	binding, err := self.programRunBinding(ctx, run.RunId)
	if errors.Is(err, ErrProgramRunUnavailable) && ctx.Err() == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if binding == nil || binding.programId != programId {
		return nil, nil
	}
	view, err := self.record.SessionReader().Open(ctx, vaultId, run.RunId)
	if err != nil {
		return nil, err
	}
	instructions, ok := self.launchedInstructions(view)
	if !ok {
		return nil, nil
	}
	first := view.Nodes[0].Seq
	for _, node := range view.Nodes {
		first = min(first, node.Seq)
	}
	launch := run.Launch
	return &programLaunchedAgent{parentRunId: launch.ParentRunId, first: first,
		agent: ProgramAgent{Spec: HarnessAgentSpec{Name: launch.Name, Model: launch.Model, Profile: HarnessProfile(launch.Profile),
			Tools: slices.Clone(launch.Tools), Instructions: instructions}},
	}, nil
}

// The first prompt of a launched run as this device recorded it, which is the launch's instructions, without the
// context the launch added after them, or "" where the run holds no prompt: one launched with none, or stopped before it.
// False where an entry up to it is not held whole.
func (self *ProgramStore) launchedInstructions(view *SessionRunView) (string, bool) {
	nodes := slices.Clone(view.Nodes)
	slices.SortFunc(nodes, func(a, b *SessionReadNode) int { return cmp.Compare(a.Seq, b.Seq) })
	for _, node := range nodes {
		item, ok := view.itemOf(node)
		if !ok || node.Invalid != nil || node.Flagged || node.WriterSidecarId != self.record.writer.sidecarId {
			return "", false
		}
		if SessionNodeType(item.Body.GetType()) != SessionNodeMessage {
			continue
		}
		for _, part := range item.Body.GetParts() {
			if _, held := item.PartBytes[part.GetPointer()]; !held || part.GetOmitted() {
				return "", false
			}
		}
		raw, err := sessionItemRestore(item.Body.GetItem(), item.Body.GetParts(), item.PartBytes, sessionPartRestoreHeld)
		if err != nil {
			return "", false
		}
		entry, err := sessionHarnessEntryOf(raw)
		if err != nil || entry.Message() == nil {
			return "", false
		}
		if entry.Message().Role() != HarnessPiRoleUser {
			continue
		}
		text := entry.Message().Text()
		if at := strings.LastIndex(text, harnessLaunchContextHeading); 0 <= at {
			text = text[:at]
		}
		return text, true
	}
	return "", 0 < len(nodes)
}
