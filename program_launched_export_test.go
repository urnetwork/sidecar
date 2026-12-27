//go:build !js && !ios_extension && !sidecar_http

package sidecar

// What the runs of a program launched, for the tests outside the package.

import (
	"context"
	"fmt"
	"strings"
)

// Lets an agent answer the one that launched it unreviewed, as a person who turned independent review off does: a test's
// one model has no other to review it.
func UnreviewedLaunchesForTest(harness *Harness) {
	harness.reviewSettings = harnessTestSingleWorkerSettings
}

// The stored definition of id with the agents its runs launched, as a review reads it, and the agent each of the runs
// its history export reads is of, by run.
func (self *ProgramStore) LaunchedForTest(ctx context.Context, runs *RunStore, id Id) (*Program, map[Id]string, error) {
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, nil, err
	}
	version, err := self.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	program, err := self.withLaunchedAgents(ctx, vaultId, runs, version.Program)
	if err != nil {
		return nil, nil, err
	}
	found, err := self.historyRuns(ctx, vaultId, runs, program, DefaultProgramSettings().EntryMaxCount)
	if err != nil {
		return nil, nil, fmt.Errorf("the program's runs: %w; %s", err, self.launchedStateForTest(ctx, vaultId, runs, id))
	}
	if err := checkProgramHistoryAgents(runs, program, found); err != nil {
		return nil, nil, fmt.Errorf("a run of no agent among %d: %w; %s", len(program.Agents), err, self.launchedStateForTest(ctx, vaultId, runs, id))
	}
	agents := map[Id]string{}
	for _, run := range found {
		agents[run.runId] = run.agent
	}
	return program, agents, nil
}

// What the record and the run files say of each launched run of id, for a failure's words.
func (self *ProgramStore) launchedStateForTest(ctx context.Context, vaultId Id, runs *RunStore, id Id) string {
	files, err := runs.List(ctx)
	if err != nil {
		return err.Error()
	}
	words := []string{}
	for _, file := range files {
		if file.Program == nil || *file.Program != id {
			continue
		}
		binding, bindingErr := self.programRunBinding(ctx, file.RunId)
		words = append(words, fmt.Sprintf("run of %q launched %+v marks %v, bound %t %v", file.AgentName, file.Launch, file.Marks, binding != nil, bindingErr))
		view, err := self.record.SessionReader().Open(ctx, vaultId, file.RunId)
		if err != nil {
			words = append(words, err.Error())
			continue
		}
		for _, node := range view.Nodes {
			omitted := 0
			for _, part := range node.Body.GetParts() {
				if _, held := node.PartBytes[part.GetPointer()]; !held || part.GetOmitted() {
					omitted++
				}
			}
			words = append(words, fmt.Sprintf("node %d of type %d flagged %t invalid %v with %d parts absent", node.Seq, node.Body.GetType(), node.Flagged, node.Invalid, omitted))
		}
		_, whole := self.launchedInstructions(view)
		words = append(words, fmt.Sprintf("instructions read %t", whole))
	}
	return strings.Join(words, "; ")
}
