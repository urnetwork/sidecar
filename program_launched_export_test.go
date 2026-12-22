//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
)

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
		return nil, nil, err
	}
	if err := checkProgramHistoryAgents(runs, program, found); err != nil {
		return nil, nil, err
	}
	agents := map[Id]string{}
	for _, run := range found {
		agents[run.runId] = run.agent
	}
	return program, agents, nil
}
