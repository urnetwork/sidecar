//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

package sidecar

import (
	"context"
)

// The daemon's calls for one thing inside a run (harness_run_act.go). A program that an agent runs has no part in them, whatever it
// confirms: an agent stops its own jobs with its own tool.
func runActDaemonMethods(source *harnessDaemonSource) []*DaemonMethod {
	method := func(name string, act func(harness *Harness, agent Id, params *HarnessRunActParams) (any, error)) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if !call.Confirmed || source.underHarness == nil || source.underHarness(ctx, call) {
				return nil, ErrHarnessPersonOnly
			}
			params := &HarnessRunActParams{}
			if err := harnessDaemonParams(call, params); err != nil {
				return nil, err
			}
			harness, err := source.harness(call)
			if err != nil {
				return nil, err
			}
			agent, err := harnessDaemonAgent(harness, params.Agent)
			if err != nil {
				return nil, err
			}
			return act(harness, agent.Id(), params)
		}}
	}
	return []*DaemonMethod{
		method(HarnessDaemonMethodJobs, func(harness *Harness, agent Id, params *HarnessRunActParams) (any, error) {
			return harness.JobsAndMessages(agent)
		}),
		method(HarnessDaemonMethodJobStop, func(harness *Harness, agent Id, params *HarnessRunActParams) (any, error) {
			return harness.StopJob(agent, params.Id)
		}),
		method(HarnessDaemonMethodTakeBack, func(harness *Harness, agent Id, params *HarnessRunActParams) (any, error) {
			return harness.TakeBackMessage(agent, params.Id)
		}),
	}
}
