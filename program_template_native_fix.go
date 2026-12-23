//go:build !ios_extension && !sidecar_http

// A run's agent (DESIGN-COMPUTE §41.8, §41.23): it works in the run's own checkout in the agents' container, and the
// tree it leaves is what the checks then read.
package sidecar

import (
	"context"
)

// Has the approved model fix what the checks found, in the checkout, and answers the whole tree it left. No agent is
// wired here yet, so a run whose checks found something says so and ends with its findings recorded and nothing changed.
func (self *programTemplateNativeRun) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	return nil, templateRefusal(nil, "The checks found something to fix, and no agent can work on it in this enclave yet.")
}
