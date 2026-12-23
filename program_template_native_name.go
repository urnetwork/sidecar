//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "context"

// The name the enclave was admitted with, as the spend view labels it; empty where this device can't read one.
func (self *Sidecar) templateRunnerLabel(ctx context.Context, runner Id) string {
	sources := newComputeLabelSources(self, computeLabelSourcesRegistrations)
	if sources.Enclaves == nil {
		return ""
	}
	names, err := sources.Enclaves(ctx)
	if err != nil {
		return ""
	}
	return names[runner]
}
