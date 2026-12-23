//go:build js && !ios_extension && !sidecar_http

package sidecar

import "context"

// The page keeps no labels of its own: it shows the enclave's id.
func (self *Sidecar) templateRunnerLabel(ctx context.Context, runner Id) string {
	return ""
}
