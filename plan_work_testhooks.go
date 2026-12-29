//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A test that asks a model by the router itself is no agent, which would state whose work the call is for (plan_work.go).
package sidecar

import (
	"testing"
)

// request as the person's own, asked by hand on this device as ur's own question to a model is (daemonInferRun).
func InferRequestOfPersonForTest(request *InferRequest) *InferRequest {
	if !testing.Testing() {
		panic("a test's own question to a model runs only in a test binary")
	}
	request.planWork = &planWork{}
	return request
}
