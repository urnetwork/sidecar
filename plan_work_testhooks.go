//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Marks request as the person's own question (plan_work.go), as an app's chat and infer.run do, for a test that puts it
// on a device's router itself. No release has it: there a call that says nothing reaches no plan.
func InferPersonsOwnForTest(request *InferRequest) *InferRequest {
	request.planWork = &planWork{}
	return request
}
