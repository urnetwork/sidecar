//go:build !ios_extension && !sidecar_http && sdk_mobile_bind

package sidecar

// The phone apps' build reads no workflow (§15.3): a preview refuses the gate
// for a repository that has one with ErrProgramTemplateComputer, and does not
// offer one that waits for none of the repository's jobs.
const templateReadsWorkflows = false

// No workflow is read here, so none is found.
func templateGateWorkflow(map[string]string) (string, []templateGateNeed, bool) {
	return "", nil, false
}
