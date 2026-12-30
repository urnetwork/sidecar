//go:build sidecar_http && !ios_extension

package sidecar

import "context"

// No page runs on this leg, and nothing of the Harness is linked (DESIGN-COMPUTE §15.4), so nobody is shown what a key says yes to
// (harness_save_facts.go).
func (self *ApprovalApprover) ownRequestFacts(ctx context.Context, request *StoredApprovalRequest) []*ApprovalLine {
	return nil
}
