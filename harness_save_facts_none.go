//go:build ios_extension || sidecar_http

package sidecar

import "context"

// The network's policy isn't read on these legs, and nobody is shown an act here.
func (self *Sidecar) signedActFacts(statements []*sidecarActStatement) []*ApprovalLine {
	return nil
}

func (self *ApprovalRender) keyedFacts() []*ApprovalLine {
	return nil
}

// No page runs on them either.
func (self *Sidecar) asksInBrowser() bool {
	return false
}

func (self *ApprovalApprover) ownRequestFacts(ctx context.Context, request *StoredApprovalRequest) []*ApprovalLine {
	return nil
}

func (self *Sidecar) saysFilesLost(statements []*sidecarActStatement) bool {
	return false
}
