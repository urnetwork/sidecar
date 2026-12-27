//go:build !ios_extension && sidecar_http

package sidecar

import (
	"context"
)

// This build has no sessions, so it can't say which one a request is for.
func (self *Sidecar) TeamAgentRequestFacts(ctx context.Context, request *StoredApprovalRequest) *TeamAgentRequestFacts {
	return nil
}
