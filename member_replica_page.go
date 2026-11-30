//go:build js && sidecar_page && !sidecar_http && !ios_extension

// ur.io's page Worker on the sidecar_page leg (DESIGN §18.10, owner decision 794) opens its member replica as the
// sidecar_http leg's Worker does (sidecar_config_follower_http.go), after the account sign-in handoff that enrolls a
// browser: the browser may verify a first-use genesis for its admitter's safety-number comparison, and an existing
// enrollment anchor is always enforced. What else the page Worker does as a full member device is CACL-M13-02's.

package sidecar

import (
	"context"
)

// Opens the top-level key-origin browser's member replica after its account sign-in handoff.
func (self *Sidecar) OpenPageMemberReplica(ctx context.Context) (*MemberReplica, error) {
	return self.openMemberReplica(ctx, true)
}
