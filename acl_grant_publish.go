//go:build !sidecar_http && !ios_extension

// ActiveGrant's last test of a publish (acl_grant_file.go; §8.4, §8.10, §13.7, §13.10): a publish binds its audience,
// app mode, a raw link's pin, and its open routes and visitors-pay mode (owner decisions 811, 812), which the listener's
// front enforces from the grant, so only a grant that gives exactly those covers it: a publish asking no open routes
// never passes on a grant that opens some, nor one asking visitors to pay on a grant that leaves them off, nor the
// reverse. acl_grant_publish_http.go is the page Worker's leg, which judges no publish.

package sidecar

import (
	"bytes"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether the subject's publish grant for a publish action's tls/<port>/<host> name at nowMs, by §8.4's agreement rule
// (AclState.PublishGrant, in the action's app mode), gives the audience, the raw link's pin, the open routes and the
// visitors-pay mode the action asks, unspecified reading as members, http and off as the grant's do, and an action
// that sets no open routes or no visitors-pay mode matching only a grant with none.
func (self *aclEngineInstall) publishAgrees(subject AclSubject, action *protocol.CanonicalAction, nowMs int64) bool {
	socketName := "tls/" + strconv.FormatUint(uint64(action.GetPort()), 10) + "/" + action.GetHost()
	grant, decision := self.state.PublishGrant(subject, socketName, protocol.AclAppMode(action.GetAppMode()), time.UnixMilli(nowMs))
	if !decision.Allowed || grant == nil {
		return false
	}
	return grant.Audience == aclPublishAudience(protocol.AclAudience(action.GetAudience())) &&
		bytes.Equal(grant.LinkSpkiSha256, action.GetLinkSpkiSha256()) &&
		grant.OpenRoutes == action.GetOpenRoutes() &&
		grant.VisitorPays == aclPublishVisitorPays(protocol.AclVisitorPays(action.GetVisitorPays()))
}
