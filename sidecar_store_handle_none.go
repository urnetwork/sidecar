//go:build ios_extension

// The forwarding extension's stand-ins for the store handle (sidecar_store_handle.go, on every other leg; STORAGE-814
// T13): the extension holds and reaches no store of a device's, and the evs and gkm clients it opens, the bridge
// forwarding's (bridge_forward_client.go, bridge_forward_heads.go), take hosted endpoints of their own. So its leg
// compiles the clients' endpoint seam with no handle, and a statement it posts goes to api, as before the handle.

package sidecar

import (
	"context"
	"net/http"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One service a client reaches: its base url and transport, and on hosted, today's token functions. A
// peer-authenticated endpoint carries no token function: its clients send no Authorization and re-mint nothing on 401.
type StorageEndpoint struct {
	// Absolute, no trailing slash.
	Url       string
	Transport http.RoundTripper
	// nil where PeerAuthenticated.
	Token EvsServiceTokenFunction
	// nil where PeerAuthenticated.
	ForgetToken EvsForgetServiceTokenFunction
	// nil where PeerAuthenticated.
	GrantedToken GkmGrantedServiceTokenFunction
	// The store judges the caller by the peer its stream carries, not by a token.
	PeerAuthenticated bool
	// Optional observer for typed move refusals from the active store.
	observeStoreMove func(error)
	// The repos of this store that are with the hosted store by now, nil for a store that none leaves.
	repoRoute storageRepoRoute
	// Optional observer of the repos the active store refused a push of as stopped for a move.
	observeStoreStop func(repoId Id)
}

// Posts a pending statement (identity_pending.go): to api's log on this leg, as before the store handle.
func (self *Sidecar) postConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error) {
	return self.sidecarApi.PostConfigDelta(ctx, signed)
}
