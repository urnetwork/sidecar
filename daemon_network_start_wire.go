//go:build !ios_extension && !sidecar_http && !js

// The wire of a network's start over ur daemon (daemon_network_start.go; INTEGRATION.md START-1; owner decision 1148).
// Every other step of it, from no log to started, is in status's network rows, which an app reads as it reads the state.

package sidecar

import "errors"

// Has the call's network start its log on this computer: the person's act in an app.
const DaemonMethodNetworkStart = "network.start"

// client_jwt is no client of the call's network.
var ErrNetworkStartToken = errors.New("network.start takes a client of this network that the account's own sign-in made")

// network.start's params. The first call carries no client: every refusal comes before the app makes one, and a device
// that needs none, one with a client of the account's already or with the network's own store, is started by it.
type DaemonNetworkStartParams struct {
	Network string `json:"network,omitempty"`
	// Whom the app is signed in as. Another member's call is refused (ErrSidecarOtherMember), and one that names nobody.
	ExpectedMemberId string `json:"expected_member_id"`
	// The code that the person wrote down for this start, by its signing key's hash (RecoveryKeySha256), empty for none.
	// One unlock then stands for the start and for the binding of that code, by the same session, once and within
	// minutes (keychain.recovery_bind.begin).
	RecoveryKeySha256 []byte `json:"recovery_key_sha256,omitempty"`
	// The token of a client the app made on the account's own sign-in, with no source client, and gives up here: the
	// daemon binds it, or removes it where it had no use for it. Empty in the first call.
	ClientJwt string `json:"client_jwt,omitempty"`
}

// Marks params that carry a secret.
func (self *DaemonNetworkStartParams) daemonSecret() {}

// network.start's reply: no token.
type DaemonNetworkStartReply struct {
	// The person didn't unlock this computer for it: DaemonRecoveryUnlockPrefix and the reason. Nothing was asked for.
	RefusalCode string `json:"refusal_code,omitempty"`
	// Nothing was asked for yet: the app makes a client and calls again with its token.
	NeedsClient bool `json:"needs_client,omitempty"`
	// Sidecar.NetworkStart after the call.
	NetworkStart string `json:"network_start,omitempty"`
}
