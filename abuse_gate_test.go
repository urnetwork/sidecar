//go:build !sidecar_http && !ios_extension

package sidecar

import "github.com/urnetwork/connect"

// A loaded network in one fixed state for ACL and service host tests.
type hostAbuseGate struct {
	networkId connect.Id
	standing  AbuseStanding
	verified  bool
}

func (self hostAbuseGate) Standing(networkId connect.Id) (AbuseStanding, bool) {
	if networkId != self.networkId {
		return "", false
	}
	return self.standing, true
}

func (self hostAbuseGate) Verified(networkId connect.Id) (bool, bool) {
	if networkId != self.networkId {
		return false, false
	}
	return self.verified, true
}
