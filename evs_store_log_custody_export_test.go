//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/ed25519"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Test access for the integration fixture. Neither API is a production route, nor is a serving log returned.
var (
	StageCommunityStoreLogForTest  = (*Sidecar).stageCommunityStoreLog
	VerifyCommunityStoreLogForTest = (*Sidecar).verifyCommunityStoreLog
	ErrCommunityStoreLogForTest    = errCommunityStoreLogCustody
)

// The exact-prefix replay preserves even refused no-op positions in an authenticated history. The API
// normally refuses the upload before sequencing one, so this tests replay on an already witnessed chain.
func TestCommunityStoreLogCustodyReplaysARefusedPositionWithoutGrantingIt(t *testing.T) {
	net := newTestConfigNet(t)
	holder := net.device("a Store custodian", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	signed := storeIndexerStatement(net, holder, testConfigSealKey(22))
	designated := net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, signed)
	unknown := net.device("not admitted", net.ownerMemberId)
	bad := storeIndexerStatement(net, unknown, testConfigSealKey(22))
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, bad, ErrConfigRule)
	if net.log.Pin().GetVersion() != designated.Pin.GetVersion()+1 {
		t.Fatal("refusal did not consume its sequenced position")
	}
	rows := ConfigRowsOnlySource(net.source.Rows)
	entry := func(n uint64) ([]byte, error) {
		if n == 0 {
			return net.signedGenesis, nil
		}
		return net.entries[n-1], nil
	}
	trust := communityStoreLogTrust{target: EvsStoreTarget{
		NetworkId: net.networkId, SidecarId: holder.sidecarId, GenesisSha256: bridge.GenesisChain(net.signedGenesis),
		IdentityPublicKey: [ed25519.PublicKeySize]byte(holder.publicKey()), DesignatedAt: designated.Pin.GetVersion(),
		VerifiedAt: net.log.Pin(),
	}, nowMs: net.timeMs}
	if err := replayCommunityStoreLog(t.Context(), trust, entry, rows); err != nil {
		t.Fatal(err)
	}
}
