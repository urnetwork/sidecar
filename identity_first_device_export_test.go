package sidecar

import "github.com/urnetwork/sidecar/protocol/bridge"

// Holds, on running, a join its caller says it verified, as an approval holds one while it signs.
func HoldMemberJoinForTest(running *Sidecar, memberId Id, sidecarId Id, identityPublicKey []byte) (release func()) {
	return running.memberJoins.hold(sidecarMemberJoin{
		memberId: memberId, sidecarId: sidecarId, identityKeySha256: bridge.SigningKeyHash(identityPublicKey),
	})
}
