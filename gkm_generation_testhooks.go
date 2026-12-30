//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

// The generations of a repo's key that a device holds, for the tests outside this package: which one a member's replica
// stands on, where they wait until a key was changed (cli's vault tests), and one put in the keychain of a device whose
// world runs no gkm.

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// The number of the newest key of repoId that this replica holds, which it asks gkm for.
func (self *MemberReplica) RepoGenerationForTest(ctx context.Context, repoId Id) (uint64, error) {
	key, err := self.group.CurrentRepoKey(ctx, repoId)
	if err != nil {
		return 0, err
	}
	return key.Generation(), nil
}

// Has this device's keychain hold key, which rotate states, as its key client keeps a generation that this device made.
func (self *Sidecar) HoldRepoKeyForTest(key *EvsRepoKey, rotate *protocol.GenRotate) error {
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return ErrSidecarNoIdentity
	}
	signed, err := SignGenRotate(rotate, self.Sign)
	if err != nil {
		return err
	}
	signedBytes, err := gkmSignedBytes(signed)
	if err != nil {
		return err
	}
	generation, err := gkmStoredGeneration(signedBytes)
	if err != nil {
		return err
	}
	record, err := (&gkmHeldGeneration{generation: generation, key: key}).encode()
	if err != nil {
		return err
	}
	return self.instance.secrets(*networkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(key.RepoId(), key.Generation()), record)
}
