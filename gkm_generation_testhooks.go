//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

// A repo's keys for the tests outside this package: which generation a member's replica stands on, for those that wait
// until a key was changed (cli's vault tests), and a key kept on a device whose network has no gkm to hand it out.

package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The number of the newest key of repoId that this replica holds, which it asks gkm for.
func (self *MemberReplica) RepoGenerationForTest(ctx context.Context, repoId Id) (uint64, error) {
	key, err := self.group.CurrentRepoKey(ctx, repoId)
	if err != nil {
		return 0, err
	}
	return key.Generation(), nil
}

// Keeps key, whose statement is rotate, as the device's group client keeps a generation that it opened. The config
// follower reads what is sealed in the log by the keys kept so (GkmReadKey). The statement has no signature, which
// nothing checks again in the device's own store.
func (self *Sidecar) KeepRepoKeyForTest(rotate *protocol.GenRotate, key *EvsRepoKey) error {
	networkId, identity := self.enrolledNetworkId(), self.Identity()
	if networkId == nil || identity == nil {
		return ErrSidecarNoIdentity
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(rotate)
	if err != nil {
		return err
	}
	held := &gkmHeldGeneration{
		generation: &GkmGeneration{Signed: &bridge.Signed{Body: body, SignerId: identity.SidecarId.Bytes()}, SignerId: identity.SidecarId, Rotate: rotate},
		key:        key,
	}
	encoded, err := held.encode()
	if err != nil {
		return err
	}
	defer clear(encoded)
	return self.instance.secrets(*networkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(key.RepoId(), key.Generation()), encoded)
}
