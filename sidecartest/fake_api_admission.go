package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The admission a client not admitted yet files for itself at POST /network/config/delta (§5.6, §8.9), by server's
// model.ClientFilesOwnAdmission: a SidecarAdmit a Delegation signed, naming the client's own bound sidecar and identity
// key, with exactly the tags and the ephemeral mark of the pre-approved auth key that minted it, while the key stands.
// The key's creator is a network's only one here, so its role is server's to test. Whether the Delegation may admit it
// is the log's rule.
func (self *FakeApi) filesOwnAdmission(client *fakeApiClient, signed *bridge.Signed) bool {
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT ||
		len(signed.GetSignerId()) != sha256.Size || len(signed.GetKeyId()) != sha256.Size || client.sidecarId == (sidecar.Id{}) {
		return false
	}
	admit := &protocol.SidecarAdmit{}
	if proto.Unmarshal(signed.GetBody(), admit) != nil ||
		!bytes.Equal(admit.GetNetworkId(), client.networkId.Bytes()) || !bytes.Equal(admit.GetSidecarId(), client.sidecarId.Bytes()) {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity := self.core.identities[client.sidecarId]
	if identity == nil || !bytes.Equal(admit.GetIdentityPublicKey(), identity.identityPublicKey) {
		return false
	}
	authKey := self.core.authKeys[self.core.enrollAuthKeys[client.clientId]]
	if authKey == nil || !authKey.preApproved || authKey.networkId != client.networkId || authKey.ephemeral != admit.GetEphemeral() {
		return false
	}
	tagIds := slices.Clone(admit.GetTagIds())
	slices.SortFunc(tagIds, bytes.Compare)
	return slices.EqualFunc(tagIds, authKey.tagIds, bytes.Equal)
}

// The ids' bytes, in order.
func fakeApiSortedIds(ids []sidecar.Id) [][]byte {
	sorted := [][]byte{}
	for _, id := range ids {
		sorted = append(sorted, id.Bytes())
	}
	slices.SortFunc(sorted, bytes.Compare)
	return sorted
}
