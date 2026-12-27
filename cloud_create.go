//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The wizard's first-boot identity check (D-CORE-26). The console names the candidate.
// The current signed binding supplies its keys. Admission and enclave evidence are separate steps.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
)

// The console's boot line and the identity the network holds for its sidecar disagree.
var errCloudBootIdentity = errors.New("cloud boot identity does not match the console and network")

// The device reading the console and its own anchored network. Compare across the lookup so a
// logout, new generation or change of network cannot combine two devices' observations.
type cloudBootReader struct {
	networkId  Id
	sidecarId  Id
	clientId   Id
	generation int64
	apiEpoch   uint64
	genesis    [sha256.Size]byte
}

// Only the local device supplies the network and genesis. A VM or API reply cannot select either.
func (self *Sidecar) cloudBootReader() (cloudBootReader, error) {
	if self == nil || self.isClosed() {
		return cloudBootReader{}, ErrSidecarClosed
	}
	networkId, identity := self.NetworkId(), self.Identity()
	if networkId == nil || *networkId == (Id{}) || identity == nil || identity.NetworkId != *networkId ||
		identity.SidecarId == (Id{}) || identity.ClientId == (Id{}) || identity.Generation < 1 {
		return cloudBootReader{}, ErrSidecarNoIdentity
	}
	genesisSha256, err := self.followedGenesis()
	if err != nil {
		return cloudBootReader{}, err
	}
	if self.sidecarApi == nil {
		return cloudBootReader{}, ErrSidecarApiNoToken
	}
	_, epoch := self.sidecarApi.currentBearer()
	return cloudBootReader{
		networkId: *networkId, sidecarId: identity.SidecarId, clientId: identity.ClientId,
		generation: identity.Generation, apiEpoch: epoch, genesis: [sha256.Size]byte(genesisSha256),
	}, nil
}

// A nil binding without error means the snapshot has no complete boot record yet. Only a verified
// first-generation identity can reach the next step. Never substitute a historical binding.
func (self *Sidecar) cloudBootIdentity(ctx context.Context, output []byte, maxByteCount int64) (*SidecarIdentityBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	line, found, err := ParseCloudBootConsole(output, maxByteCount)
	if err != nil || !found {
		return nil, err
	}
	reader, err := self.cloudBootReader()
	if err != nil {
		return nil, err
	}
	if line.SidecarId == reader.sidecarId {
		return nil, errCloudBootIdentity
	}
	record, err := self.sidecarApi.GetIdentity(ctx, line.SidecarId, 0)
	if err != nil {
		return nil, err
	}
	if record.SidecarId != line.SidecarId || record.IdentityAlg != configIdentityAlgDouble || record.Status != "active" {
		return nil, errCloudBootIdentity
	}
	binding, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil {
		return nil, err
	}
	if binding.SidecarId != line.SidecarId || binding.NetworkId != reader.networkId || binding.Generation != 1 ||
		binding.ClientId == reader.clientId || !bytes.Equal(binding.IdentityPublicKey, record.IdentityPublicKey) {
		return nil, errCloudBootIdentity
	}
	// the number over the identity key's hash (QD-1731), as OpenCloudIndexerAdmission and the VM's boot record compute it
	number, err := SafetyNumber(reader.genesis[:], binding.IdentityKeySha256())
	if err != nil {
		return nil, err
	}
	if number != line.SafetyNumber {
		return nil, errCloudBootIdentity
	}
	current, err := self.cloudBootReader()
	if err != nil {
		return nil, err
	}
	if current != reader {
		return nil, errCloudBootIdentity
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return binding, nil
}
