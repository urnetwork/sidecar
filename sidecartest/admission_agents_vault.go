// Signed sponsor vault fixtures shared by the exchange and storage service tests (QD-1987).

package sidecartest

import (
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member signs a vault creation and the admission of an agents' incarnation on this network.
func (self *AdmissionNet) AdmitVaultRunner() (sidecar.Id, *AdmissionDevice) {
	self.t.Helper()
	memberId, device := self.ConsentedMember("test schedule sponsor")
	if !self.State().AuthFeatureOn(sidecar.AuthFeatureEnclaves) {
		self.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureEnclaves)})
	}
	vaultId := self.Id("test schedule vault")
	self.MustLand(self.Sign(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.Header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	}))
	runner := self.Device("test schedule runner", sidecar.Id{})
	tags := []sidecar.Id{sidecar.EnclaveTagAtom(), sidecar.EnclaveIdTagAtom(self.Id("test schedule enclave"))}
	end := self.Clock().Now().Add(time.Hour)
	admit := self.Admission(runner, tags, false, end.UnixMilli(), uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE))
	admit.MemberId = memberId.Bytes()
	self.MustLand(self.Sign(device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit))
	return vaultId, runner
}
