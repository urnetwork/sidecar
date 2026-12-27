//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a device's source of cloud computers (enclave_broker_source.go) does for the programs a person installs from a
// template: the review's offer, the installation in their agents' enclave, and that enclave's own scheduled checks
// (DESIGN-COMPUTE §41.6, §41.8, §41.9). It holds only what it asks of that source, so every host whose device makes
// cloud computers takes templates as well, and the enclave itself works out the same offer.

package sidecar

import (
	"context"
)

var _ ProgramTemplateProvider = (*templateRoomProvider)(nil)

// The templates' part of a source. Its fields are set once, and every answer is read anew.
type templateRoomProvider struct {
	device *Sidecar
	// the member's enclaves' settings files
	store *EnclaveSettingsStore
	// whether the verified config admits the incarnation now
	admits func(target EnclaveLifecycleTarget) bool
	// where the current policy has Cathedral's rooms run and what they boot
	pins func(ctx context.Context, operation ComputeRemoteOperation) (*EnclaveCathedralPins, error)
	// the machines a person can choose now
	shapes func(ctx context.Context) ([]*EnclaveShape, error)
	// the running dispatcher and the client the incarnation enrolled as (EnclaveProvisionSource.RoomPeer)
	peer func(ctx context.Context, target EnclaveLifecycleTarget) (*Subprotocol, Id, error)
}

// The provider that device's launcher holds, itself or within a source that wraps it.
func templateProviderOf(device *Sidecar) (*templateRoomProvider, error) {
	launch, err := device.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	provisioner, ok := launch.host.(*EnclaveProvisioner)
	if !ok || provisioner == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	source, ok := enclaveProvisionSourceAs[interface{ templates() *templateRoomProvider }](provisioner.EnclaveProvisionSource)
	if !ok {
		return nil, ErrProgramTemplateUnavailable
	}
	provider := source.templates()
	if provider == nil || provider.device != device {
		return nil, ErrProgramTemplateUnavailable
	}
	return provider, nil
}

// Itself, as a source that embeds it answers.
func (self *templateRoomProvider) templates() *templateRoomProvider {
	return self
}
