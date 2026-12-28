//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// An agents' daemon has exactly one attach endpoint, in its own
// namespace. The bridge can deliver to it only after the measured
// host and its enclave-profile Harness have both become ready.
package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"sync"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol"
)

// Reserve the bridge port while the daemon registers its key. The
// signer is the client of the daemon's private host-key transport.
type EnclaveSshBinding struct {
	bridge    *sshDeviceBridge
	guest     *EnclaveGuest
	host      *sshEnclaveInstance
	cancel    context.CancelFunc
	stateLock sync.Mutex
	local     *sshDeviceIdentity
	commands  sshCommandHost
	cards     enclaveCardTakeover
	// The machine runs in its person's own cloud, as its boot data says.
	ownCloud bool
}

// Both launch paths answer daemon challenges through the same measured
// state that signs a session challenge for the bridge.
type EnclaveEvidenceSource interface {
	Evidence(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error)
}

// Only the two measured boot paths can supply the host key and nonce
// history. An evidence responder alone cannot reserve an endpoint.
func (self *Sidecar) NewEnclaveSshBinding(ctx context.Context, source EnclaveEvidenceSource, joined *EnclaveGuestJoined) (*EnclaveSshBinding, error) {
	var guest *EnclaveGuest
	switch boot := source.(type) {
	case *EnclaveGuest:
		guest = boot
	case *EnclaveGuestCloud:
		if boot != nil {
			guest = boot.guest
		}
	}
	if self == nil || guest == nil || joined == nil || joined.SidecarId == (Id{}) ||
		joined.Bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS || ctx.Err() != nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	network, err := IdFromBytes(joined.Bootstrap.GetNetworkId())
	if err != nil || network == (Id{}) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	enclave, err := IdFromBytes(joined.Bootstrap.GetEnclaveId())
	if err != nil || enclave == (Id{}) || joined.Bootstrap.GetIncarnation() == 0 {
		return nil, ErrEnclaveDaemonUnavailable
	}
	guest.stateLock.Lock()
	defer guest.stateLock.Unlock()
	if guest.keys == nil || guest.keys.public == nil || len(guest.bootstrapBytes) == 0 ||
		!bytes.Equal(guest.bootstrapBytes, joined.BootstrapBytes) || !proto.Equal(guest.bootstrap, joined.Bootstrap) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	host := &sshEnclaveInstance{
		id: enclave, device: joined.SidecarId, network: network, incarnation: joined.Bootstrap.GetIncarnation(),
		keys: proto.Clone(guest.keys.public).(*protocol.EnclavePublicKeys), bootstrap: bytes.Clone(guest.bootstrapBytes),
		room: joined.room && joined.Bootstrap.GetCloud() == "",
	}
	serve, cancel := context.WithCancel(ctx)
	binding := &sshDeviceBridge{owner: self, network: network, ctx: serve, enclave: true}
	return &EnclaveSshBinding{bridge: binding, guest: guest, host: host, cancel: cancel, ownCloud: EnclaveCloudKnown(joined.Bootstrap.GetCloud())}, nil
}

// The only ingress is the bridge's authenticated overlay flow.
func (self *EnclaveSshBinding) Endpoint() *connect.EgressTcpEndpoint {
	if self == nil {
		return nil
	}
	return connect.NewEgressTcpEndpoint(self.bridge.accept)
}

// Publish no service until the exact signer and its registration agree.
// Only the daemon's private signing channel holds the host secret.
func (self *EnclaveSshBinding) Start(ctx context.Context, key crypto.Signer) (*EnclaveDaemonService, error) {
	if self == nil || key == nil || ctx.Err() != nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	owner := self.bridge.owner
	authority, ok := owner.authority().(*ConfigAuthority)
	identity := owner.currentIdentity()
	if !ok || authority == nil || authority.client == nil || identity == nil ||
		identity.NetworkId != self.host.network || identity.SidecarId != self.host.device ||
		owner.settings == nil || owner.settings.Ssh == nil || self.local != nil || self.bridge.ctx.Err() != nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		return nil, ErrSshDeviceKeyRefused
	}
	generation := identity.Generation
	local := &sshDeviceIdentity{
		core:    owner,
		network: self.host.network, device: self.host.device, signer: signer,
		registry: NewSshKeyRegistry(authority.client), settings: owner.settings.Ssh,
		active: func() bool {
			current := owner.currentIdentity()
			return ctx.Err() == nil && self.bridge.ctx.Err() == nil && current != nil &&
				current.NetworkId == self.host.network && current.SidecarId == self.host.device &&
				current.Generation == generation && owner.authority() == authority
		},
	}
	if err := self.host.verifyOwnKey(ctx, local); err != nil {
		return nil, err
	}
	self.local = local
	stop := context.AfterFunc(ctx, self.cancel)
	return &EnclaveDaemonService{Done: self.bridge.ctx.Done(), Close: func() {
		stop()
		self.Close()
	}}, nil
}

// Whether the enclave that local runs in still holds its enrollment and the
// host key registered for it. Until a device has followed a change of the
// configuration it knows of, no key of its log is known to stand, and another
// device can make one at any moment, as by registering its own key. So a check
// that meets one waits for it, for a bounded time, and is made again
// (checkFollowed). Only a configuration that stands refuses, with its reason.
func (self *sshEnclaveInstance) verifyOwnKey(ctx context.Context, local *sshDeviceIdentity) error {
	return local.checkFollowed(ctx, func() error {
		if !local.active() {
			return sshKeyRefused("this enclave's enrollment ended")
		}
		if _, behind := sshKeyConfigStanding(local.registry.client); behind != "" {
			return sshKeyRefused(behind)
		}
		if !self.matchesKey(local.registry, local.device, local.signer.PublicKey()) {
			return sshKeyRefused("this enclave's host key does not stand in the configuration")
		}
		return nil
	})
}

// The registered host remains inaccessible until its Harness is
// actually running outside the container. No local profile is accepted.
func (self *EnclaveSshBinding) Enable() error {
	if self == nil {
		return ErrEnclaveDaemonUnavailable
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.local == nil || !self.local.active() {
		return ErrEnclaveDaemonUnavailable
	}
	owner := self.bridge.owner
	target, err := owner.Harness()
	if err != nil || target == nil || target.profile() != HarnessProfileEnclave {
		return ErrEnclaveDaemonUnavailable
	}
	record, err := owner.Record()
	if err != nil || record == nil || record.Writer() == nil {
		return ErrEnclaveDaemonUnavailable
	}
	self.bridge.stateLock.Lock()
	defer self.bridge.stateLock.Unlock()
	if self.bridge.endpoint != nil || !self.local.active() {
		return ErrEnclaveDaemonUnavailable
	}
	self.bridge.endpoint = &SshDeviceEndpoint{
		local: self.local, flow: self.bridge.flow, target: target, editor: owner, commands: self.commands,
		writer: record.Writer(), clock: clockOrReal(owner.clock), pacing: owner.clock, enclave: self.host, quote: self.guest.quoteEvidence,
		unbound: func() bool { return self.ownCloud || self.guest.unattested() },
	}
	return nil
}

// Withdraw before joining all accepted sessions. No new session can
// enter the wait group after cancellation is visible.
func (self *EnclaveSshBinding) Close() {
	if self == nil {
		return
	}
	self.bridge.stateLock.Lock()
	self.cancel()
	self.bridge.endpoint = nil
	self.bridge.stateLock.Unlock()
	self.bridge.sessions.Wait()
}
