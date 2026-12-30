//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The device endpoint's common checks (QD-1417, QD-1418, QD-2006).
// A device has no attestation. Its SSH host key must be live in the
// confirmed config on both sides of this one exchange.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Distinguish a permanently restricted channel even after its grant
// expires. Invalidating Join must never promote a session.
func sshJoinedRun(link HarnessAttachLink) Id {
	if native, ok := link.(*sshDeviceLink); ok && native != nil {
		return native.joinOnly
	}
	return Id{}
}

// net.Conn interprets absolute deadlines on the real transport clock.
// Enrollment and grant validity still use the verified configuration clock.
func sshTransportDeadline(timeout time.Duration) time.Time {
	return RealClock{}.Now().Add(timeout)
}

// Local identity and non-exporting signer bound to the enrollment at open.
type sshDeviceIdentity struct {
	core     *Sidecar
	network  Id
	device   Id
	registry *SshKeyRegistry
	signer   ssh.Signer
	settings *SshSettings
	active   func() bool
}

// Keep the follower and signer of one enrolled Sidecar. A stale component
// cannot reuse its registration after an identity or authority change.
func (self *Sidecar) sshAttachIdentity() (*sshDeviceIdentity, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority == nil || authority.client == nil || self.settings == nil || self.settings.Ssh == nil {
		return nil, ErrSshDeviceKeyRefused
	}
	keys, err := self.SshDeviceKeys()
	if err != nil {
		return nil, err
	}
	identity, err := keys.activeIdentity()
	if err != nil {
		return nil, err
	}
	signer, err := keys.readSigner(false)
	if err != nil {
		return nil, err
	}
	registry := NewSshKeyRegistry(authority.client)
	registry.paired = self.PairedSshKeys
	if owner, live := registry.Sidecar(signer.PublicKey()); !live || owner != identity.SidecarId || authority.client.NetworkId() != identity.NetworkId {
		return nil, ErrSshDeviceKeyRefused
	}
	return &sshDeviceIdentity{
		core: self, network: identity.NetworkId, device: identity.SidecarId,
		registry: registry, signer: signer, settings: self.settings.Ssh,
		active: self.sshIdentityActive(keys, authority, identity),
	}, nil
}

// This device as it reads a room's host key: its enrollment alone, with no signer and no key registry, since nothing
// signs in on that connection. The grant of such a read is the room's own admission (enclaveBrokerSource.RoomHostKey).
func (self *Sidecar) sshHostKeyIdentity() (*sshDeviceIdentity, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority == nil || authority.client == nil || self.settings == nil || self.settings.Ssh == nil {
		return nil, ErrSshDeviceKeyRefused
	}
	keys, err := self.SshDeviceKeys()
	if err != nil {
		return nil, err
	}
	identity, err := keys.activeIdentity()
	if err != nil {
		return nil, err
	}
	if authority.client.NetworkId() != identity.NetworkId {
		return nil, ErrSshDeviceKeyRefused
	}
	return &sshDeviceIdentity{
		core: self, network: identity.NetworkId, device: identity.SidecarId, settings: self.settings.Ssh,
		active: self.sshIdentityActive(keys, authority, identity),
	}, nil
}

// Whether keys' device is still identity under authority.
func (self *Sidecar) sshIdentityActive(keys *SshKeys, authority *ConfigAuthority, identity *SidecarIdentity) func() bool {
	return func() bool {
		current, err := keys.activeIdentity()
		return err == nil && current.NetworkId == identity.NetworkId && current.SidecarId == identity.SidecarId &&
			current.Generation == identity.Generation && self.authority() == authority
	}
}

// Wait for a configuration this device was told of before its own key is
// judged: until it has followed that, no key of its log is known to stand.
func (self *Sidecar) followSshConfig(ctx context.Context) {
	if authority, ok := self.authority().(*ConfigAuthority); ok && authority != nil && self.settings != nil {
		sshFollowConfig(ctx, authority.client, self.settings.Ssh)
	}
}

// Make a check of this device's own key under the newest configuration it was
// told of. Another device can change that at any moment, also between a wait
// for it and the look at the key, which then refuses for as long as it takes to
// follow the change. So the check is made again under each one that arrives,
// for a bounded time, and only one that stands refuses.
func (self *Sidecar) checkSshFollowed(ctx context.Context, check func() error) error {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority == nil || self.settings == nil {
		return check()
	}
	return sshCheckFollowed(ctx, authority.client, self.settings.Ssh, check)
}

// sshAttachIdentity as checkSshFollowed makes it.
func (self *Sidecar) followedSshIdentity(ctx context.Context) (*sshDeviceIdentity, error) {
	var local *sshDeviceIdentity
	if err := self.checkSshFollowed(ctx, func() error {
		var err error
		local, err = self.sshAttachIdentity()
		return err
	}); err != nil {
		return nil, err
	}
	return local, nil
}

// Both registrations and the caller's identity must stand at one pin.
type sshDeviceGrant struct {
	// An enclave grant uses the independently admitted host key and role.
	enclave   *sshEnclaveInstance
	local     *sshDeviceIdentity
	source    AclSubject
	target    Id
	sourceKey ssh.PublicKey
	targetKey ssh.PublicKey
	identity  []byte
	// Only the original signed activation can keep this link alive. For agents given one by one it is
	// aclGrantsOfSingleAgents, and each use asks for its own agent's (sshRequestedAgent).
	requested []byte
	// A command channel never shares this grant with a Harness session.
	login     string
	loginRule []byte
}

// The owner of a plain Ed25519 key, registered here or stated by a paired
// device. Certificates, even certificates of a registered key, are outside
// the endpoint's protocol.
func (self *SshKeyRegistry) deviceKeyMatches(state *ConfigState, key ssh.PublicKey, expected Id, at int64) bool {
	public, ok := sshPlainDeviceKey(key)
	if !ok || expected == (Id{}) {
		return false
	}
	owner, live := self.owner(state, public, at)
	return live && owner == expected
}

// Whether the grant joins this device to one it is paired with, whose runs
// and records are in another store. Such a link carries a person's or an
// agent's attach and management. No scheduler places work over it, as the
// parent could not read the child's records.
func (self *sshDeviceGrant) paired() bool {
	state, _ := self.local.registry.current()
	return state == nil || configRowPaired(state.SidecarRow(self.source.Id)) || configRowPaired(state.SidecarRow(self.target))
}

// Whether the link joins two paired devices (sshDeviceGrant.paired).
func sshPairedLink(link HarnessAttachLink) bool {
	native, ok := link.(*sshDeviceLink)
	return ok && native.grant != nil && native.grant.paired()
}

// Check the current config before dispatch and before returning data.
// Pin the origin's signing key at authentication, before sharing this grant.
func (self *sshDeviceGrant) verify() error {
	if self == nil || self.local == nil || !self.local.active() || self.source.Kind != AclSubjectSidecar ||
		(self.source.Id != self.local.device && self.target != self.local.device) {
		return fmt.Errorf("%w: this device's own enrollment", ErrSshDeviceKeyRefused)
	}
	registry := self.local.registry
	state, at := registry.current()
	if state == nil || state.NetworkId() != self.local.network {
		return fmt.Errorf("%w: no newest configuration to check it under", ErrSshDeviceKeyRefused)
	}
	if !registry.deviceKeyMatches(state, self.sourceKey, self.source.Id, at) || !registry.deviceKeyMatches(state, self.targetKey, self.target, at) {
		return fmt.Errorf("%w: a device's key is not registered at %d", ErrSshDeviceKeyRefused, state.Pin().GetVersion())
	}
	acl, err := state.Acl()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
	}
	if err := self.authorized(acl, time.UnixMilli(at)); err != nil {
		return fmt.Errorf("%w at %d: %w", ErrHarnessRpcRefused, state.Pin().GetVersion(), err)
	}
	key := state.IdentityKey(self.source.Id)
	if len(key) == 0 || self.identity != nil && !bytes.Equal(key, self.identity) {
		return fmt.Errorf("%w: the caller's identity changed at %d", ErrSshDeviceKeyRefused, state.Pin().GetVersion())
	}
	if sshKeyConfigState(registry.client) != state {
		return fmt.Errorf("%w: the configuration moved past %d", ErrSshDeviceKeyRefused, state.Pin().GetVersion())
	}
	if self.identity == nil {
		self.identity = bytes.Clone(key)
	}
	return nil
}

// Check the grant under the newest configuration this device was told of. The
// act being checked may itself have changed that, as the first agent on a host
// does, and a device refuses everything until it has followed a change it knows
// of. So a check that meets one waits for it, for a bounded time, and is made
// again. Only a configuration that stands refuses.
func (self *sshDeviceGrant) verifyFollowed(ctx context.Context) error {
	if self == nil {
		return ErrSshDeviceKeyRefused
	}
	return self.local.checkFollowed(ctx, func() error { return self.verifyRead(ctx) })
}

// Make a check of the configuration, and make it again after each change
// this device was told of, until it holds or a standing one refuses.
func (self *sshDeviceIdentity) checkFollowed(ctx context.Context, check func() error) error {
	if self == nil || self.registry == nil || self.settings == nil {
		return ErrSshDeviceKeyRefused
	}
	return sshCheckFollowed(ctx, self.registry.client, self.settings, check)
}

// Verify a presented device host key against its live row, or a paired
// device's against the key it stated for this device. Include the
// selected device's id in a refusal so it cannot be mistaken for another.
func (self *SshKeyRegistry) VerifyDeviceHostKey(deviceId Id, key ssh.PublicKey) error {
	state, at := self.current()
	if state == nil {
		return fmt.Errorf("%w: device %s", ErrSshDeviceKeyRefused, deviceId)
	}
	row := state.SidecarRow(deviceId)
	if !configRowMemberDevice(row) && !configRowPaired(row) ||
		!self.deviceKeyMatches(state, key, deviceId, at) || sshKeyConfigState(self.client) != state {
		return fmt.Errorf("%w: device %s", ErrSshDeviceKeyRefused, deviceId)
	}
	return nil
}

// The two existing-session forms allowed by a native device. Parse the
// full byte string. Nothing is passed to a shell or to a command runner.
func sshDeviceSession(command string) (Id, bool) {
	if command == "ur harness rpc --manage" {
		return Id{}, true
	}
	raw, session := strings.CutPrefix(command, "ur harness rpc --session ")
	if !session {
		return Id{}, false
	}
	id, err := ParseId(strings.TrimSuffix(raw, " --harness ur"))
	if err != nil || id == (Id{}) || (raw != id.String() && raw != id.String()+" --harness ur") {
		return Id{}, false
	}
	return id, true
}

// Asks again at each interval whether something is still allowed, until it's told to end. Safe for concurrent use.
type sshRecheck struct {
	stateLock sync.Mutex
	over      bool
	stop      func() bool
}

// Calls lost at the first interval that allowed no longer holds at.
func (self *sshRecheck) start(clock Clock, interval time.Duration, allowed func() bool, lost func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.over {
		return
	}
	self.stop = clock.AfterFunc(interval, func() {
		switch {
		case self.ended():
		case !allowed():
			lost()
		default:
			self.start(clock, interval, allowed, lost)
		}
	})
}

// Whether it was told to end.
func (self *sshRecheck) ended() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.over
}

// Ends the wait for the next check, which would else hold what it asks for until its interval is over.
func (self *sshRecheck) end() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.over = true
	if self.stop != nil {
		self.stop()
	}
}

// One SSH channel carries one duplex codec. Closing interrupts the
// underlying connection, including a caller blocked on a pending write,
// but for a command's link beside others on one connection.
type sshDeviceLink struct {
	receive    *enclaveStreamReader
	transmit   enclaveStreamOutput
	exchange   []byte
	hostsOnly  bool
	launchOnly bool
	// Set once the host took this link's one launch (sshDeviceRunFollow).
	launched atomic.Bool
	joinOnly Id
	grant    *sshDeviceGrant
	channel  ssh.Channel
	conn     net.Conn
	header   HarnessAttachHeader
	once     sync.Once
	stop     func() bool
	idle     time.Duration
	read     atomic.Uint64
	written  atomic.Uint64
	// A person's texts to a paired device (harness_remote_paired_text.go): the caller's signature over one text's
	// digest, nil at the host, and the place of the last text sent or taken.
	signText func(exchange []byte) (*bridge.Signed, error)
	textLock sync.Mutex
	textSeq  uint64
	checks   sshRecheck
	// Its connection carries other commands too (ssh_command_connection.go), so that its close is its channel's alone.
	beside atomic.Bool
}

// Keep the carried origin private from the consumer.
func (self *sshDeviceLink) Header() *HarnessAttachHeader {
	header := self.header
	if header.Origin != nil {
		copy := *header.Origin
		if copy.RunId != nil {
			id := *copy.RunId
			copy.RunId = &id
		}
		if copy.AgentId != nil {
			id := *copy.AgentId
			copy.AgentId = &id
		}
		header.Origin = &copy
	}
	return &header
}

// Count only channel data. SSH setup, keepalives and flags are no
// evidence of activity in an otherwise idle session.
func (self *sshDeviceLink) Read(p []byte) (int, error) {
	var count int
	var err error
	if self.receive != nil {
		count, err = self.receive.Read(p)
	} else {
		count, err = self.channel.Read(p)
	}
	self.received(count)
	return count, err
}

// Padding is neither activity nor payload. The command path may use
// the same counter after decoding a multiplexed stderr record.
func (self *sshDeviceLink) received(n int) {
	if n > 0 {
		self.read.Add(uint64(n))
		self.conn.SetDeadline(sshTransportDeadline(self.idle))
	}
}

// Keep a separate count for replies.
func (self *sshDeviceLink) Write(p []byte) (int, error) {
	return self.writeHarnessEvent(p, nil)
}

// Only the internal authenticated link sees this event. Ordinary callers
// still send the original wire bytes to their peer.
func (self *sshDeviceLink) writeHarnessEvent(p []byte, event *HarnessEvent) (int, error) {
	if self.transmit != nil {
		return self.sendShaped(enclaveStreamEvent(p, event))
	}
	n, err := self.channel.Write(p)
	self.sent(n)
	return n, err
}

// Count the logical payload after its final checked record.
func (self *sshDeviceLink) sendShaped(request *enclaveStreamWrite) (int, error) {
	n, err := self.transmit.write(request)
	self.sent(n)
	return n, err
}

// Only a successful application write renews the original idle deadline.
func (self *sshDeviceLink) sent(n int) {
	if n > 0 {
		self.written.Add(uint64(n))
		self.conn.SetDeadline(sshTransportDeadline(self.idle))
	}
}

// Closes the link at the first interval that allowed no longer holds at. Each command and event is checked as it passes,
// but a link nobody uses passes none, and it would stay open after a rule was removed or a device suspended. A link that
// closes leaves no check armed.
func (self *sshDeviceLink) recheck(clock Clock, interval time.Duration, allowed func() bool) {
	self.checks.start(clock, interval, allowed, func() { self.Close() })
}

// End both directions exactly once.
func (self *sshDeviceLink) Close() error {
	self.once.Do(func() {
		if self.beside.Load() {
			self.channel.Close()
		} else {
			self.stop()
			self.conn.Close()
		}
		self.checks.end()
	})
	return nil
}

// A link grants only its authenticated caller and its fixed peer.
func (self *sshDeviceLink) sessionArgs(grant *sshDeviceGrant) *HarnessRemoteSessionArgs {
	var guest Id
	if self.joinOnly == (Id{}) && grant.enclave != nil && grant.enclave.device == grant.target {
		guest = grant.target
	}
	return &HarnessRemoteSessionArgs{
		fileGuest:    guest,
		Link:         self,
		enclaveEntry: self.joinOnly == (Id{}) && grant.enclave != nil && len(grant.requested) == 0,
		Authorize: func(ctx context.Context, link HarnessAttachLink, peer Id) error {
			if ctx.Err() != nil || link != self || peer != grant.source.Id {
				return ErrHarnessRpcRefused
			}
			return grant.verifyFollowed(ctx)
		},
	}
}

// Negotiate a single purpose. A second proof cannot widen a verified
// mode or authorize another command, even if both signatures are valid.
func sshVerifiedSession(command string, link *sshDeviceLink) (Id, bool) {
	if link == nil || link.joinOnly != (Id{}) || link.launchOnly && link.hostsOnly ||
		sshRequestedManagement(link) && (link.hostsOnly || link.launchOnly || command != "ur harness rpc --manage") {
		return Id{}, false
	}
	if link.hostsOnly {
		return sshHostsSession(command, true)
	}
	if link.launchOnly {
		return sshLaunchSession(command, true)
	}
	return sshDeviceSession(command)
}
