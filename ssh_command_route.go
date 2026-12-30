//go:build !ios_extension && !sidecar_http && !js

// Select a measured command endpoint from the sponsor's verified
// settings. No caller chooses a peer, key or private address.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"sync"
)

// The exact configuration, enrollment, vault revision and login stand
// together until the command's final output.
type sshCommandRoute struct {
	core   *Sidecar
	host   *RemoteHarnessHost
	target RemoteHarnessTarget
	grant  *sshDeviceGrant
	read   *EnclaveSettingsRead
	// see holds
	later bool
	lock  sync.Mutex
}

// The member's scope a route is pinned to, waited for as in each later check. A computer that runs ur has it as an app
// does (owner decision 1664).
func (self *Sidecar) sshCommandScope(ctx context.Context, memberId Id) (*MemberTeamScope, error) {
	scope, err := self.memberScopeWithin(ctx, self.captureEnclaveCommandScope, memberId)
	if err != nil && self.log != nil {
		self.log.Infof("[ssh]no route for a command: %v", err)
	}
	return scope, err
}

// Verify both registered keys and the current measured role before
// showing even a read-only preview. Neither a dial nor a probe occurs. A
// configuration that arrives meanwhile, as the run's own agent makes one at
// its start, is followed and the route is looked for again under it.
func (self *Sidecar) resolveSshCommand(ctx context.Context, name, user string) (*sshCommandRoute, error) {
	if ctx.Err() != nil || name == "" || user != "agent" && user != "root" {
		return nil, ErrSshCommandRefused
	}
	self.followSshConfig(ctx)
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority == nil || self.settings == nil || self.settings.Ssh == nil {
		return nil, self.sshNoRoute("this device follows no configuration")
	}
	var route *sshCommandRoute
	err := sshCheckFollowed(ctx, authority.client, self.settings.Ssh, func() error {
		var err error
		route, err = self.sshCommandRouteNow(ctx, name, user)
		return err
	})
	if err != nil {
		return nil, err
	}
	return route, nil
}

// The refusal its caller hears, which says nothing of the enclave. What was
// missing is for this device's own log, in fixed words.
func (self *Sidecar) sshNoRoute(why string) error {
	if self.log != nil {
		self.log.Infof("[ssh]no route for a command: %s", why)
	}
	return ErrSshCommandRefused
}

// resolveSshCommand under the configuration that stands now.
func (self *Sidecar) sshCommandRouteNow(ctx context.Context, name, user string) (*sshCommandRoute, error) {
	// before the key, which such a device cannot register
	if self.DeviceUnconsented() {
		return nil, sshEnclaveRefusal(name, ErrDeviceUnconsented)
	}
	local, err := self.sshAttachIdentity()
	if err != nil {
		return nil, self.sshNoRoute("this device's SSH key does not stand")
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, self.sshNoRoute("no component reaches an enclave")
	}
	host := component.current()
	if host == nil || host.enclaveDial == nil {
		return nil, self.sshNoRoute("no way to dial an enclave")
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil {
		return nil, self.sshNoRoute("no store of the enclaves' settings")
	}
	place, err := store.place()
	if err != nil || place == nil || place.sidecarId != local.device {
		return nil, self.sshNoRoute("no vault to read the enclaves' settings in")
	}
	scope, err := self.sshCommandScope(ctx, place.memberId)
	if err != nil || scope == nil || scope.owner.identity.SidecarId != local.device || scope.state.NetworkId() != local.network {
		return nil, self.sshNoRoute("the member's scope does not stand")
	}
	id, err := store.ResolveName(ctx, name)
	if err != nil || id == (Id{}) {
		return nil, self.sshNoRoute("no enclave of that name")
	}
	read, err := store.readAt(ctx, place, id)
	if err != nil || read == nil || read.File == nil || read.Version == 0 || read.base != read.Version || len(read.PassedOver) != 0 || len(read.File.Incarnations) == 0 {
		return nil, self.sshNoRoute("the enclave's settings do not stand")
	}
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	if last == nil || last.SidecarId == nil || *last.SidecarId == (Id{}) || *last.SidecarId == local.device {
		return nil, self.sshNoRoute("it has no incarnation to reach")
	}
	target := RemoteHarnessTarget{
		Name: "enclave:" + name, CallerId: local.device, NetworkId: local.network, MemberId: place.memberId, EnclaveId: id,
		Incarnation: last.Incarnation, writer: *last.SidecarId, scope: scope, scopeLock: new(sync.Mutex),
	}
	verifier, err := self.EnclaveVerifier()
	if err != nil || verifier == nil {
		return nil, self.sshNoRoute("nothing verifies an enclave")
	}
	instance, err := sshEnclaveFromSettings(read.File, target, verifier.formats)
	if err != nil {
		return nil, self.sshNoRoute("the enclave's settings name no instance")
	}
	key, err := local.registry.HostKey(id, target.writer, instance.keys.GetSshHostPublicKey())
	if err != nil {
		return nil, sshEnclaveRefusal(name, errSshEnclaveHostKey)
	}
	grant := &sshDeviceGrant{login: user, local: local, enclave: instance, source: AclSidecarSubject(local.device), target: target.writer,
		sourceKey: local.signer.PublicKey(), targetKey: key}
	if err := grant.verifyFollowed(ctx); err != nil {
		return nil, sshEnclaveRefusalOf(sshEnclaveRefusal(name, err), self.sshNoRoute("the enclave's grant does not hold"))
	}
	if !target.currentScope() {
		return nil, self.sshNoRoute("the enclave's scope moved")
	}
	return &sshCommandRoute{core: self, host: host, target: target, grant: grant, read: read}, nil
}

// Whether the target holds: under the configuration the route was made under, or under a later one that still enrolls
// this device and admits the enclave, for a caller that compares what else its command rests on.
func (self *sshCommandRoute) holds() bool {
	if self.later {
		return self.target.standing()
	}
	return self.target.currentScope()
}

// A second session, a newer grant and another setting with the same
// name are each distinct. Never refresh a route by following its name.
func (self *sshCommandRoute) current(ctx context.Context) bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	if ctx.Err() != nil || self.grant.verifyFollowed(ctx) != nil || !self.holds() {
		return false
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self.core, remoteHarnessComponentName)
	if err != nil || component.current() != self.host {
		return false
	}
	store, err := self.core.EnclaveSettingsStore()
	if err != nil || store == nil {
		return false
	}
	place, err := store.place()
	if err != nil || place == nil || place.memberId != self.target.MemberId || place.sidecarId != self.target.CallerId {
		return false
	}
	latest, err := store.readAt(ctx, place, self.target.EnclaveId)
	return err == nil && latest != nil && latest.File != nil && latest.Version != 0 && latest.base == latest.Version && len(latest.PassedOver) == 0 &&
		latest.vaultId == self.read.vaultId && latest.Version == self.read.Version && latest.base == self.read.base &&
		latest.WriterSidecarId == self.read.WriterSidecarId && self.holds() && self.grant.verifyFollowed(ctx) == nil
}

// Pin both sides of the authenticated exchange to the reviewed
// credentials. Refuse an otherwise valid re-registration in between.
func (self *sshCommandRoute) matches(grant *sshDeviceGrant) bool {
	return grant != nil && grant.enclave != nil && grant.login == self.grant.login &&
		grant.enclave.id == self.target.EnclaveId && grant.enclave.incarnation == self.target.Incarnation &&
		grant.target == self.target.writer && grant.source.Id == self.target.CallerId &&
		bytes.Equal(grant.sourceKey.Marshal(), self.grant.sourceKey.Marshal()) &&
		bytes.Equal(grant.targetKey.Marshal(), self.grant.targetKey.Marshal()) &&
		bytes.Equal(grant.loginRule, self.grant.loginRule)
}

// The transport consumes the private stream directly. Any attempt to
// hand it back as a management session is an invalid result.
func (self *sshCommandRoute) invoke(ctx context.Context, client *sshCommandClient) error {
	if client == nil || client.current == nil || client.op.user != self.grant.login || !client.current() || !self.current(ctx) {
		return ErrSshCommandRefused
	}
	client.matches = self.matches
	if client.op.operation != "shell" {
		client.shared = self.host.commands
	}
	ctx = client.dial(ctx, self.target.writer)
	args, err := self.core.openSshEnclaveHarness(ctx, self.target, Id{}, client.origin, false, self.host.enclaveDial)
	if err != nil {
		// the caller hears little of it, so what refused is for this device's own log
		if self.core.log != nil {
			self.core.log.Infof("[ssh]a session with enclave %s did not open: %v", self.target.EnclaveId, sshEnclaveLogged(err))
		}
		return sshEnclaveRefusalOf(sshEnclaveRefusal(self.target.Name, err), fmt.Errorf("%w: %w", ErrSshCommandRefused, err))
	}
	if args != nil || !client.current() || !self.current(ctx) {
		return ErrSshCommandRefused
	}
	return nil
}
