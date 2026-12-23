//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's git ssh listener (§11.11's Binding; owner decisions 84, 130; D-TRUST-8): one front, on
// DaemonLocalGitSsh's port, for the mounts of every network the daemon hosts (evs_local_ssh.go).
//
//	opens     once a mount names a directory and another device of its network that may read the repo has a registered
//	          SSH key: a port that could admit nobody stays closed. A daemon that waits for the first such key opens as
//	          its follower applies the entry that brings it
//	where     every interface unless --listen narrows it, as git's http; ssh carries its own encryption everywhere
//	host key  the first served network's, which `ur mount` prints for the client's known_hosts
//	who       a device's own SSH key as the verified config holds it (KeyRegister, purpose ssh; ssh_keys.go), live, of a
//	          standing sidecar, never a member's sshsig key, which authenticates nothing. A fetch needs a device that may
//	          read the repo now. A push is signed by this device as its own, so it needs a member device of this device's
//	          own member, and both may write: no other person's key ever has this device sign. This device itself must
//	          read the repo still. The config is asked again as each command starts
//	ends      with the daemon; a network's mounts leave with its evs client
//
// Desktop legs only. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	// No hosted network has a mount that names a directory, so git's ssh listener stays closed.
	ErrDaemonGitSshNoMount = errors.New("git ssh: no repo is mounted for a directory")
	// No other device that may read a mounted repo has a registered SSH key, so git's ssh listener stays closed.
	ErrDaemonGitSshNoKey = errors.New("git ssh: no other device that may read a mounted repo has registered its SSH key")
)

// Whom git's ssh front admits, as running's verified config says.
type daemonGitSshRights interface {
	// Whether key may run service on repoId's mount now.
	allowed(ctx context.Context, running *Sidecar, key ssh.PublicKey, service string, repoId Id) error
	// Whether another device of running's network could fetch one of repoIds with its registered key.
	expected(running *Sidecar, repoIds []Id) bool
	// Calls changed after each entry running's config applies; the answer removes it, nil while no config stands.
	follow(running *Sidecar, changed func()) func()
}

// The daemon's git ssh front and its listener: see the file header.
type DaemonGitSsh struct {
	daemonGitNetworks
	daemon *Daemon
	ctx    context.Context
	rights daemonGitSshRights
	// held across a whole Serve, which binds a port, so two never open two listeners; a lock of its own, never
	// stateLock, since it is held across that I/O
	startLock sync.Mutex

	stateLock sync.Mutex
	listener  *DaemonLocalListener
	hostKey   ssh.Signer
	// the Sidecars whose config a goroutine follows for a first key
	followed map[*Sidecar]bool
	// closed once the listener opened
	opened chan struct{}
}

// Where git's ssh serves.
type DaemonGitSshStatus struct {
	DaemonLocalListenerStatus
	// The host key's known_hosts line, its type and base64.
	HostKey string
}

// The daemon's git ssh front, made on first use, listening once Serve is given a mount and a device could use it.
func (self *Daemon) GitSsh() *DaemonGitSsh {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held, ok := self.gitSsh.(*DaemonGitSsh); ok {
		return held
	}
	held := &DaemonGitSsh{daemon: self, ctx: self.ctx, rights: daemonGitSshConfigRights{}, followed: map[*Sidecar]bool{}, opened: make(chan struct{})}
	self.gitSsh = held
	return held
}

// Serves running's mounts beside the other networks', opening the listener at the first mount that names a directory
// and that another device could fetch with its registered key; a later call answers the listener already open.
// ErrDaemonGitSshNoMount while no mount names one, and ErrDaemonGitSshNoKey while no device could, each leaving the
// port closed; after the second the front opens by itself once a key is registered.
func (self *DaemonGitSsh) Serve(running *Sidecar, mounts *EvsMounts) (*DaemonGitSshStatus, error) {
	self.startLock.Lock()
	defer self.startLock.Unlock()
	self.keep(running, mounts)
	if status := self.status(); status != nil {
		return status, nil
	}
	if !self.anyMount() {
		return nil, ErrDaemonGitSshNoMount
	}
	// followed before the keys are read, so one registered in between opens the port
	self.followKeys(running, mounts)
	if !slices.ContainsFunc(self.standing(), func(network daemonGitNetwork) bool {
		return self.rights.expected(network.running, network.repoIds())
	}) {
		return nil, ErrDaemonGitSshNoKey
	}
	hostKey, err := mounts.SshHostKey()
	if err != nil {
		return nil, err
	}
	listener, err := self.daemon.LocalListen(&DaemonLocalListenArgs{Service: DaemonLocalGitSsh})
	if err != nil {
		return nil, err
	}
	front := newEvsGitSshFront(&EvsGitSshFrontArgs{
		Mounts: mounts, Listener: listener, HostKey: hostKey, AuthorizedKey: self.authorizedKey, Allowed: self.allowed,
	}, func(repoId Id) (*EvsMounts, *EvsLocalRepo, bool) {
		network, mount, ok := self.mountOf(repoId)
		return network.mounts, mount, ok
	}, mounts.client.settings.RequestTimeout, self.daemon.settings.Local.GitSshConnCount)
	context.AfterFunc(self.ctx, func() {
		front.Close()
	})
	go front.Serve(self.ctx)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listener, self.hostKey = listener, hostKey
		close(self.opened)
	}()
	return self.status(), nil
}

// Where the open listener serves, nil while it is closed.
func (self *DaemonGitSsh) status() *DaemonGitSshStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listener == nil {
		return nil
	}
	return &DaemonGitSshStatus{DaemonLocalListenerStatus: self.listener.status(), HostKey: EvsGitSshHostKeyLine(self.hostKey)}
}

// Tries Serve again after each entry running's config applies, until the front is open or the network's evs client
// closes. Once per Sidecar at a time.
func (self *DaemonGitSsh) followKeys(running *Sidecar, mounts *EvsMounts) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.followed[running] {
		return
	}
	changed := make(chan struct{}, 1)
	remove := self.rights.follow(running, func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	if remove == nil {
		return
	}
	self.followed[running] = true
	go func() {
		defer func() {
			remove()
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.followed, running)
		}()
		for {
			select {
			case <-self.ctx.Done():
				return
			case <-mounts.workerCtx.Done():
				return
			case <-changed:
			}
			_, err := self.Serve(running, mounts)
			if err == nil {
				return
			}
			if !errors.Is(err, ErrDaemonGitSshNoKey) && !errors.Is(err, ErrDaemonGitSshNoMount) {
				self.daemon.log.Warningf("[git]ssh did not open: %v", err)
				return
			}
		}
	}()
}

// The sidecar, an empty label, for a key that may fetch one of the mounts now.
func (self *DaemonGitSsh) authorizedKey(key ssh.PublicKey) (string, bool) {
	for _, network := range self.standing() {
		for _, repoId := range network.repoIds() {
			if self.rights.allowed(self.ctx, network.running, key, daemonGitUploadPack, repoId) == nil {
				return "", true
			}
		}
	}
	return "", false
}

// Whether key may run service on the mount of repoId, by the config of the network that holds it.
func (self *DaemonGitSsh) allowed(ctx context.Context, key ssh.PublicKey, service string, repoId Id) error {
	network, _, ok := self.mountOf(repoId)
	if !ok {
		return ErrSshDeviceKeyRefused
	}
	return self.rights.allowed(ctx, network.running, key, service, repoId)
}

// The rights a Sidecar's verified config gives its network's registered device keys.
type daemonGitSshConfigRights struct{}

// The registry of running's verified config and running's own device; false while none stands.
func (self daemonGitSshConfigRights) registry(running *Sidecar) (*SshKeyRegistry, Id, bool) {
	identity := running.Identity()
	authority, ok := running.authority().(*ConfigAuthority)
	if !ok || authority == nil || authority.client == nil || identity == nil || authority.client.NetworkId() != identity.NetworkId {
		return nil, Id{}, false
	}
	return NewSshKeyRegistry(authority.client), identity.SidecarId, true
}

// See daemonGitSshRights.
func (self daemonGitSshConfigRights) allowed(ctx context.Context, running *Sidecar, key ssh.PublicKey, service string, repoId Id) error {
	registry, host, ok := self.registry(running)
	if !ok || running.settings == nil {
		return ErrSshDeviceKeyRefused
	}
	// a revocation this device was told of counts before it is followed: the registry answers nothing until then
	sshFollowConfig(ctx, registry.client, running.settings.Ssh)
	return registry.gitAllowed(host, key, service, repoId)
}

// See daemonGitSshRights.
func (self daemonGitSshConfigRights) expected(running *Sidecar, repoIds []Id) bool {
	registry, host, ok := self.registry(running)
	return ok && registry.gitExpected(host, repoIds)
}

// See daemonGitSshRights.
func (self daemonGitSshConfigRights) follow(running *Sidecar, changed func()) func() {
	registry, _, ok := self.registry(running)
	if !ok {
		return nil
	}
	return registry.client.AddEntryCallback(func(*SidecarAuthorityEntry) { changed() })
}

// Whether the device that registered key may run service, git-upload-pack or git-receive-pack, on the mount host holds
// of repoId (the file header's who row).
func (self *SshKeyRegistry) gitAllowed(host Id, key ssh.PublicKey, service string, repoId Id) error {
	public, ok := sshPlainDeviceKey(key)
	if !ok {
		return ErrSshDeviceKeyRefused
	}
	state, at := self.current()
	if state == nil {
		return ErrSshDeviceKeyRefused
	}
	device, ok := sshRegisteredOwner(state, public, at)
	if !ok {
		return ErrSshDeviceKeyRefused
	}
	acl, err := state.Acl()
	if err != nil {
		return ErrSshDeviceKeyRefused
	}
	holds := func(sidecarIds []Id) bool {
		return slices.Contains(sidecarIds, host) && slices.Contains(sidecarIds, device)
	}
	if !holds(acl.RepoReaders(repoId, time.UnixMilli(at))) {
		return ErrSshDeviceKeyRefused
	}
	switch service {
	case daemonGitUploadPack:
	case daemonGitReceivePack:
		hostRow, deviceRow := state.SidecarRow(host), state.SidecarRow(device)
		hostMember, _ := configRowMember(hostRow)
		deviceMember, _ := configRowMember(deviceRow)
		if !configRowMemberDevice(hostRow) || !configRowMemberDevice(deviceRow) || hostMember != deviceMember ||
			!holds(acl.RepoWriters(repoId, time.UnixMilli(at))) {
			return ErrSshDeviceKeyRefused
		}
	default:
		return ErrSshDeviceKeyRefused
	}
	if sshKeyConfigState(self.client) != state {
		return ErrSshDeviceKeyRefused
	}
	return nil
}

// Whether a device other than host has a live registered key and may read one of repoIds, which host reads too.
func (self *SshKeyRegistry) gitExpected(host Id, repoIds []Id) bool {
	state, at := self.current()
	if state == nil {
		return false
	}
	devices := map[Id]bool{}
	for _, key := range state.keys {
		if device, live := sshKeyRowOwner(state, key, at); live && device != host {
			devices[device] = true
		}
	}
	acl, err := state.Acl()
	if err != nil || len(devices) == 0 {
		return false
	}
	for _, repoId := range repoIds {
		readers := acl.RepoReaders(repoId, time.UnixMilli(at))
		if slices.Contains(readers, host) && slices.ContainsFunc(readers, func(reader Id) bool { return devices[reader] }) {
			return true
		}
	}
	return false
}
