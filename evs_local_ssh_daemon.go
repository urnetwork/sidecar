//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's git ssh listener (§11.11's Binding; owner decisions 84, 130; D-TRUST-8): one front, on
// DaemonLocalGitSsh's port, for the mounts of every network the daemon hosts (evs_local_ssh.go).
//
//	opens     once a person mounted a directory themselves and another device of its network that may read the repo has a
//	          registered SSH key: a port that could admit nobody stays closed. A daemon that waits for the first such key
//	          opens as its follower applies the entry that brings it. An agent's mount opens nothing and isn't served
//	where     every interface unless --listen or ur mount listen narrows it, as git's http; ssh carries its own encryption
//	          everywhere
//	host key  the first served network's, which `ur mount` prints for the client's known_hosts
//	who       a device's own SSH key as the verified config holds it (KeyRegister, purpose ssh; ssh_keys.go), live, of a
//	          standing sidecar, never a member's sshsig key, which authenticates nothing. A fetch needs a device that may
//	          read the repo now. A push is signed by this device as its own, so it needs a member device of this device's
//	          own member, and both may write: no other person's key ever has this device sign. This device itself must
//	          read the repo still. The config is asked again as each command starts, and of what runs at each entry the
//	          follower applies and each Local.GitSshRecheckInterval, for a right that ends by its time: a revoked
//	          device's push held open ends, and its connection closes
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
	// No hosted network has a directory that its person mounted, so git's ssh listener stays closed.
	ErrDaemonGitSshNoMount = errors.New("git ssh: nobody mounted a repo for a directory themselves")
	// No other device that may read a mounted repo has a registered SSH key, so git's ssh listener stays closed.
	ErrDaemonGitSshNoKey = errors.New("git ssh: no other device that may read a mounted repo has registered its SSH key")
)

// Whom git's ssh front admits, as running's verified config says.
type daemonGitSshRights interface {
	// Whether key may run service on repoId's mount now.
	allowed(ctx context.Context, running *Sidecar, key ssh.PublicKey, service string, repoId Id) error
	// Whether another device of running's network could fetch one of repoIds with its registered key.
	expected(running *Sidecar, repoIds []Id) bool
	// Calls changed once it follows running's config, and after each entry it applies, a later config in its place
	// included, and each time a right may have ended, until ctx ends.
	follow(ctx context.Context, running *Sidecar, changed func())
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
	front     *EvsGitSshFront
	hostKey   ssh.Signer
	// the mounts whose network's config a goroutine follows
	followed map[*EvsMounts]bool
	// closed once the listener opened
	opened chan struct{}
	// ends the listener and what it serves
	end func()
	// SetGitListen's addresses, empty for the daemon's own
	listen []string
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
	held := &DaemonGitSsh{
		daemon: self, ctx: self.ctx, rights: daemonGitSshConfigRights{recheckInterval: self.settings.Local.GitSshRecheckInterval},
		followed: map[*EvsMounts]bool{}, opened: make(chan struct{}),
	}
	self.gitSsh = held
	return held
}

// Serves running's mounts beside the other networks', opening the listener at the first directory that a person mounted
// and that another device could fetch with its registered key; a later call answers the listener already open.
// ErrDaemonGitSshNoMount while there is none, and ErrDaemonGitSshNoKey while no device could, each leaving the
// port closed; after the second the front opens by itself once a key is registered.
func (self *DaemonGitSsh) Serve(running *Sidecar, mounts *EvsMounts) (*DaemonGitSshStatus, error) {
	self.startLock.Lock()
	defer self.startLock.Unlock()
	self.keep(running, mounts)
	self.followKeys(running, mounts)
	return self.serveWithLock()
}

// Serve, under startLock, for the networks kept.
func (self *DaemonGitSsh) serveWithLock() (*DaemonGitSshStatus, error) {
	if status := self.status(); status != nil {
		return status, nil
	}
	networks := self.standing()
	if len(networks) == 0 || !self.anyMount() {
		return nil, ErrDaemonGitSshNoMount
	}
	if !slices.ContainsFunc(networks, func(network daemonGitNetwork) bool {
		return self.rights.expected(network.running, network.repoIds())
	}) {
		return nil, ErrDaemonGitSshNoKey
	}
	mounts := networks[0].mounts
	// one that opens at other addresses keeps the host key that its clients know
	hostKey := self.heldHostKey()
	if hostKey == nil {
		var err error
		if hostKey, err = mounts.SshHostKey(); err != nil {
			return nil, err
		}
	}
	listener, err := self.daemon.LocalListen(&DaemonLocalListenArgs{Service: DaemonLocalGitSsh, Listen: self.listenAddresses()})
	if err != nil {
		return nil, err
	}
	front := newEvsGitSshFront(&EvsGitSshFrontArgs{
		Mounts: mounts, Listener: listener, HostKey: hostKey, AuthorizedKey: self.authorizedKey, Allowed: self.allowed,
	}, func(repoId Id) (*EvsMounts, *EvsLocalRepo, bool) {
		network, mount, ok := self.mountOf(repoId)
		return network.mounts, mount, ok
	}, evsGitSshBounds{
		handshakeTimeout: mounts.client.settings.RequestTimeout,
		connMaxCount:     self.daemon.settings.Local.GitSshConnCount,
		sessionMaxCount:  self.daemon.settings.Local.GitSshSessionCount,
	})
	stop := context.AfterFunc(self.ctx, func() {
		front.Close()
	})
	go front.Serve(self.ctx)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listener, self.front, self.hostKey = listener, front, hostKey
		self.end = func() {
			stop()
			front.Close()
		}
		close(self.opened)
	}()
	return self.status(), nil
}

// The host key of the listener that opened, nil before the first.
func (self *DaemonGitSsh) heldHostKey() ssh.Signer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hostKey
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

// Follows running's config for as long as mounts' evs client stands: each change opens the front if it can open now, and
// has an open one ask again what its connections may still run. Once per registry of mounts.
func (self *DaemonGitSsh) followKeys(running *Sidecar, mounts *EvsMounts) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.followed[mounts] || self.ctx.Err() != nil || mounts.workerCtx.Err() != nil {
		return
	}
	self.followed[mounts] = true
	ctx, cancel := context.WithCancel(self.ctx)
	stop := context.AfterFunc(mounts.workerCtx, cancel)
	changed := make(chan struct{}, 1)
	go self.rights.follow(ctx, running, func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	go func() {
		defer func() {
			stop()
			cancel()
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.followed, mounts)
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case <-changed:
			}
			if front := self.openFront(); front != nil {
				front.Recheck(ctx)
				continue
			}
			if _, err := self.Serve(running, mounts); err != nil && !errors.Is(err, ErrDaemonGitSshNoKey) && !errors.Is(err, ErrDaemonGitSshNoMount) {
				self.daemon.log.Warningf("[git]ssh did not open: %v", err)
			}
		}
	}()
}

// The open front, nil while the port is closed.
func (self *DaemonGitSsh) openFront() *EvsGitSshFront {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.front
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
type daemonGitSshConfigRights struct {
	// how often a right may be found to have ended by its time alone, with no entry
	recheckInterval time.Duration
}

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
	// A revocation this device was told of counts before it is followed: the registry answers nothing until then. So
	// nothing is refused under a config that is on its way either: another entry may come right behind the one waited for,
	// and a refusal here ends a fetch or a push that runs.
	return sshCheckFollowed(ctx, registry.client, running.settings.Ssh, func() error {
		return registry.gitAllowed(host, key, service, repoId)
	})
}

// See daemonGitSshRights.
func (self daemonGitSshConfigRights) expected(running *Sidecar, repoIds []Id) bool {
	registry, host, ok := self.registry(running)
	return ok && registry.gitExpected(host, repoIds)
}

// See daemonGitSshRights.
func (self daemonGitSshConfigRights) follow(ctx context.Context, running *Sidecar, changed func()) {
	var authority SidecarAuthority
	remove := func() {}
	defer func() { remove() }()
	for ctx.Err() == nil {
		// read before the authority, which a follower's change replaces
		var followerChanged <-chan struct{}
		if follower := running.ConfigFollower(); follower != nil {
			_, followerChanged = follower.state.Get()
		}
		if current := running.authority(); current != authority {
			remove()
			authority, remove = current, func() {}
			if authority != nil {
				remove = authority.AddEntryCallback(func(*SidecarAuthorityEntry) { changed() })
			}
		}
		changed()
		var recheck <-chan time.Time
		if 0 < self.recheckInterval {
			recheck = running.clock.After(self.recheckInterval)
		}
		select {
		case <-ctx.Done():
		case <-followerChanged:
		case <-recheck:
		}
	}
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
