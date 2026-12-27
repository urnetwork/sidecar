//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The hosted networks whose mounts git's two daemon fronts serve (evs_local_http_daemon.go, evs_local_ssh_daemon.go), and
// which of them: those that a person mounted for a directory themselves (EvsLocalRepo.Served). A port that other computers
// reach is the person's to open, so an agent's mount opens none, now or as a later daemon loads the records, and is served
// by none that a person's opened. git on this computer has it by its ur:// address all the same.

package sidecar

import "sync"

// One hosted network's mounts, with the Sidecar that serves them: its device certificate off loopback over http, its
// verified config's keys over ssh.
type daemonGitNetwork struct {
	running *Sidecar
	mounts  *EvsMounts
}

// The networks one front serves. Safe for concurrent use.
type daemonGitNetworks struct {
	networksLock sync.Mutex
	networks     []*daemonGitNetwork
}

// Keeps running's mounts, in place of an earlier registry of the same Sidecar.
func (self *daemonGitNetworks) keep(running *Sidecar, mounts *EvsMounts) {
	self.networksLock.Lock()
	defer self.networksLock.Unlock()
	for _, network := range self.networks {
		if network.running == running {
			network.mounts = mounts
			return
		}
	}
	self.networks = append(self.networks, &daemonGitNetwork{running: running, mounts: mounts})
}

// The networks whose evs clients stand, the closed ones forgotten.
func (self *daemonGitNetworks) standing() []daemonGitNetwork {
	self.networksLock.Lock()
	defer self.networksLock.Unlock()
	kept := self.networks[:0]
	standing := []daemonGitNetwork{}
	for _, network := range self.networks {
		if network.mounts.workerCtx.Err() != nil {
			continue
		}
		kept = append(kept, network)
		standing = append(standing, *network)
	}
	clear(self.networks[len(kept):])
	self.networks = kept
	return standing
}

// The repos of a network's mounts that the fronts serve: an implicit one has no listener (§11.11).
func (self *daemonGitNetwork) repoIds() []Id {
	repoIds := []Id{}
	for _, mount := range self.mounts.List() {
		if mount.Served() {
			repoIds = append(repoIds, mount.RepoId)
		}
	}
	return repoIds
}

// Whether the fronts have any mount to serve.
func (self *daemonGitNetworks) anyMount() bool {
	for _, network := range self.standing() {
		if 0 < len(network.repoIds()) {
			return true
		}
	}
	return false
}

// The mount of repoId that the fronts serve, and its network; false for none.
func (self *daemonGitNetworks) mountOf(repoId Id) (daemonGitNetwork, *EvsLocalRepo, bool) {
	for _, network := range self.standing() {
		if mount, ok := network.mounts.Get(repoId); ok && mount.Served() {
			return network, mount, true
		}
	}
	return daemonGitNetwork{}, nil, false
}
