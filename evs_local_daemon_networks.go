//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The hosted networks whose mounts git's two daemon fronts serve (evs_local_http_daemon.go, evs_local_ssh_daemon.go).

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

// The repos of a network's mounts that name a directory: an implicit one has no listener (§11.11).
func (self *daemonGitNetwork) repoIds() []Id {
	repoIds := []Id{}
	for _, mount := range self.mounts.List() {
		if mount.Dir != "" {
			repoIds = append(repoIds, mount.RepoId)
		}
	}
	return repoIds
}

// Whether any network's mount names a directory.
func (self *daemonGitNetworks) anyMount() bool {
	for _, network := range self.standing() {
		if 0 < len(network.repoIds()) {
			return true
		}
	}
	return false
}

// The mount of repoId that names a directory, and its network; false for none.
func (self *daemonGitNetworks) mountOf(repoId Id) (daemonGitNetwork, *EvsLocalRepo, bool) {
	for _, network := range self.standing() {
		if mount, ok := network.mounts.Get(repoId); ok && mount.Dir != "" {
			return network, mount, true
		}
	}
	return daemonGitNetwork{}, nil, false
}
