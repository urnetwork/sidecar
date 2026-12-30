//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Several networks per daemon (§5.8, CORE-M6-01; Q-CORE-6, owner decision 23): ur daemon hosts one Sidecar per network,
// every one on the instance's SidecarInstance, so one U opens every network's keychain at once, and none shares a
// client, a root key R_n or an identity key with another: each has its own sidecar_id, R_n, InstanceId, recovery code
// and generation (§5.9, D-CORE-14), and a team network's sidecar is a top-level one (§20.8). A network whose keychain
// fails goes Locked alone, and its neighbors run on; a network's logout closes its Sidecar and leaves the others
// running. Nothing here keeps a cache keyed only by member: a person is unlinkable across networks by any key
// (R-CORE-15), so each Sidecar's state is its own.
//
// A call picks its network by §5.8's rule (daemon_project.go's ResolveNetwork), and a git session by its <net>, both
// among the networks this registry holds. The registry is safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	// A Sidecar is already hosted for the network.
	ErrDaemonNetworkHosted = errors.New("a sidecar of this network is hosted already")
)

// One network a daemon hosts.
type DaemonNetwork struct {
	NetworkId Id
	Sidecar   *Sidecar
}

// Keep cancellation under the registry lock. Component detachment
// follows outside it, since it may call back into the running device.
type daemonEnclaveRegistration interface {
	Close()
	detach()
}

// Hosts sidecar as networkId's, refusing a second Sidecar for a network and a nil one.
func (self *Daemon) AddSidecar(networkId Id, sidecar *Sidecar) error {
	if sidecar == nil || networkId == (Id{}) {
		return fmt.Errorf("%w: a hosted network needs its id and sidecar", ErrDaemonRegistration)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.networkIdSidecars == nil {
		self.networkIdSidecars = map[Id]*Sidecar{}
	}
	if _, ok := self.networkIdSidecars[networkId]; ok {
		return ErrDaemonNetworkHosted
	}
	if err := self.addEnclaveKeeperLocked(networkId, sidecar); err != nil {
		return err
	}
	self.networkIdSidecars[networkId] = sidecar
	self.tellHostedWithLock()
	if sidecar.instance != nil {
		if self.removeBusyChecks == nil {
			self.removeBusyChecks = map[Id]func(){}
		}
		self.removeBusyChecks[networkId] = sidecar.instance.addBusyCheck(self.ownBusy)
	}
	return nil
}

// Stops hosting networkId, answering the Sidecar it hosted, which the caller closes. A network not hosted answers nil.
func (self *Daemon) RemoveSidecar(networkId Id) *Sidecar {
	self.stateLock.Lock()
	sidecar := self.networkIdSidecars[networkId]
	delete(self.networkIdSidecars, networkId)
	self.tellHostedWithLock()
	if remove := self.removeBusyChecks[networkId]; remove != nil {
		remove()
		delete(self.removeBusyChecks, networkId)
	}
	keeper := self.enclaveKeepers[networkId]
	delete(self.enclaveKeepers, networkId)
	if keeper != nil {
		keeper.Close()
	}
	self.stateLock.Unlock()
	if sidecar != nil {
		sidecar.hostedBeside.Store(nil)
	}
	if keeper != nil {
		keeper.detach()
	}
	return sidecar
}

// Shutdown also ends registrations for devices that outlive their
// daemon. Their callers still own the devices and their removal.
func (self *Daemon) stopEnclaveKeepers() {
	self.stateLock.Lock()
	keepers := self.enclaveKeepers
	self.enclaveKeepers = nil
	for _, keeper := range keepers {
		keeper.Close()
	}
	self.stateLock.Unlock()
	for _, keeper := range keepers {
		keeper.detach()
	}
}

// Tells the daemon which Sidecar is in no network and waits for the next login; nil once it joined one, or for none. The
// host owns it. A request is a use of its keychain too, or a daemon that nobody signed in to yet would refuse a login
// under the idle lock (§5.9).
func (self *Daemon) SetWaitingSidecar(sidecar *Sidecar) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.waitingSidecar = sidecar
}

// Every hosted network's Sidecar in network id order, then the one that waits for a login.
func (self *Daemon) runningSidecars() []*Sidecar {
	sidecars := []*Sidecar{}
	for _, network := range self.Sidecars() {
		sidecars = append(sidecars, network.Sidecar)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.waitingSidecar != nil {
		sidecars = append(sidecars, self.waitingSidecar)
	}
	return sidecars
}

// Every hosted network, in network id order.
func (self *Daemon) Sidecars() []DaemonNetwork {
	networks := func() []DaemonNetwork {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		networks := make([]DaemonNetwork, 0, len(self.networkIdSidecars))
		for networkId, sidecar := range self.networkIdSidecars {
			networks = append(networks, DaemonNetwork{NetworkId: networkId, Sidecar: sidecar})
		}
		return networks
	}()
	slices.SortFunc(networks, func(a DaemonNetwork, b DaemonNetwork) int {
		return a.NetworkId.Cmp(b.NetworkId)
	})
	return networks
}

// The Sidecar hosting networkId.
func (self *Daemon) SidecarForNetwork(networkId Id) (*Sidecar, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sidecar, ok := self.networkIdSidecars[networkId]
	return sidecar, ok
}

// The most recently received api Date across hosted networks and the elapsed time since receipt.
// A zero date means none. Compare local receipts on the daemon's monotonic clock, never the server dates.
func (self *Daemon) LastApiTime() (date time.Time, age time.Duration) {
	var latest time.Time
	for _, network := range self.Sidecars() {
		api := network.Sidecar.sidecarApi
		if api == nil {
			continue
		}
		observed, receivedAt := api.lastApiTime()
		if latest.Before(receivedAt) {
			elapsed := api.now().Sub(receivedAt)
			if elapsed >= 0 {
				date, age, latest = observed, elapsed, receivedAt
			}
		}
	}
	return date, age
}
