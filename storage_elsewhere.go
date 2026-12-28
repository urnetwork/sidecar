//go:build !sidecar_http && !ios_extension

// Which other devices of the network are known to have a store of their own. Each brings its files into the network's new store by
// its person's yes there (storage_join_page.go; owner decision 1593), and until then goes on with its own, so the one that would
// hold the store is told whom that is before anything is signed. A designation is refused beside them only where nothing brings a
// device's files over (bringsIslands; decision 1460). Known are:
//
//	paired  the devices that this device's own log admits as a pair's other side (bit 5): each has a log of its own
//	live    the devices that listen now for a pair or for a paired device, by api's list of them (evs/store, marked
//	        island)
//
// A device that is neither, or a list that can't be read, says nothing: `ur indexer add --store` tells the person so before
// they answer.

package sidecar

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// How long the list of live devices is waited for.
const storesElsewhereListTimeout = 10 * time.Second

// The refusal of a designation (config_indexer.go) is on legs that don't have this file, so it asks through a variable.
func init() {
	storesElsewhere = func(self *Sidecar, ctx context.Context) []*StoreElsewhere {
		if self.StorageMigrations().bringsIslands() {
			return nil
		}
		return self.StoresElsewhere(ctx)
	}
}

// The other devices known to have a store of their own, by name.
func (self *Sidecar) StoresElsewhere(ctx context.Context) []*StoreElsewhere {
	identity := self.currentIdentity()
	if limits, known := self.StorageLimits(); identity == nil || known && storageLimitsStoreTier(limits) != storageTierCommunity {
		// a hosted store is everybody's, and nobody holds one instead of it
		return nil
	}
	// by device, whether it's paired with this one
	found := map[Id]bool{}
	if state, err := self.verifiedConfigState(); err == nil {
		nowMs := self.clock.Now().UnixMilli()
		for sidecarId, row := range state.sidecars {
			if _, standing := state.standingSidecar(sidecarId, nowMs); standing && configRowPaired(row) {
				found[sidecarId] = true
			}
		}
	}
	listeners, err := self.listStores(ctx)
	if err != nil {
		self.log.Infof("[storage]the network's stores were not listed: %s", err)
	}
	if listeners != nil {
		for _, listener := range listeners.Listeners {
			if listener != nil && listener.AppMode == SocketStoreAppModeIsland {
				found[listener.SidecarId] = found[listener.SidecarId]
			}
		}
	}
	delete(found, identity.SidecarId)
	if len(found) == 0 {
		return nil
	}
	names := self.deviceNames()
	stores := []*StoreElsewhere{}
	for sidecarId, paired := range found {
		stores = append(stores, &StoreElsewhere{SidecarId: sidecarId, Name: names[sidecarId], Paired: paired})
	}
	slices.SortFunc(stores, func(a *StoreElsewhere, b *StoreElsewhere) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), a.SidecarId.Cmp(b.SidecarId))
	})
	return stores
}

// The live listeners of evs/store, as the join lists them.
func (self *Sidecar) listStores(ctx context.Context) (*SocketListeners, error) {
	ctx, cancel := context.WithTimeout(ctx, storesElsewhereListTimeout)
	defer cancel()
	join := self.storageJoin()
	join.stateLock.Lock()
	list := join.list
	join.stateLock.Unlock()
	if list != nil {
		return list(ctx)
	}
	address, err := ParseSocketAddress(SocketStoreName)
	if err != nil {
		return nil, err
	}
	return self.ListSocketListeners(ctx, address)
}
