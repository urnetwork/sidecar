//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The holder discovery scan's cursor and identity reads, each backed by sealed scratch.
type storageJoinListSource interface {
	storageJoinListPage(context.Context, *SocketListenersArgs, SidecarStore) (*Blob, error)
	storageJoinListIdentity(context.Context, Id, SidecarStore) (*Blob, error)
}

// The counters shown by holder discovery and the first live entry of each network holder.
type storageJoinListing struct {
	entries        map[Id]storageJoinListHolder
	networkEntries int
	islandEntries  int
}

// The winning row and the exact key that verified its registration. The key stays in
// the checked identity's sealed scratch until this holder's log is read.
type storageJoinListHolder struct {
	storageJoinListRow
	key BlobSource
}

// Starts a listing before any holder has been selected.
func newStorageJoinListing() *storageJoinListing {
	return &storageJoinListing{entries: map[Id]storageJoinListHolder{}}
}

// A discovery read always supplies the holder's key. Only a legacy restart, which
// has a saved join instead of a live registration, can read without a listed key.
// The listing's entries are the live registrations of the network's storage alone (offer).
func (self storageJoinListHolder) listener() (*SocketListenerInfo, error) {
	if self.key == nil || self.key.Size() != bridge.SigningPublicKeyByteCount {
		return nil, storageJoinRefused("the listing names no holder key")
	}
	key := make([]byte, bridge.SigningPublicKeyByteCount)
	if _, err := self.key.ReadAt(key, 0); err != nil {
		return nil, err
	}
	// offer keeps the live rows of network holders alone
	return &SocketListenerInfo{
		SidecarId: self.sidecarId, AppMode: SocketStoreAppModeNetwork, StoreGenesis: self.genesis[:], Serving: true, IdentityPublicKey: key,
	}, nil
}

// Expands the fields that the legacy in-process listing seam and the signed page both use.
func storageJoinListingRow(sidecarId Id, mode string, genesis []byte, live bool, order uint64) storageJoinListRow {
	row := storageJoinListRow{sidecarId: sidecarId, order: order}
	switch mode {
	case SocketStoreAppModeIsland:
		row.flags = storageJoinListIsland
	case SocketStoreAppModeNetwork:
		row.flags = storageJoinListNetwork
		if live && len(genesis) == len(row.genesis) {
			row.flags |= storageJoinListLive
			copy(row.genesis[:], genesis)
		}
	}
	return row
}

// Counts the registration and keeps the first live listing of each holder in cursor order.
func (self *storageJoinListing) offer(localId Id, row storageJoinListRow, key BlobSource) {
	switch {
	case row.sidecarId == localId:
	case row.flags&storageJoinListIsland != 0:
		self.islandEntries++
	case row.flags&storageJoinListNetwork != 0:
		self.networkEntries++
		if row.flags&storageJoinListLive != 0 {
			if previous, found := self.entries[row.sidecarId]; !found || row.order < previous.order {
				self.entries[row.sidecarId] = storageJoinListHolder{storageJoinListRow: row, key: key}
			}
		}
	}
}

// Finds authenticated evs/store candidates on the attached sockets generation, with the identities that cache has checked.
func (self *Sidecar) storageJoinDiscover(ctx context.Context, networkId, localId Id, cache *storageJoinListCache) (*storageJoinListing, error) {
	component := self.socketComponent()
	if component == nil || component.networkId != networkId {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	generation, _, labels := component.current()
	if generation == nil || generation.sidecarApi == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	query, err := socketListenersQueryOf(&SocketAddress{Name: SocketStoreName}, networkId, labels, component.currentKeyRing())
	if err != nil {
		return nil, err
	}
	store, storeNetworkId, err := self.storageStateStore()
	if err != nil {
		return nil, err
	}
	if storeNetworkId != networkId {
		return nil, ErrSidecarAnchorMismatch
	}
	var settings *SidecarSocketListenersSettings
	if component.settings != nil {
		settings = component.settings.Listeners
	}
	if current := weak.Make(component); current != cache.component {
		cache.close()
		cache.component = current
	}
	return cache.discover(ctx, generation.sidecarApi, query, store, component.format, settings, localId, component.clock.Now)
}

// Follows the existing list limits and accepts earlier complete pages when a subsequent page is unavailable.
func (self *storageJoinListCache) discover(ctx context.Context, source storageJoinListSource, query *socketListenersQuery, store SidecarStore,
	format *SocketFormatSettings, settings *SidecarSocketListenersSettings, localId Id, now func() time.Time,
) (*storageJoinListing, error) {
	if settings == nil {
		settings = DefaultSidecarSocketListenersSettings()
	}
	if format == nil {
		format = DefaultSocketFormatSettings()
	}
	if self.networkId != query.networkId {
		self.close()
		self.networkId = query.networkId
	}
	self.expire(now())
	seen := newStorageJoinListIndex(store)
	defer seen.close()
	identities := map[Id]storageJoinListIdentity{}
	defer self.keep(identities, settings.IdentityMaxCount)
	var order uint64
	args := &SocketListenersArgs{Name: query.name, NameToken: query.nameToken}
	for pageIndex := 0; pageIndex < settings.PageMaxCount; pageIndex++ {
		body, err := source.storageJoinListPage(ctx, args, store)
		var page *storageJoinListenerPage
		if err == nil && body == nil {
			err = ErrSidecarApiReply
		}
		if err == nil {
			page, err = readStorageJoinListenerPage(body, format)
			if err == nil && page.refusal != nil {
				err = socketFindError(page.refusal)
			}
		}
		if err != nil {
			if body != nil {
				body.Close()
			}
			if pageIndex == 0 {
				return nil, err
			}
			break
		}
		err = visitStorageJoinListenerPage(page, format, func(entry *SocketListenersEntry) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry == nil || entry.SidecarId == nil {
				return nil
			}
			sidecarId := Id(*entry.SidecarId)
			identity, found := identities[sidecarId]
			if !found && len(identities) < settings.IdentityMaxCount {
				identity = self.take(ctx, source, store, query.networkId, sidecarId, settings.IdentityKeepTimeout, now)
				identities[sidecarId] = identity
			}
			if sidecarId == (Id{}) || entry.ListenerClientId == nil || entry.ListenId == nil ||
				Id(*entry.ListenerClientId) == (Id{}) || Id(*entry.ListenId) == (Id{}) || len(entry.Claim) == 0 {
				return nil
			}
			clientId := Id(*entry.ListenerClientId)
			key, err := storageJoinListIdentityKey(identity.checked, clientId)
			if err != nil {
				return err
			}
			if key != nil && socketListenerClaimHolds(entry, query, key) {
				row := storageJoinListingRow(sidecarId, entry.AppMode, entry.StoreGenesis, entry.Serving && !entry.Draining, order)
				row.clientId = clientId
				order++
				return seen.add(row)
			}
			return nil
		})
		body.Close()
		if err != nil {
			return nil, err
		}
		if page.cursor == "" {
			break
		}
		args.Cursor = page.cursor
	}
	listing := newStorageJoinListing()
	if err := seen.visit(func(row storageJoinListRow) {
		identity := identities[row.sidecarId]
		listing.offer(localId, row, BlobSection(identity.checked, 0, bridge.SigningPublicKeyByteCount))
	}); err != nil {
		return nil, err
	}
	return listing, nil
}

// Reads the validated array again, applying one authenticated selection at a time.
func visitStorageJoinListenerPage(page *storageJoinListenerPage, format *SocketFormatSettings, visit func(*SocketListenersEntry) error) error {
	wire := openStorageJoinListWire(page.entries)
	defer wire.input.Close()
	if err := wire.ReadArray(func() error {
		entry, err := readStorageJoinListener(wire, format)
		if err != nil {
			return err
		}
		return visit(entry)
	}); err != nil {
		return err
	}
	return wire.End()
}
