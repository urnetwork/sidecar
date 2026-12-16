//go:build !sidecar_http && !ios_extension

// Sockets' listeners list on the client (§9.6's listeners list; D-SOCK-21, D-SOCK-22; owner decision 816's answer 23):
// Sidecar.ListSocketListeners, which `ur socket listeners <addr>` and the daemon's socket.listeners carry, and by which
// a Community device finds its network store's holder and the islands it may pair with on evs/store, and its mail
// receiver on smtp/25/mx.
//
// The address resolves as a Dial's does, but only in this sidecar's own network: tls/, smtp/ and evs/store go in the
// clear, and any other name as its token path under the newest K_sock key, the one a Dial would send, so a blinded
// name stays blinded; a ur/ name, a reserved one or another network's <net> is denied here, before any call. Every
// page of POST /socket/listeners is followed by its cursor, at most SidecarSocketListenersSettings.PageMaxCount.
//
// A listing is a hint, never trusted alone: the service may lie, and an entry passes only once
//
//   - GET /sidecar/identity/<sidecar_id>, fetched once per sidecar and kept IdentityKeepTimeout, holds a binding that
//     verifies (VerifySidecarIdentityBinding) and names this network, the entry's sidecar and the entry's listener
//     client, under the identity key api lists for the sidecar, which api does not list as revoked; and
//   - the entry's claim verifies under that binding's identity key as a socket-registration Signed, and covers
//     exactly this network, the name or token path asked, and the entry's listen_id, protocol, app_mode and
//     store_genesis, so an entry whose claim does not cover its store_genesis or mark is refused.
//
// An entry that fails is dropped and counted, never shown. What passes is still only who said they listen: admission
// compares safety numbers and the store's Signed Genesis to the entry's store_genesis (§7.9). Nothing here logs a
// name, a client or a network (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One listener a listing named whose binding and claim this sidecar verified (see the file header).
type SocketListenerInfo struct {
	ListenerClientId Id       `json:"listener_client_id"`
	SidecarId        Id       `json:"sidecar_id"`
	ListenId         Id       `json:"listen_id"`
	Protocol         string   `json:"protocol"`
	Version          int      `json:"version"`
	Alpn             []string `json:"alpn,omitempty"`
	// evs/store: its mark, SocketStoreAppModeNetwork or SocketStoreAppModeIsland; tls/: http or raw; other names: "".
	AppMode string `json:"app_mode,omitempty"`
	// evs/store: the SHA-256 of its store's Signed Genesis, under its claim.
	StoreGenesis []byte `json:"store_genesis,omitempty"`
	Serving      bool   `json:"serving"`
	Draining     bool   `json:"draining"`
	// The identity key the binding names, under which the claim verified: what a safety number is computed from.
	IdentityPublicKey []byte `json:"identity_public_key"`
}

// What ListSocketListeners answers: the entries that verified, ordered as the pages came, each listener once.
type SocketListeners struct {
	Listeners []*SocketListenerInfo `json:"listeners"`
	// Entries refused by the checks the file header names, dropped and never shown.
	DroppedCount int `json:"dropped_count"`
	// Every page was read. False when a page was refused, Error saying how, or PageMaxCount pages were read.
	Complete bool         `json:"complete"`
	Error    *SocketError `json:"error,omitempty"`
}

// What one listing asks: this network, and the name in the clear or its token path.
type socketListenersQuery struct {
	networkId Id
	name      string
	nameToken []byte
}

// The query for address in networkId: see the file header's resolution. labels and ring may be nil.
func socketListenersQueryOf(address *SocketAddress, networkId Id, labels *SocketNetworkLabels, ring *SocketKeyRing) (*socketListenersQuery, error) {
	if address == nil {
		return nil, errInvalidSocketAddress
	}
	name, namespace, err := ParseSocketName(address.Name)
	if err != nil {
		return nil, err
	}
	if address.NetworkLabel != "" && (labels == nil || address.NetworkLabel != labels.Label) {
		// another network's listeners are never this network's clients' to list (D-SOCK-21)
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	switch namespace {
	case SocketNamespaceTls, SocketNamespaceSmtp, SocketNamespaceStore:
		if namespace == SocketNamespaceStore && name != SocketStoreName {
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
		return &socketListenersQuery{networkId: networkId, name: name}, nil
	case SocketNamespaceApplication, SocketNamespaceShare:
		if ring == nil {
			return nil, &SocketCodeError{Err: ErrSocketUnavailable}
		}
		nameToken, err := ring.Current().TokenPath(name)
		if err != nil {
			return nil, err
		}
		return &socketListenersQuery{networkId: networkId, nameToken: nameToken}, nil
	}
	// ur/ names are urnetwork-edge's, and a reserved name has no owner
	return nil, &SocketCodeError{Err: ErrSocketDenied}
}

// What a listing reads through: the route's pages and api's identity lookup.
type socketListenersSource interface {
	listenersPage(ctx context.Context, args *SocketListenersArgs) (*SocketListenersResult, error)
	identity(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error)
}

// The production source: one generation's SidecarApi.
type sidecarApiListenersSource struct {
	api *SidecarApi
}

// See socketListenersSource: POST /socket/listeners.
func (self *sidecarApiListenersSource) listenersPage(ctx context.Context, args *SocketListenersArgs) (*SocketListenersResult, error) {
	return self.api.SocketListeners(ctx, args)
}

// See socketListenersSource: GET /sidecar/identity/<sidecar_id>'s newest page.
func (self *sidecarApiListenersSource) identity(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
	return self.api.GetIdentity(ctx, sidecarId, 0)
}

// The identities a component's listings have fetched, each until its keep time. The zero value is empty and ready.
type socketListenerIdentities struct {
	stateLock sync.Mutex
	kept      map[Id]*socketListenerIdentity
}

// One kept identity and when it lapses.
type socketListenerIdentity struct {
	record *SidecarIdentityRecord
	until  time.Time
}

// The record kept for sidecarId at now, or nil.
func (self *socketListenerIdentities) get(sidecarId Id, now time.Time) *SidecarIdentityRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.kept[sidecarId]
	if kept == nil {
		return nil
	}
	if !now.Before(kept.until) {
		delete(self.kept, sidecarId)
		return nil
	}
	return kept.record
}

// Keeps record for sidecarId until until, dropping what has lapsed by now.
func (self *socketListenerIdentities) put(sidecarId Id, record *SidecarIdentityRecord, now time.Time, until time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.kept == nil {
		self.kept = map[Id]*socketListenerIdentity{}
	}
	for keptId, kept := range self.kept {
		if !now.Before(kept.until) {
			delete(self.kept, keptId)
		}
	}
	self.kept[sidecarId] = &socketListenerIdentity{record: record, until: until}
}

// One listing: every page, each entry checked (see the file header). The first page's refusal or failure is the
// call's error; a later one ends the listing short.
func listSocketListeners(
	ctx context.Context,
	source socketListenersSource,
	query *socketListenersQuery,
	identities *socketListenerIdentities,
	settings *SidecarSocketListenersSettings,
	now func() time.Time,
) (*SocketListeners, error) {
	if settings == nil {
		settings = DefaultSidecarSocketListenersSettings()
	}
	listeners := &SocketListeners{Listeners: []*SocketListenerInfo{}}
	seen := map[Id]bool{}
	// this listing's lookups, a failed one included, so each sidecar is asked at most once
	fetched := map[Id]*SidecarIdentityRecord{}
	args := &SocketListenersArgs{Name: query.name, NameToken: query.nameToken}
	for pageIndex := 0; pageIndex < settings.PageMaxCount; pageIndex += 1 {
		page, err := source.listenersPage(ctx, args)
		if err == nil && page.Error != nil {
			err = socketFindError(page.Error)
		}
		if err != nil {
			if pageIndex == 0 {
				return nil, err
			}
			listeners.Error = &SocketError{Code: SocketErrorCodeUnavailable}
			if page != nil && page.Error != nil {
				listeners.Error = page.Error
			}
			return listeners, nil
		}
		for _, entry := range page.Listeners {
			if entry == nil || entry.SidecarId == nil {
				listeners.DroppedCount += 1
				continue
			}
			sidecarId := Id(*entry.SidecarId)
			record, found := fetched[sidecarId]
			if !found {
				if len(fetched) < settings.IdentityMaxCount {
					record = socketListenerIdentityOf(ctx, source, identities, sidecarId, settings, now)
					fetched[sidecarId] = record
				}
			}
			info, ok := verifySocketListenersEntry(entry, query, record)
			if !ok || seen[info.ListenerClientId] {
				if !ok {
					listeners.DroppedCount += 1
				}
				continue
			}
			seen[info.ListenerClientId] = true
			listeners.Listeners = append(listeners.Listeners, info)
		}
		if page.Cursor == "" {
			listeners.Complete = true
			return listeners, nil
		}
		args.Cursor = page.Cursor
	}
	return listeners, nil
}

// sidecarId's identity, kept or fetched and then kept; nil when the lookup failed, which drops its entries.
func socketListenerIdentityOf(
	ctx context.Context,
	source socketListenersSource,
	identities *socketListenerIdentities,
	sidecarId Id,
	settings *SidecarSocketListenersSettings,
	now func() time.Time,
) *SidecarIdentityRecord {
	if record := identities.get(sidecarId, now()); record != nil {
		return record
	}
	record, err := source.identity(ctx, sidecarId)
	if err != nil || record == nil {
		return nil
	}
	fetchTime := now()
	identities.put(sidecarId, record, fetchTime, fetchTime.Add(settings.IdentityKeepTimeout))
	return record
}

// One entry of a listing of name, or of the token path nameToken, in networkId, checked against record, its sidecar's
// GET /sidecar/identity/<sidecar_id> answer, as ListSocketListeners checks each (see the file header): the entry as
// verified, or false. Exported for listings read elsewhere, warp's W2 row and T2's FS-149 among them.
func VerifySocketListenersEntry(entry *SocketListenersEntry, networkId Id, name string, nameToken []byte, record *SidecarIdentityRecord) (*SocketListenerInfo, bool) {
	if (name == "") == (len(nameToken) == 0) {
		return nil, false
	}
	return verifySocketListenersEntry(entry, &socketListenersQuery{networkId: networkId, name: name, nameToken: nameToken}, record)
}

// The entry as verified, or false (see the file header's two checks). record nil: no identity, refused.
func verifySocketListenersEntry(entry *SocketListenersEntry, query *socketListenersQuery, record *SidecarIdentityRecord) (*SocketListenerInfo, bool) {
	if entry == nil || entry.ListenerClientId == nil || entry.SidecarId == nil || entry.ListenId == nil || len(entry.Claim) == 0 || record == nil {
		return nil, false
	}
	// A caller of VerifySocketListenersEntry supplies the record itself, so it needs what sidecarIdentityRecordOf
	// requires of api's reply: an identity key, of the size a binding's must match exactly, an algorithm and a status.
	if len(record.IdentityPublicKey) != bridge.SigningPublicKeyByteCount || record.IdentityAlg == "" || record.Status == "" {
		return nil, false
	}
	listenerClientId := Id(*entry.ListenerClientId)
	sidecarId := Id(*entry.SidecarId)
	listenId := Id(*entry.ListenId)
	if listenerClientId == (Id{}) || sidecarId == (Id{}) || listenId == (Id{}) || record.SidecarId != sidecarId || record.Status == "revoked" {
		return nil, false
	}
	identityPublicKey, ok := socketListenerBindingKey(record, query.networkId, sidecarId, listenerClientId)
	if !ok {
		return nil, false
	}
	if !socketListenerClaimHolds(entry, query, identityPublicKey) {
		return nil, false
	}
	return &SocketListenerInfo{
		ListenerClientId:  listenerClientId,
		SidecarId:         sidecarId,
		ListenId:          listenId,
		Protocol:          entry.Protocol,
		Version:           entry.Version,
		Alpn:              append([]string(nil), entry.Alpn...),
		AppMode:           entry.AppMode,
		StoreGenesis:      bytes.Clone(entry.StoreGenesis),
		Serving:           entry.Serving,
		Draining:          entry.Draining,
		IdentityPublicKey: bytes.Clone(identityPublicKey),
	}, true
}

// The identity key of a binding of record's that verifies and names networkId, sidecarId and listenerClientId, the
// key api lists for the sidecar; false when none does. The current binding is tried first, then the page of stored
// ones, since the listener may hold an earlier generation's client.
func socketListenerBindingKey(record *SidecarIdentityRecord, networkId Id, sidecarId Id, listenerClientId Id) ([]byte, bool) {
	signedBindings := append([][]byte{record.Binding}, record.Bindings...)
	for _, signedBinding := range signedBindings {
		binding := socketListenerBinding(signedBinding, networkId, sidecarId, record.IdentityPublicKey)
		if binding != nil && binding.ClientId == listenerClientId {
			return binding.IdentityPublicKey, true
		}
	}
	return nil, false
}

// Resolves an original signed binding under the network, sidecar and key the identity reply named. The binding's key
// must equal identityPublicKey, so an empty identityPublicKey resolves nothing.
func socketListenerBinding(signedBinding []byte, networkId, sidecarId Id, identityPublicKey []byte) *SidecarIdentityBinding {
	if len(signedBinding) == 0 {
		return nil
	}
	binding, err := VerifySidecarIdentityBinding(signedBinding)
	if err != nil || binding.NetworkId != networkId || binding.SidecarId != sidecarId ||
		len(binding.IdentityPublicKey) != bridge.SigningPublicKeyByteCount ||
		!bytes.Equal(identityPublicKey, binding.IdentityPublicKey) {
		return nil
	}
	return binding
}

// Whether entry's claim is a socket-registration Signed under identityPublicKey over exactly this network, the name or
// token path asked, and the entry's listen_id, protocol, app_mode and store_genesis.
func socketListenerClaimHolds(entry *SocketListenersEntry, query *socketListenersQuery, identityPublicKey []byte) bool {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.Claim, signed); err != nil {
		return false
	}
	// the identity key is one of decision 821's, so it is checked under the signing seam's names
	err := bridge.VerifySigned(signed, SocketRegistrationPurpose, bridge.SignedType_SIGNED_SOCKET_REGISTRATION, bridge.SignedKeyAlgSigning, identityPublicKey)
	if err != nil {
		return false
	}
	claim := &protocol.SocketRegistrationClaim{}
	if err := proto.Unmarshal(signed.GetBody(), claim); err != nil {
		return false
	}
	switch {
	case !bytes.Equal(claim.GetNetworkId(), query.networkId.Bytes()),
		!bytes.Equal(claim.GetListenId(), entry.ListenId.Bytes()),
		claim.GetProtocol() != entry.Protocol,
		claim.GetAppMode() != entry.AppMode,
		!bytes.Equal(claim.GetStoreGenesis(), entry.StoreGenesis):
		return false
	case query.nameToken != nil:
		return claim.GetName() == "" && bytes.Equal(claim.GetNameToken(), query.nameToken)
	default:
		return len(claim.GetNameToken()) == 0 && claim.GetName() == query.name
	}
}

// Who listens on address in this sidecar's own network now, each entry checked against its listener's binding and
// claim (see the file header): unavailable while the Sidecar runs no sockets component or is between generations.
func (self *Sidecar) ListSocketListeners(ctx context.Context, address *SocketAddress) (*SocketListeners, error) {
	component := self.socketComponent()
	if component == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	return component.listSocketListeners(ctx, address)
}

// See Sidecar.ListSocketListeners.
func (self *SocketComponent) listSocketListeners(ctx context.Context, address *SocketAddress) (*SocketListeners, error) {
	generation, _, labels := self.current()
	if generation == nil || generation.sidecarApi == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	query, err := socketListenersQueryOf(address, self.networkId, labels, self.currentKeyRing())
	if err != nil {
		return nil, err
	}
	var settings *SidecarSocketListenersSettings
	if self.settings != nil {
		settings = self.settings.Listeners
	}
	return listSocketListeners(ctx, &sidecarApiListenersSource{api: generation.sidecarApi}, query, &self.listenerIdentities, settings, self.clock.Now)
}
