// POST /socket/listeners (§9.6's listeners list; D-SOCK-21, D-SOCK-22; owner decision 816's answer 23): every client of
// the caller's own network listening on one name now, a page at a time, with each lease's registration but what only
// routes. It is how a Community device finds its network store's holder and the islands it may pair with on evs/store,
// and its mail receiver on smtp/25/mx, api keeping no row of either.
//
// Steps: authenticate, a removed client answering 401 (request.go), and an urnetwork-edge caller denied, since the list
// is a network's own clients' alone; §19.11's sockets gate for the caller's network; one token of the caller's bucket
// a page, before any work; the fair queue; the body, whose name is a plaintext tls/, smtp/ or evs/store name or the
// token path the caller would dial, so a blinded name stays blinded and the service learns no name it does not already
// hold, a <net>: prefix, a ur/ name or anything else malformed answering 400; then one ListListenerPage of the store's
// optional SocketListenersStore, a store without it answering unavailable, failing closed. The group read is always
// the caller's own network's (D-SOCK-1), so nothing another network registers on the same plaintext name is listed.
//
// No gate verdict is taken and no projection is read on any tier, as for GET /socket/list: a network's clients may
// see who of their network listens, and no §8 grant governs it. Each entry is a live lease (store.go's lease clock), a
// listener the engine holds as removed left out from memory; it carries the lease's client and sidecar ids, listen
// id, protocol, version, ALPN, app_mode, store_genesis, serving, draining and the Signed claim as the listener filed
// it, and never its load, weight, ejection state or certified and ACME names, which only route. A listing is a hint:
// the caller checks each claim against the listener's binding before acting on it (Sidecar.ListSocketListeners).
// Nothing here logs or labels a name, a client or a network (I-13). Safe for concurrent use.

package socketsservice

import (
	"bytes"
	"errors"
	"net/http"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// Handles POST /socket/listeners.
func (self *SocketsService) serveListeners(w http.ResponseWriter, r *http.Request) {
	result, refusal := self.listeners(r)
	switch {
	case refusal != nil && refusal.status != http.StatusOK:
		writeSocketStatus(w, refusal)
	case refusal != nil:
		writeSocketJson(w, &sidecar.SocketListenersResult{Listeners: []*sidecar.SocketListenersEntry{}, Error: refusal.socketError()})
	default:
		writeSocketJson(w, result)
	}
}

// A call's malformed body or name: 400, bare.
var socketListenersMalformed = &socketRefusal{status: http.StatusBadRequest}

// One page.
func (self *SocketsService) listeners(r *http.Request) (*sidecar.SocketListenersResult, *socketRefusal) {
	caller, refusal := self.authenticate(r)
	if refusal != nil {
		return nil, refusal
	}
	if caller.edge {
		// an edge holds no network of its own to list
		return nil, socketRefusalOf(sidecar.SocketErrorCodeDenied, 0)
	}
	networkId := caller.principal.NetworkId
	if refusal := self.gateRefusal(networkId); refusal != nil {
		return nil, refusal
	}
	if refusal := self.chargeRefusal(caller); refusal != nil {
		return nil, refusal
	}
	release, refusal := self.queueTurn(r.Context(), networkId)
	if refusal != nil {
		return nil, refusal
	}
	defer release()

	args := &sidecar.SocketListenersArgs{}
	if err := readSocketJson(r, int64(self.settings.ListenersMaxBodyByteCount), args); err != nil {
		return nil, socketListenersMalformed
	}
	name, ok := socketListenersName(args)
	if !ok {
		return nil, socketListenersMalformed
	}
	if socketListMaxCursorByteCount < len(args.Cursor) {
		return nil, socketRefusalOf(sidecar.SocketErrorCodeInvalid, 0)
	}
	store, ok := self.store.(SocketListenersStore)
	if !ok || self.store == nil {
		return nil, socketRefusalOf(sidecar.SocketErrorCodeUnavailable, self.settings.MaxRetryAfter)
	}
	listeners, nextCursor, err := func() ([]*SocketStoreListener, string, error) {
		ctx, done := self.storeContext()
		defer done()
		return store.ListListenerPage(ctx, networkId, name.nameKey(), args.Cursor, self.settings.ListenersPageCount)
	}()
	switch {
	case errors.Is(err, ErrSocketStoreRequest):
		// a cursor no page gave
		return nil, socketRefusalOf(sidecar.SocketErrorCodeInvalid, 0)
	case err != nil:
		return nil, socketRefusalOf(sidecar.SocketErrorCodeUnavailable, self.settings.MaxRetryAfter)
	}
	now := self.clock.Now()
	entries := make([]*sidecar.SocketListenersEntry, 0, len(listeners))
	for _, listener := range listeners {
		entry := socketListenersEntry(listener)
		if entry == nil || self.removedClients.contains(*entry.ListenerClientId, now) {
			continue
		}
		entries = append(entries, entry)
	}
	return &sidecar.SocketListenersResult{Listeners: entries, Cursor: nextCursor}, nil
}

// The name a call lists, or false: a plaintext tls/, smtp/ or evs/store name, canonical, or a token path. A <net>:
// prefix is no canonical name, and a ur/ name is urnetwork-edge's, another network's (D-SOCK-22).
func socketListenersName(args *sidecar.SocketListenersArgs) (*socketParsedName, bool) {
	name, ok := parseSocketRequestName(args.Name, args.NameToken)
	if !ok {
		return nil, false
	}
	switch name.namespace {
	case sidecar.SocketNamespaceTls, sidecar.SocketNamespaceSmtp, sidecar.SocketNamespaceStore, sidecar.SocketNamespaceApplication:
		return name, true
	}
	return nil, false
}

// One lease as the list shows it, or nil for one the store holds no listener id for. Every slice is a copy, and
// what only routes (load, weight, ejection, certified and ACME names) is left out.
func socketListenersEntry(listener *SocketStoreListener) *sidecar.SocketListenersEntry {
	if listener == nil || listener.Registration == nil || listener.Candidate == nil {
		return nil
	}
	registration := listener.Registration
	listenerClientId := listener.Candidate.ListenerClientId
	entry := &sidecar.SocketListenersEntry{
		ListenerClientId: &listenerClientId,
		SidecarId:        socketListenersId(listener.SidecarId),
		ListenId:         socketListenersId(registration.ListenId),
		Protocol:         registration.Protocol,
		Version:          registration.Version,
		Alpn:             append([]string{}, registration.Alpn...),
		AppMode:          registration.AppMode,
		StoreGenesis:     bytes.Clone(registration.StoreGenesis),
		Serving:          registration.Serving,
		Draining:         registration.Draining,
		Claim:            bytes.Clone(registration.Claim),
	}
	return entry
}

// A copy of id, nil for none.
func socketListenersId(id *connect.Id) *connect.Id {
	if id == nil {
		return nil
	}
	copied := *id
	return &copied
}
