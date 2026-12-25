//go:build !sidecar_http && !ios_extension

// The pairing route, POST /evs/v1/store/pair (§7.9's pair and unpair rows; §9's store socket; STORAGE-814.md section
// 3): mounted on the island this device holds with StorageRoutePairing and answered by the Sidecar's pairing engine
// (storage_pair.go), never the keyless service. Its bodies are JSON: IslandPairingRequest in, IslandPairingAnswer out.
//
//	offer, confirm, cancel   only while pairing is open on this device; else STORAGE_PAIR_CLOSED
//	unpair                   the peer's Signed SidecarRevoke{unpaired} of this device, verified under the key its
//	                         Hello proved: the peer is refused here at once
//	reach                    a paired peer's ask: PairReach, never a key, K_sock, the config or the policy
//
// A client api lists as tagged is refused (question storage-plan-pair-tagged-client: api's word can only refuse), and
// so is every form on hosted stores, network stores and a browser's island (STORAGE_REFUSED, 403). The engine computes
// the pairing number from the identity key the stream's Hello verified (StoragePeer.IdentityPublicKey); the body
// never carries one.
//
// The Sidecar's half of the engine's deps is here too, on the legs that have sockets:
//
//	listen       the island's evs/store registration, marked island with its Genesis digest, which the storage
//	             component holds while pairing is open, a peer is paired or a hand-off waits (storage_component.go)
//	candidates   the listeners list's online evs/store entries marked island, each with the client its listing
//	             names and its store_genesis
//	post         one stream to the candidate's evs/store (DialStoreHolder, whose dial already refuses a listener
//	             that is not the sidecar named or whose claim does not cover the mark and the digest), one HTTP
//	             request on it, and the identity key that stream's Hello verified
//	tagged       GET /sidecar/identity?client_id=<id>'s tagged, read here and nowhere kept: a failed read, an answer
//	             naming no sidecar or an answer without the field is a refusal
//	reach        the routes and sockets the island's policy lets a paired asker use (storage_pair_reach.go)

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A request body's bound: the largest form, unpair, carries one Signed revocation. An answer's is the same.
const storagePairBodyMaxByteCount = 64 * 1024

// Gives the engine the Sidecar's sockets half, and the reach answer its policy half, on the legs that have sockets.
func init() {
	islandPairingTransportFor = func(sidecar *Sidecar, deps *islandPairingDeps) {
		deps.applyRevoke = sidecar.applyIslandPairingRevoke
		deps.post = sidecar.postIslandPairing
		deps.candidates = sidecar.islandPairingCandidates
		deps.tagged = sidecar.islandPairingTagged
		networkId := deps.networkId
		deps.listen = func(ctx context.Context, wanted bool) error {
			return sidecar.syncIslandPairingListen(ctx, networkId, wanted)
		}
	}
	pairReachPolicyFor = pairReachPolicy
}

// The online evs/store listeners marked island, this device's included (the engine drops it).
func (self *Sidecar) islandPairingCandidates(ctx context.Context) ([]*IslandPairingCandidate, error) {
	address, err := ParseSocketAddress(SocketStoreName)
	if err != nil {
		return nil, err
	}
	listeners, err := self.ListSocketListeners(ctx, address)
	if err != nil {
		return nil, err
	}
	candidates := []*IslandPairingCandidate{}
	seen := map[Id]bool{}
	for _, listener := range listeners.Listeners {
		if listener.AppMode != SocketStoreAppModeIsland || !listener.Serving || listener.Draining || seen[listener.SidecarId] {
			continue
		}
		seen[listener.SidecarId] = true
		candidates = append(candidates, &IslandPairingCandidate{
			SidecarId:    listener.SidecarId,
			ClientId:     listener.ListenerClientId,
			StoreGenesis: bytes.Clone(listener.StoreGenesis),
		})
	}
	return candidates, nil
}

// GET /sidecar/identity?client_id=<id>'s answer as pairing reads it: the sidecar it names and api's tagged word.
type islandPairingIdentityReply struct {
	SidecarId         *Id    `json:"sidecar_id"`
	Tagged            *bool  `json:"tagged"`
	IdentityPublicKey []byte `json:"identity_public_key"`
	IdentityAlg       string `json:"identity_alg"`
	Status            string `json:"status"`
}

// A joiner must also match the client's current active identity at api. Neither a missing tagged
// flag nor an old sidecar id under a different key is sufficient.
func (self *islandPairingIdentityReply) matchesJoiner(peer *StoragePeer) bool {
	return self != nil && peer != nil && self.Tagged != nil && !*self.Tagged &&
		self.SidecarId != nil && *self.SidecarId == peer.SidecarId && peer.SidecarId != (Id{}) &&
		self.Status == "active" && self.IdentityAlg == configIdentityAlgDouble &&
		configIdentityKeyValid(self.IdentityPublicKey) && bytes.Equal(self.IdentityPublicKey, peer.IdentityPublicKey)
}

// Whether api lists clientId as tagged. An api that cannot be asked, or that answers without the field, is an error,
// which the engine takes as a refusal.
func (self *Sidecar) islandPairingTagged(ctx context.Context, clientId Id) (bool, error) {
	reply, err := self.storagePairingIdentity(ctx, clientId)
	if err != nil {
		return false, err
	}
	return *reply.Tagged, nil
}

// API may narrow a verified stream's eligibility. It cannot establish a store designation or a key.
func (self *Sidecar) verifyStoragePairedJoin(ctx context.Context, peer *StoragePeer) bool {
	// the joiner reads one refusal for them all, so which it was is told here
	refuse := func(why string) bool {
		self.log.Infof("[storage]a paired device may not join the store: %s", why)
		return false
	}
	reply, err := self.storagePairingIdentity(ctx, peer.ClientId)
	if err != nil {
		return refuse(fmt.Sprintf("api was not asked who it is: %v", err))
	}
	if !reply.matchesJoiner(peer) {
		return refuse("api names another device or key for its client")
	}
	identity := self.currentIdentity()
	mode, holder, _ := self.storageModeForNetwork(&peer.NetworkId)
	if mode != StorageModeNetwork || holder == nil || identity == nil || identity.NetworkId != peer.NetworkId || identity.SidecarId != *holder {
		return refuse("this device does not hold the network's store")
	}
	// the store may name the joiner itself, or another device, to take it over from this one, which serves it until then
	if err := self.checkHeldStoreDesignation(peer.joinAt); err != nil && !(errors.Is(err, ErrEvsStoreNotDesignated) && self.givesHeldStore()) {
		return refuse(err.Error())
	}
	return true
}

// The current client binding from api, refusing a missing id or an omitted tagged flag.
func (self *Sidecar) storagePairingIdentity(ctx context.Context, clientId Id) (*islandPairingIdentityReply, error) {
	route := "GET /sidecar/identity?client_id=<client_id>"
	api := self.sidecarApi
	if api == nil || clientId == (Id{}) {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &islandPairingIdentityReply{}
	err := api.sendJson(ctx, &sidecarApiRequest{
		route:     route,
		operation: "identity_by_client",
		method:    "GET",
		url:       api.settings.ApiUrl + "/sidecar/identity?client_id=" + clientId.String(),
		bearer:    true,
	}, nil, reply)
	if err != nil {
		return nil, err
	}
	if reply.SidecarId == nil || *reply.SidecarId == (Id{}) || reply.Tagged == nil {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return reply, nil
}

// Files this already authorized unpairing at the held island. A retry can return a previous, stronger revoke's
// position, so read the durable entry and require the same Signed bytes before dispatching a hand-off.
func (self *Sidecar) applyIslandPairingRevoke(ctx context.Context, peerId Id, signed []byte) error {
	if err := self.islandUnpairAllowed(); err != nil {
		return err
	}
	identity := self.currentIdentity()
	component := self.storageComponent()
	if identity == nil || component == nil {
		return ErrStorageStoreUnreachable
	}
	component.stateLock.Lock()
	service, network := component.service, component.network
	component.stateLock.Unlock()
	if service == nil || network || service.networkId != identity.NetworkId {
		return ErrStorageStoreUnreachable
	}
	if err := verifyIslandPairingRevoke(signed, identity.IdentityPublicKey, identity.NetworkId, identity.SidecarId, peerId); err != nil {
		return err
	}
	pin, err := service.logRoutes.PostConfigDelta(ctx, ConfigLogCaller{SidecarId: identity.SidecarId, InProcess: true}, signed)
	if err != nil {
		if !errors.Is(err, ErrConfigReplay) {
			return err
		}
		pin, err = islandPairingRevokeAfterExpiry(ctx, service.sequencer, identity.NetworkId, peerId, signed, err)
		if err != nil {
			return err
		}
	}
	entry, err := service.sequencer.entry(ctx, identity.NetworkId, pin.GetVersion())
	if err != nil {
		return err
	}
	if entry.value.GetKind() != bridge.AuthEntryKindStatement || !bytes.Equal(entry.pin.GetChain(), pin.GetChain()) ||
		!bytes.Equal(entry.value.GetBody(), signed) {
		return fmt.Errorf("%w: the island log has a different revocation at its reply's position", ErrSidecarActState)
	}
	return nil
}

// After an expired replay, locates the exact applied entry's pin or proves the original admission still stands.
// An admission created after the signed statement's view cannot prove it never revoked that peer.
func islandPairingRevokeAfterExpiry(ctx context.Context, sequencer *ConfigSequencer, networkId Id, peerId Id, raw []byte, replayErr error) (*bridge.AuthPin, error) {
	signed := &bridge.Signed{}
	revoke := &bridge.SidecarRevoke{}
	if proto.Unmarshal(raw, signed) != nil || proto.Unmarshal(signed.GetBody(), revoke) != nil {
		return nil, replayErr
	}
	header := revoke.GetHeader()
	if header.GetNotAfterMs() <= 0 || sequencer.settings.Clock.Now().UnixMilli() <= header.GetNotAfterMs() {
		return nil, replayErr
	}
	kind := bridge.SignedType_SIGNED_SIDECAR_REVOKE
	purpose, _ := sidecarIdentitySignedPurpose(kind)
	digest := bridge.SignedBytesSha256(purpose, kind, signed.GetBody())
	var pin *bridge.AuthPin
	err := sequencer.WithNetwork(ctx, networkId, func(log *ConfigLog) error {
		if log == nil {
			return replayErr
		}
		if held, found := log.FindStatement(digest); found {
			pin = held
			return nil
		}
		state := log.State()
		row := state.SidecarRow(peerId)
		if row.GetRevokedAt() != 0 {
			if chain, ok := state.chainAt(row.GetRevokedAt()); ok {
				pin = &bridge.AuthPin{Version: row.GetRevokedAt(), Chain: chain[:]}
				return nil
			}
		}
		if islandPairingOriginalAdmissionStands(state, row, header.GetAt()) {
			return errIslandPairingUnpairExpired
		}
		return replayErr
	})
	return pin, err
}

// Whether the verified log still holds the original paired admission on the signed revoke's chain.
func islandPairingOriginalAdmissionStands(state *ConfigState, row *bridge.SidecarRow, at *bridge.AuthPin) bool {
	return row.GetRevokedAt() == 0 && configSequencerPaired(row) &&
		0 < configAdmissionSince(row) && configAdmissionSince(row) <= at.GetVersion() && state.OnChain(at)
}

// One form to candidate's pairing route over its evs/store, on a stream of its own.
func (self *Sidecar) postIslandPairing(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
	holder := &StorageHolder{SidecarId: candidate.SidecarId, Mark: SocketStoreAppModeIsland, StoreGenesis: candidate.StoreGenesis}
	posted := &islandPairingPosted{}
	var dialLock sync.Mutex
	transport, err := NewStorageTransport(&StorageTransportArgs{
		Dial: func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			if candidate.session != nil && candidate.session.Err() != nil {
				return nil, candidate.session.Err()
			}
			conn, err := self.DialStoreHolder(ctx, holder, kind)
			if err != nil {
				return nil, err
			}
			clientId, key, err := islandPairingDialedPeer(conn, candidate)
			if err != nil {
				conn.Close()
				return nil, err
			}
			dialLock.Lock()
			posted.clientId, posted.identityPublicKey = clientId, key
			dialLock.Unlock()
			return conn, nil
		},
		Settings: self.storageSettings(),
	})
	if err != nil {
		return nil, err
	}
	if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
		defer closer.CloseIdleConnections()
	}
	answer, err := postIslandPairingForm(ctx, transport, request)
	if err != nil {
		return nil, err
	}
	dialLock.Lock()
	defer dialLock.Unlock()
	posted.answer = answer
	return posted, nil
}

// The client and identity key the dialed stream's Hello verified against the target.
func islandPairingDialedPeer(conn net.Conn, candidate *IslandPairingCandidate) (Id, []byte, error) {
	socket, ok := conn.(*SocketConn)
	if !ok || socket == nil {
		return Id{}, nil, errors.New("island pairing: the stream names no peer")
	}
	if candidate.session != nil && candidate.session.Err() != nil {
		return Id{}, nil, candidate.session.Err()
	}
	if candidate.networkId != (Id{}) {
		address, ok := socket.LocalAddr().(*SocketAddr)
		if !ok || address == nil || Id(address.NetworkId) != candidate.networkId {
			return Id{}, nil, errors.New("island pairing: the stream is on another network")
		}
	}
	stream, ok := socket.stream.(*subprotocolSocketStream)
	if !ok {
		return Id{}, nil, errors.New("island pairing: the stream names no peer")
	}
	identity, ok := stream.stream.Peer()
	if !ok || identity.SidecarId != candidate.SidecarId || len(identity.IdentityPublicKey) == 0 {
		return Id{}, nil, errors.New("island pairing: the stream's peer is not the device named")
	}
	if !candidate.acceptsKey(identity.IdentityPublicKey) {
		return Id{}, nil, errIslandPairingPeerKey
	}
	return stream.stream.PeerId(), identity.IdentityPublicKey, nil
}

// One POST of request to the pairing route through transport: the route's answer. The route's 403 is its refusal;
// one whose body is not the route's (the store's own word on a peer it refuses every route) reads STORAGE_REFUSED.
func postIslandPairingForm(ctx context.Context, transport http.RoundTripper, request *IslandPairingRequest) (*IslandPairingAnswer, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, StorageServiceUrl+StorageStorePairRoute, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := transport.RoundTrip(httpRequest)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	answerBody, err := io.ReadAll(io.LimitReader(response.Body, storagePairBodyMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if storagePairBodyMaxByteCount < len(answerBody) {
		return nil, errors.New("island pairing: the answer is too large")
	}
	answer := &IslandPairingAnswer{}
	switch response.StatusCode {
	case http.StatusOK:
		if err := json.Unmarshal(answerBody, answer); err != nil {
			return nil, errors.New("island pairing: the answer is not the route's")
		}
		return answer, nil
	case http.StatusForbidden:
		if json.Unmarshal(answerBody, answer) != nil || answer.Refusal == "" {
			answer.Refusal = IslandPairingRefusalRefused
		}
		return &IslandPairingAnswer{Refusal: answer.Refusal}, nil
	}
	return nil, fmt.Errorf("island pairing: the route answered %d", response.StatusCode)
}

// The route's handler for this Sidecar.
func (self *Sidecar) islandPairingHandler() http.Handler {
	return islandPairingHandler(self.islandPairings())
}

// The route's handler over an engine.
func islandPairingHandler(engine *islandPairingEngine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		peer, ok := StoragePeerOf(request.Context())
		if !ok || peer.InProcess || len(peer.IdentityPublicKey) == 0 {
			// the holder's own clients pair with nothing here, and a peer no Hello bound has no key to compare
			writeIslandPairingAnswer(w, http.StatusForbidden, &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused})
			return
		}
		body, err := io.ReadAll(io.LimitReader(request.Body, storagePairBodyMaxByteCount+1))
		if err != nil || storagePairBodyMaxByteCount < len(body) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		form := &IslandPairingRequest{}
		if err := json.Unmarshal(body, form); err != nil {
			http.Error(w, "the body is not a pairing form", http.StatusBadRequest)
			return
		}
		answer := engine.serve(request.Context(), &islandPairingPeer{
			clientId:          peer.ClientId,
			sidecarId:         peer.SidecarId,
			identityPublicKey: peer.IdentityPublicKey,
		}, form)
		status := http.StatusOK
		if answer.Refusal == IslandPairingRefusalRefused {
			status = http.StatusForbidden
		}
		writeIslandPairingAnswer(w, status, answer)
	})
}

// Writes answer as the route's JSON under status.
func writeIslandPairingAnswer(w http.ResponseWriter, status int, answer *IslandPairingAnswer) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(answer)
}

// Mounts the pairing route on service, the island this device holds. A network store mounts none: its designation
// retired the pairings.
func (self *Sidecar) mountIslandPairing(service *StorageService, network bool) error {
	if service == nil || network {
		return nil
	}
	return service.Mount(StorageStorePairRoute, StorageRoutePairing, self.islandPairingHandler())
}

// The island's evs/store registration follows wanted: the storage component holds it. A Sidecar with no storage
// component holds no island to list.
func (self *Sidecar) syncIslandPairingListen(ctx context.Context, networkId Id, wanted bool) error {
	component := self.storageComponent()
	if component == nil {
		if wanted {
			return errors.New("island pairing: this device holds no island")
		}
		return nil
	}
	return component.syncPairingListen(ctx, networkId, wanted)
}

// What the reach answer's policy half reads of this device: the island's engine, which holds the subnet routes in
// force, and the sockets component's own evaluation, K_sock ring and listens.
type pairReachSource struct {
	// this device, the via of every route it serves
	self Id
	now  time.Time
	// the island's policy as this device evaluates it; nil lists no route
	engine *AclEngine
	// the sockets' policy and the ring a listener registers by; either nil lists no socket
	policy SocketPolicy
	ring   *SocketKeyRing
	// the names this device listens on
	listens []SocketListenName
}

// The subnet routes this device serves that the island's policy lets askerId route through it, and the blinded names
// it listens on that the policy lets askerId dial, each with the token paths a listener registers now: both paths
// through a K_sock rotation. A route is listed whole or not at all, by its first and last address at any port, so one
// the policy opens in part, or at some ports alone, is not named; a name is listed where the policy takes it by any
// of its paths. tls/, smtp/ and evs/store go in the clear and are found by the listeners list, never here. No policy,
// no ring or nothing allowed lists none.
func (self *pairReachSource) answer(askerId Id) ([]string, []*PairReachSocket) {
	routes := []string{}
	sockets := []*PairReachSocket{}
	asker := AclSidecarSubject(askerId)
	if self.engine != nil {
		via := AclSidecarSubject(self.self)
		for _, prefix := range self.engine.effectiveServedRoutes().Prefixes(self.self) {
			if self.engine.AllowRoute(asker, prefix.Addr(), 0, 0, via, self.now).Allowed &&
				self.engine.AllowRoute(asker, pairReachLastAddress(prefix), 0, 0, via, self.now).Allowed {
				routes = append(routes, prefix.String())
			}
		}
	}
	if self.policy == nil || self.ring == nil {
		return routes, sockets
	}
	for _, listen := range self.listens {
		if !listen.Namespace.blinded() {
			continue
		}
		tokenPaths, err := self.ring.RegisterTokenPaths(listen.Name, self.now.UnixMilli())
		if err != nil || len(tokenPaths) == 0 {
			continue
		}
		if slices.ContainsFunc(tokenPaths, func(tokenPath []byte) bool {
			return self.policy.AllowInbound(&AclInbound{Source: asker, SocketName: listen.Name, NameToken: tokenPath}, self.now).Allowed
		}) {
			sockets = append(sockets, &PairReachSocket{Name: listen.Name, TokenPaths: tokenPaths})
		}
	}
	return routes, sockets
}

// The last address of a prefix.
func pairReachLastAddress(prefix netip.Prefix) netip.Addr {
	raw := prefix.Masked().Addr().AsSlice()
	for bit := prefix.Bits(); bit < 8*len(raw); bit += 1 {
		raw[bit/8] |= 1 << (7 - bit%8)
	}
	last, _ := netip.AddrFromSlice(raw)
	return last
}

// pairReachSource.answer over the Sidecar: its config follower's engine and its sockets component.
func pairReachPolicy(sidecar *Sidecar, askerId Id) ([]string, []*PairReachSocket) {
	identity := sidecar.currentIdentity()
	if identity == nil {
		return []string{}, []*PairReachSocket{}
	}
	source := &pairReachSource{self: identity.SidecarId, now: sidecar.clock.Now()}
	if follower := sidecar.ConfigFollower(); follower != nil {
		source.engine = follower.AclEngine()
	}
	if component := sidecar.socketComponent(); component != nil {
		_, source.policy, _ = component.current()
		source.ring = component.currentKeyRing()
		source.listens = component.Listens()
	}
	return source.answer(askerId)
}

// What a harness's island supplies in place of a Sidecar (sidecartest's PairingNet): its identity, its config, its
// signing, api's word and its streams. The engine, the route and their JSON are the Sidecar's own.
type IslandPairingHost interface {
	// This device's network, sidecar and identity key.
	Identity() (networkId Id, sidecarId Id, identityPublicKey []byte)
	// nil where the island may pair; ErrIslandPairingRefused on a hosted or network store.
	Allowed() error
	// A network store stands: the pairings read retired.
	Retired() bool
	// What the island's config holds of peerId: its row's identity key hash, or zero if absent, and whether it is
	// a standing bit-5 admission or a revoked one.
	Admission(peerId Id) (identityKeySha256 [bridge.SigningKeyHashSize]byte, standing bool, revoked bool)
	// Signs the island's SidecarAdmit{bit 5} of the peer and holds it: file files it.
	HoldAdmit(ctx context.Context, peerId Id, peerKey []byte) (file func(ctx context.Context) error, err error)
	// Signs the island's SidecarRevoke{unpaired} of the peer and files the exact bytes when the journal asks.
	SignUnpair(peerId Id) []byte
	ApplyUnpair(ctx context.Context, peerId Id, signed []byte) error
	// The unpairing records survive a pairing engine restart.
	KeepUnpair(prefix string, peerId Id, record []byte) error
	DropUnpair(prefix string, peerId Id) error
	LoadUnpairs(prefix string) (map[Id][]byte, error)
	// Whether api lists clientId as tagged; an error is a refusal.
	Tagged(ctx context.Context, clientId Id) (bool, error)
	// The online island listeners on evs/store.
	Candidates(ctx context.Context) ([]*IslandPairingCandidate, error)
	// A stream to the candidate's evs/store as HTTP, with the client and identity key its Hello verified.
	Dial(ctx context.Context, candidate *IslandPairingCandidate) (transport http.RoundTripper, clientId Id, identityPublicKey []byte, err error)
	// What this device answers a paired peer's reach.
	Reach(peerId Id) (*PairReach, error)
	// The island's evs/store listing follows wanted: the engine asks for it while pairing is open, a peer is paired
	// or a hand-off waits.
	Listen(wanted bool) error
	// The standing bit-5 admissions in the island's config, which the engine lists beside its pairings in flight.
	Paired() []PairedPeer
}

// An island's pairing over a harness's host: the Sidecar's engine and route, on the harness's clock. Its acts are the
// person's confirmed ones, with no presence key.
type IslandPairingHarness struct {
	engine *islandPairingEngine
	host   IslandPairingHost
	// one token while a change of the island's pairings has not been read (Await)
	changes chan struct{}
}

// A held admission of a harness's host.
type islandPairingHarnessHeld func(ctx context.Context) error

// Files it.
func (self islandPairingHarnessHeld) File(ctx context.Context) error {
	return self(ctx)
}

// A harness with a verified island log can distinguish an explicit unpairing from
// other revocations. A host that reports only a revoked bit stays closed.
type islandPairingHarnessLog interface {
	PairingConfig() *ConfigState
}

// Require the verified row to match the harness's network, paired key and member.
// The real Sidecar reads its authority directly in islandPairingAdmission.
func islandPairingHarnessUnpaired(host IslandPairingHost, peerId Id, hash [bridge.SigningKeyHashSize]byte) bool {
	log, ok := host.(islandPairingHarnessLog)
	if !ok {
		return false
	}
	state := log.PairingConfig()
	networkId, holderId, key := host.Identity()
	if state == nil || state.NetworkId() != networkId || !state.IdentityKeyMatches(holderId, key) {
		return false
	}
	member, ok := configRowMember(state.SidecarRow(holderId))
	row := state.SidecarRow(peerId)
	return ok && configUnpairedAdmission(row, peerId) && row.GetRevokedAt() <= state.n &&
		bytes.Equal(row.GetIdentityKeySha256(), hash[:]) && bytes.Equal(row.GetMemberId(), member.Bytes())
}

// The pairing of host's island on clock; settings may be nil. Close ends its retries.
func NewIslandPairingHarness(clock Clock, settings *SidecarStoragePairingSettings, host IslandPairingHost) *IslandPairingHarness {
	harness := &IslandPairingHarness{host: host, changes: make(chan struct{}, 1)}
	deps := islandPairingDeps{
		clock:    clock,
		settings: func() *SidecarStoragePairingSettings { return settings },
		self: func() (Id, Id, []byte, error) {
			networkId, sidecarId, key := host.Identity()
			return networkId, sidecarId, key, nil
		},
		allowed: host.Allowed,
		retired: host.Retired,
		admission: func(peerId Id) islandPairingAdmission {
			keySha256, standing, revoked := host.Admission(peerId)
			return islandPairingAdmission{
				identityKeySha256: keySha256,
				standing:          standing && !revoked,
				revoked:           revoked,
				unpaired:          revoked && !standing && islandPairingHarnessUnpaired(host, peerId, keySha256),
				other:             keySha256 != ([bridge.SigningKeyHashSize]byte{}) && !standing && !revoked,
			}
		},
		hold: func(ctx context.Context, peerId Id, peerKey []byte, origin SidecarActOrigin, check SidecarPresenceCheck) (islandPairingHeld, error) {
			file, err := host.HoldAdmit(ctx, peerId, peerKey)
			if err != nil {
				return nil, err
			}
			return islandPairingHarnessHeld(file), nil
		},
		signRevoke: func(ctx context.Context, peerId Id, origin SidecarActOrigin, check SidecarPresenceCheck) ([]byte, error) {
			return host.SignUnpair(peerId), nil
		},
		applyRevoke: host.ApplyUnpair,
		verifyRevoke: func(signedBytes []byte, peerId Id, peerKey []byte) error {
			networkId, sidecarId, _ := host.Identity()
			return verifyIslandPairingRevoke(signedBytes, peerKey, networkId, peerId, sidecarId)
		},
		post: func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
			transport, clientId, key, err := host.Dial(ctx, candidate)
			if err != nil {
				return nil, err
			}
			// one stream a form, as the Sidecar's post opens and ends one
			if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
				defer closer.CloseIdleConnections()
			}
			if !candidate.acceptsKey(key) {
				return nil, errIslandPairingPeerKey
			}
			answer, err := postIslandPairingForm(ctx, transport, request)
			if err != nil {
				return nil, err
			}
			return &islandPairingPosted{answer: answer, clientId: clientId, identityPublicKey: key}, nil
		},
		candidates:  host.Candidates,
		tagged:      host.Tagged,
		reach:       func(ctx context.Context, peerId Id) (*PairReach, error) { return host.Reach(peerId) },
		listen:      func(ctx context.Context, wanted bool) error { return host.Listen(wanted) },
		admitted:    host.Paired,
		keepUnpair:  host.KeepUnpair,
		dropUnpair:  host.DropUnpair,
		loadUnpairs: host.LoadUnpairs,
		changed: func() {
			select {
			case harness.changes <- struct{}{}:
			default:
			}
		},
	}
	harness.engine = newIslandPairingEngine(deps)
	return harness
}

// Waits until done answers true, asking again at each change of the island's pairings, a hand-off's end among them:
// the barrier a test parks at in place of a sleep. ctx's error where it ends first.
func (self *IslandPairingHarness) Await(ctx context.Context, done func() bool) error {
	for !done() {
		select {
		case <-self.changes:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// The pairing route's handler, as the island's store mounts it: its caller is the context's StoragePeer.
func (self *IslandPairingHarness) Handler() http.Handler {
	return islandPairingHandler(self.engine)
}

// Opens pairing, as OpenIslandPairing does for the person.
func (self *IslandPairingHarness) Open() error {
	_, err := self.engine.open(SidecarActConfirmed)
	return err
}

// As StartIslandPairing for the person.
func (self *IslandPairingHarness) Start(ctx context.Context, peerId Id) (*IslandPairing, error) {
	return self.engine.start(ctx, peerId, SidecarActConfirmed)
}

// As ConfirmIslandPairing for the person.
func (self *IslandPairingHarness) Confirm(ctx context.Context, peerId Id, match bool) (*IslandPairing, error) {
	return self.engine.confirm(ctx, peerId, match, SidecarActConfirmed, nil)
}

// As UnpairIsland for the person.
func (self *IslandPairingHarness) Unpair(ctx context.Context, peerId Id) error {
	return self.engine.unpair(ctx, peerId, SidecarActConfirmed, nil)
}

// As IslandPairings.
func (self *IslandPairingHarness) Pairings(ctx context.Context) (*IslandPairings, error) {
	return self.engine.list(ctx)
}

// As IslandPairingPeerRefused.
func (self *IslandPairingHarness) PeerRefused(peerId Id) bool {
	return self.engine.peerRefused(peerId)
}

// As IslandPairReach: the paired peer's reach answer, asked over its route.
func (self *IslandPairingHarness) Reach(ctx context.Context, peerId Id) (*PairReach, error) {
	return islandPairReach(ctx, self.engine, peerId)
}

// Brings the island's evs/store listing to what its pairings ask, as the storage component does at each reconcile: a
// restarted island lists itself again while a peer is paired.
func (self *IslandPairingHarness) SyncListen() error {
	return self.engine.syncListen()
}

// Ends the hand-off retries.
func (self *IslandPairingHarness) Close() {
	self.engine.close()
}
