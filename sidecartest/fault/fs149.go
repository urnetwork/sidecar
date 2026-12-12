//go:build sidecar_testhooks

// FS-149 at T2 (§9.6's listeners list; D-SOCK-21, D-SOCK-22; owner decision 816's answer 23): POST /socket/listeners on
// T2's sockets, the engine as a process of the Net over FakeSocketStore, its entries checked as
// Sidecar.ListSocketListeners checks them (sidecar.VerifySocketListenersEntry, against each listener's binding as api's
// identity lookup answers it).
//
// Network N holds a Community store: holder A listens on evs/store marked network with its store Genesis's hash, and
// island B marked island; A also listens on a blinded name by its token path, and so does D, a client of another
// network M, on the same token path. The evs/store leases are written to the store as storage-socket-service's
// registration will write them, since registering evs/store through the engine is that track's.
//
//	Fs149Listed        C, a client of N, lists evs/store and finds A's network mark and Genesis hash and B's island,
//	                   each verifying; lists the token path and finds A alone, D's lease being M's; D finds itself
//	                   alone; ur/ and a <net>: prefix answer 400; with N's projection unloaded the list still serves,
//	                   since no tier's list reads one; through A's K_sock rotation its dual registration is listed
//	                   under either path, and once the overlap ends under the newest alone; D's unlisten leaves its
//	                   listing at once; A removed at api, its token is refused and C lists B alone; past the 45 s
//	                   lease nothing is listed; and a caller looping lists is shed before any work
//	Fs149ForgedGenesis the twin: the service names A with a store_genesis A's claim does not cover, which the client's
//	                   check refuses, so a joining device is never pointed at another Genesis
//
// The Redis failover case is T3's (storage-sockets-server); exhaustive schedules wait on the review phase.

package fault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

var Fs149 = Register("FS-149", "", []Tier{TierT2}, Twin(Fs149ForgedGenesis, Fs149Listed))

// The engine's name on the Net.
const fs149Engine = "sockets"

// One client: its network, client, sidecar, identity key (a seam key, decision 821), api's identity record and its
// sockets token.
type fs149Client struct {
	networkId connect.Id
	clientId  connect.Id
	sidecarId connect.Id
	key       *bridge.SigningSeamKey
	record    *sidecar.SidecarIdentityRecord
	token     string
}

// One world: the Net's engine, its store and gate, and N's and M's clients.
type fs149World struct {
	net     *Net
	store   *sidecartest.FakeSocketStore
	gate    *sidecartest.FakeSocketGate
	engine  *socketsservice.SocketsService
	client  *http.Client
	genesis []byte
	// N's holder, island and lister, and M's listener
	a, b, c, d *fs149Client
	nameToken  []byte
	// the token path A's K_sock rotation adds, the newest: it sorts after nameToken and before evs/store
	rotatedToken []byte
	// the twin: the store names A with another Genesis hash than its claim covers
	forged bool
}

func (self *fs149World) setup(ctx context.Context, net *Net) error {
	self.net = net
	edgeNetworkId := connect.NewId()
	if err := net.Fakes().Gates.Set("sidecar:\n  sockets: {enabled: true, percent: 100}\n  urnetwork_edge: " + edgeNetworkId.String() + "\n"); err != nil {
		return err
	}
	self.store = sidecartest.NewFakeSocketStore(net.Clock(), nil, nil)
	self.gate = sidecartest.NewFakeSocketGate(net.Clock(), &edgeNetworkId)
	_, ticketKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	engine, err := net.AddEngine(fs149Engine, func(engineCtx context.Context, host *sidecar.ServiceHost) (sidecar.Engine, error) {
		service, err := socketsservice.NewSocketsService(engineCtx, host, self.store, self.gate, socketsservice.DefaultSocketsSettings())
		if err != nil {
			return nil, err
		}
		service.SetTicketKeys(&fs149TicketKeys{privateKey: ticketKey})
		return service, nil
	})
	if err != nil {
		return err
	}
	self.engine = engine.(*socketsservice.SocketsService)
	self.client = net.EngineClient(fs149Engine)
	// the engine's first probe, after which its store reads as reachable
	for {
		count, changed := self.engine.Probes()
		if 0 < count {
			break
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return errors.New("the engine's first probe never came")
		}
	}

	networkId := connect.NewId()
	otherNetworkId := connect.NewId()
	clients := []**fs149Client{&self.a, &self.b, &self.c}
	for index, client := range clients {
		made, err := self.newClient(networkId, byte(index+1))
		if err != nil {
			return err
		}
		*client = made
	}
	if self.d, err = self.newClient(otherNetworkId, 9); err != nil {
		return err
	}
	self.genesis = bytes.Repeat([]byte{0x47}, 32)
	self.nameToken = bytes.Repeat([]byte{0x5c}, 32)
	self.rotatedToken = bytes.Repeat([]byte{0x5d}, 32)

	// the store socket's holders, as storage-socket-service's registration writes them
	storeGenesis := self.genesis
	if self.forged {
		storeGenesis = bytes.Repeat([]byte{0x48}, 32)
	}
	if err := self.writeStoreLease(ctx, self.a, sidecar.SocketStoreAppModeNetwork, self.genesis, storeGenesis); err != nil {
		return err
	}
	islandGenesis := bytes.Repeat([]byte{0x49}, 32)
	if err := self.writeStoreLease(ctx, self.b, sidecar.SocketStoreAppModeIsland, islandGenesis, islandGenesis); err != nil {
		return err
	}
	// the blinded name, through the engine
	for _, client := range []*fs149Client{self.a, self.d} {
		if err := self.registerTokens(ctx, client, 2, self.nameToken); err != nil {
			return err
		}
	}
	return nil
}

// A client of networkId: an identity key from seed, a binding api lists, the gate's key and rule, and a token.
func (self *fs149World) newClient(networkId connect.Id, seed byte) (*fs149Client, error) {
	identitySeed := bytes.Repeat([]byte{seed}, bridge.SigningSeedByteCount)
	clientSeed := bytes.Repeat([]byte{seed + 100}, ed25519.SeedSize)
	identityKey, err := bridge.SigningKeyFromSeed(identitySeed)
	if err != nil {
		return nil, err
	}
	client := &fs149Client{
		networkId: networkId,
		clientId:  connect.NewId(),
		sidecarId: connect.NewId(),
		key:       identityKey,
	}
	now := self.net.Clock().Now()
	binding, err := sidecar.NewSidecarIdentityBinding(&sidecar.SidecarIdentityBinding{
		NetworkId:  sidecar.Id(networkId),
		SidecarId:  sidecar.Id(client.sidecarId),
		ClientId:   sidecar.Id(client.clientId),
		Generation: 1,
		IssuedAt:   now,
	}, identitySeed, clientSeed)
	if err != nil {
		return nil, err
	}
	publicKey := client.key.PublicKey()
	client.record = &sidecar.SidecarIdentityRecord{
		SidecarId:         sidecar.Id(client.sidecarId),
		IdentityPublicKey: publicKey,
		IdentityAlg:       "mldsa65-ed25519",
		Status:            "active",
		Binding:           binding,
	}
	self.gate.SetIdentityKey(networkId, client.sidecarId, publicKey)
	self.gate.AllowListenPrefix(networkId, client.sidecarId, nil, sidecartest.FakeSocketGrant{})
	self.gate.Load(networkId)
	sidecarId := client.sidecarId
	client.token = self.net.Fakes().Authenticator.Issue(&sidecar.Principal{
		NetworkId: networkId,
		ClientId:  client.clientId,
		SidecarId: &sidecarId,
		Audience:  socketsservice.SocketsAudience,
		IssuedAt:  now,
		ExpiresAt: now.Add(48 * time.Hour),
	})
	return client, nil
}

// A claim client's key signs.
func fs149Claim(client *fs149Client, claim *protocol.SocketRegistrationClaim) ([]byte, error) {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(claim)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body:      body,
		Signature: client.key.Sign(sidecar.SocketRegistrationPurpose, bridge.SignedType_SIGNED_SOCKET_REGISTRATION, body),
		Type:      uint32(bridge.SignedType_SIGNED_SOCKET_REGISTRATION),
	})
}

// client's evs/store lease, marked mark, its claim covering claimGenesis and the lease holding leaseGenesis.
func (self *fs149World) writeStoreLease(ctx context.Context, client *fs149Client, mark string, claimGenesis []byte, leaseGenesis []byte) error {
	listenId := connect.NewId()
	claim, err := fs149Claim(client, &protocol.SocketRegistrationClaim{
		NetworkId:    client.networkId.Bytes(),
		Name:         sidecar.SocketStoreName,
		ListenId:     listenId.Bytes(),
		Protocol:     sidecar.SocketStoreProtocol,
		AppMode:      mark,
		StoreGenesis: claimGenesis,
	})
	if err != nil {
		return err
	}
	sidecarId := client.sidecarId
	_, err = self.store.ApplyPage(ctx, &socketsservice.SocketStorePage{
		NetworkId:        client.networkId,
		ListenerClientId: client.clientId,
		SetVersion:       1,
		SidecarId:        &sidecarId,
		Registrations: []*sidecar.SocketRegistration{{
			Name:         sidecar.SocketStoreName,
			ListenId:     &listenId,
			Protocol:     sidecar.SocketStoreProtocol,
			Version:      sidecar.SocketStoreProtocolVersion,
			AppMode:      mark,
			Weight:       100,
			MaxStreams:   1024,
			Serving:      true,
			StoreGenesis: leaseGenesis,
			Claim:        claim,
		}},
	})
	return err
}

// client's set of blinded names through the engine at setVersion, past the store lease's: nameTokens in name key order,
// each under its own claim and all under one listen id, as the registrar sends a rotation's dual registration; none
// unlistens every blinded name client holds, at once.
func (self *fs149World) registerTokens(ctx context.Context, client *fs149Client, setVersion uint64, nameTokens ...[]byte) error {
	listenId := connect.NewId()
	registrations := []*sidecar.SocketRegistration{}
	for _, nameToken := range nameTokens {
		claim, err := fs149Claim(client, &protocol.SocketRegistrationClaim{
			NetworkId: client.networkId.Bytes(),
			NameToken: nameToken,
			ListenId:  listenId.Bytes(),
			Protocol:  "tcp",
		})
		if err != nil {
			return err
		}
		registrations = append(registrations, &sidecar.SocketRegistration{
			NameToken:  nameToken,
			SealedName: bytes.Repeat([]byte{0x01}, 152),
			ListenId:   &listenId,
			Protocol:   "tcp",
			Weight:     100,
			MaxStreams: 256,
			Serving:    true,
			Claim:      claim,
		})
	}
	// the page's range keeps the store lease A holds, whose key sorts after a token path of 0x5c or 0x5d bytes
	result := &sidecar.SocketRegistrationsResult{}
	code, err := self.call(ctx, http.MethodPost, "/socket/registrations", client.token, &sidecar.SocketRegistrationsArgs{
		SetVersion: setVersion, KeyEnd: []byte(sidecar.SocketStoreName), Registrations: registrations,
	}, result)
	if err != nil {
		return err
	}
	if code != http.StatusOK || result.Error != nil || len(result.Statuses) != len(registrations) {
		return fmt.Errorf("a blinded set answered %d, %+v, error %+v", code, result, result.Error)
	}
	for _, status := range result.Statuses {
		if status != sidecar.SocketRegistrationStatusOk {
			return fmt.Errorf("a blinded set answered %+v", result.Statuses)
		}
	}
	return nil
}

// One call to the engine, its 200 answer decoded into answer.
func (self *fs149World) call(ctx context.Context, method string, path string, token string, body any, answer any) (int, error) {
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, method, "https://sockets.sidecartest.example"+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := self.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusOK && answer != nil {
		if err := json.NewDecoder(response.Body).Decode(answer); err != nil {
			return 0, err
		}
	}
	return response.StatusCode, nil
}

// Every page of client's listing of args, each entry checked against its sidecar's record: the verified, and how many
// were refused.
func (self *fs149World) list(ctx context.Context, client *fs149Client, args sidecar.SocketListenersArgs) ([]*sidecar.SocketListenerInfo, int, error) {
	verified := []*sidecar.SocketListenerInfo{}
	refused := 0
	records := map[connect.Id]*sidecar.SidecarIdentityRecord{}
	for _, known := range []*fs149Client{self.a, self.b, self.c, self.d} {
		records[known.sidecarId] = known.record
	}
	for page := 0; page < 64; page += 1 {
		result := &sidecar.SocketListenersResult{}
		code, err := self.call(ctx, http.MethodPost, "/socket/listeners", client.token, &args, result)
		if err != nil {
			return nil, 0, err
		}
		if code != http.StatusOK || result.Error != nil {
			return nil, 0, fmt.Errorf("a page answered %d, %+v", code, result.Error)
		}
		for _, entry := range result.Listeners {
			var record *sidecar.SidecarIdentityRecord
			if entry.SidecarId != nil {
				record = records[*entry.SidecarId]
			}
			info, ok := sidecar.VerifySocketListenersEntry(entry, sidecar.Id(client.networkId), args.Name, args.NameToken, record)
			if !ok {
				refused += 1
				continue
			}
			verified = append(verified, info)
		}
		if result.Cursor == "" {
			return verified, refused, nil
		}
		args.Cursor = result.Cursor
	}
	return nil, 0, errors.New("the listing never ended")
}

// The marks listed, each with its Genesis hash.
func fs149Marks(listeners []*sidecar.SocketListenerInfo) map[string][]byte {
	marks := map[string][]byte{}
	for _, listener := range listeners {
		marks[listener.AppMode] = listener.StoreGenesis
	}
	return marks
}

func Fs149Listed(_ *Net) *Schedule {
	world := &fs149World{}
	return &Schedule{
		Id:    "FS-149",
		Tiers: []Tier{TierT2},
		Steps: []*Step{
			{Actor: "setup", Action: world.setup},
			{Actor: "lister", Action: world.listed},
			{Actor: "lister", Action: world.refusesOtherNetworks},
			{Actor: "holder", Action: world.rotated},
			{Actor: "admin", Action: world.removed},
			{Advance: socketsservice.DefaultSocketStoreSettings().Lease},
			{Actor: "lister", Action: world.lapsed},
			{Actor: "lister", Action: world.shed},
		},
	}
}

func Fs149ForgedGenesis(_ *Net) *Schedule {
	world := &fs149World{forged: true}
	return &Schedule{
		Id:      "FS-149",
		Tiers:   []Tier{TierT2},
		Refuses: "the holder's entry, whose store_genesis its Signed claim does not cover",
		Steps: []*Step{
			{Actor: "setup", Action: world.setup},
			{Actor: "lister", Action: func(ctx context.Context, _ *Net) error {
				listeners, refused, err := world.list(ctx, world.c, sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName})
				if err != nil {
					return err
				}
				if refused != 1 {
					return fmt.Errorf("%d entries refused, want the forged holder's", refused)
				}
				if _, found := fs149Marks(listeners)[sidecar.SocketStoreAppModeNetwork]; found {
					return errors.New("a holder whose claim does not cover its store_genesis was trusted")
				}
				return nil
			}},
		},
	}
}

// C finds A's network mark and Genesis hash and B's island on evs/store, and A alone on the token path; D finds only
// itself there; with N's projection unloaded, the same.
func (self *fs149World) listed(ctx context.Context, _ *Net) error {
	// where N's projection stands, so it can return above it once the unloaded listing is done
	view, err := self.gate.View(self.c.networkId)
	if err != nil {
		return err
	}
	position := view.Position()
	for _, unloaded := range []bool{false, true} {
		if unloaded {
			self.gate.Unload(self.c.networkId)
		}
		listeners, refused, err := self.list(ctx, self.c, sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName})
		if err != nil {
			return err
		}
		marks := fs149Marks(listeners)
		if refused != 0 || len(listeners) != 2 || !bytes.Equal(marks[sidecar.SocketStoreAppModeNetwork], self.genesis) ||
			len(marks[sidecar.SocketStoreAppModeIsland]) != 32 {
			return fmt.Errorf("evs/store listed %d, %d refused, marks %v (unloaded %v)", len(listeners), refused, marks, unloaded)
		}
		listeners, _, err = self.list(ctx, self.c, sidecar.SocketListenersArgs{NameToken: self.nameToken})
		if err != nil {
			return err
		}
		if len(listeners) != 1 || listeners[0].SidecarId != sidecar.Id(self.a.sidecarId) {
			return fmt.Errorf("the token path listed %d (unloaded %v)", len(listeners), unloaded)
		}
	}
	// N's projection returns, since the registrations that follow read one, as no list does
	self.gate.LoadAt(self.c.networkId, position+1)
	listeners, _, err := self.list(ctx, self.d, sidecar.SocketListenersArgs{NameToken: self.nameToken})
	if err != nil {
		return err
	}
	if len(listeners) != 1 || listeners[0].SidecarId != sidecar.Id(self.d.sidecarId) {
		return fmt.Errorf("M's client listed %d", len(listeners))
	}
	return nil
}

// A ur/ name and a <net>: prefix answer 400.
func (self *fs149World) refusesOtherNetworks(ctx context.Context, _ *Net) error {
	for _, name := range []string{"ur/dns", "acme:evs/store"} {
		code, err := self.call(ctx, http.MethodPost, "/socket/listeners", self.c.token, &sidecar.SocketListenersArgs{Name: name}, nil)
		if err != nil {
			return err
		}
		if code != http.StatusBadRequest {
			return fmt.Errorf("a name of another network answered %d", code)
		}
	}
	return nil
}

// A's K_sock rotation (§9.4, plan-SOCK-ksock-rotation): through the overlap its dual registration is listed under
// either path, each entry's claim covering the path it is listed by, and once the overlap ends under the newest alone,
// at once; D's unlisten likewise leaves its own listing at once, no lease having lapsed.
func (self *fs149World) rotated(ctx context.Context, _ *Net) error {
	if err := self.registerTokens(ctx, self.a, 3, self.nameToken, self.rotatedToken); err != nil {
		return err
	}
	for _, nameToken := range [][]byte{self.nameToken, self.rotatedToken} {
		listeners, refused, err := self.list(ctx, self.c, sidecar.SocketListenersArgs{NameToken: nameToken})
		if err != nil {
			return err
		}
		if refused != 0 || len(listeners) != 1 || listeners[0].SidecarId != sidecar.Id(self.a.sidecarId) {
			return fmt.Errorf("through the overlap a path listed %d, %d refused", len(listeners), refused)
		}
	}
	if err := self.registerTokens(ctx, self.a, 4, self.rotatedToken); err != nil {
		return err
	}
	for _, want := range []struct {
		nameToken []byte
		count     int
	}{{nameToken: self.nameToken, count: 0}, {nameToken: self.rotatedToken, count: 1}} {
		listeners, refused, err := self.list(ctx, self.c, sidecar.SocketListenersArgs{NameToken: want.nameToken})
		if err != nil {
			return err
		}
		if refused != 0 || len(listeners) != want.count {
			return fmt.Errorf("past the overlap a path listed %d, want %d, %d refused", len(listeners), want.count, refused)
		}
	}
	if err := self.registerTokens(ctx, self.d, 3); err != nil {
		return err
	}
	listeners, _, err := self.list(ctx, self.d, sidecar.SocketListenersArgs{NameToken: self.nameToken})
	if err != nil {
		return err
	}
	if len(listeners) != 0 {
		return fmt.Errorf("after its unlisten M's client listed %d", len(listeners))
	}
	return nil
}

// A removed at api: its token refused, and C lists B alone on evs/store.
func (self *fs149World) removed(ctx context.Context, _ *Net) error {
	self.engine.ClientRemoved(self.a.clientId)
	code, err := self.call(ctx, http.MethodPost, "/socket/listeners", self.a.token, &sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName}, nil)
	if err != nil {
		return err
	}
	if code != http.StatusUnauthorized {
		return fmt.Errorf("a removed client's listing answered %d", code)
	}
	listeners, _, err := self.list(ctx, self.c, sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName})
	if err != nil {
		return err
	}
	if len(listeners) != 1 || listeners[0].SidecarId != sidecar.Id(self.b.sidecarId) {
		return fmt.Errorf("after A's removal %d listed", len(listeners))
	}
	return nil
}

// Past the lease nothing is listed.
func (self *fs149World) lapsed(ctx context.Context, _ *Net) error {
	for _, args := range []sidecar.SocketListenersArgs{{Name: sidecar.SocketStoreName}, {NameToken: self.nameToken}, {NameToken: self.rotatedToken}} {
		listeners, refused, err := self.list(ctx, self.c, args)
		if err != nil {
			return err
		}
		if len(listeners) != 0 || refused != 0 {
			return fmt.Errorf("%d listed past the lease", len(listeners))
		}
	}
	return nil
}

// A caller looping lists is shed with unavailable before the store is read.
func (self *fs149World) shed(ctx context.Context, _ *Net) error {
	for index := 0; index < 100000; index += 1 {
		before := self.store.OpCount("ListListenerPage")
		result := &sidecar.SocketListenersResult{}
		code, err := self.call(ctx, http.MethodPost, "/socket/listeners", self.c.token, &sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName}, result)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("call %d answered %d", index, code)
		}
		if result.Error != nil {
			if result.Error.Code != sidecar.SocketErrorCodeUnavailable || self.store.OpCount("ListListenerPage") != before {
				return fmt.Errorf("a shed call answered %+v", result.Error)
			}
			return nil
		}
	}
	return errors.New("the bucket never shed a looping caller")
}

// The engine's ticket key: one Ed25519 key, never rotated.
type fs149TicketKeys struct {
	privateKey ed25519.PrivateKey
}

func (self *fs149TicketKeys) SigningKey() (string, ed25519.PrivateKey, bool) {
	return "fs149", self.privateKey, true
}

func (self *fs149TicketKeys) VerifyKeys() []*sidecar.SocketTicketKey {
	return []*sidecar.SocketTicketKey{{KeyId: "fs149", PublicKey: self.privateKey.Public().(ed25519.PublicKey), ExpireTimeMillis: math.MaxUint64}}
}
