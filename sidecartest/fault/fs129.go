//go:build !sidecar_http && !sidecar_page && !js && !ios_extension && !ios && !android && !sdk_mobile_bind

// FS-129's socket clauses at T2 (§9.9, §11.13.1's socket and caller rows; D-SOCK-17, D-EVS-74; owner decision 816):
// the network store's holder I serves the M2 storage service on its evs/store socket, and the devices of the
// Community network reach it through DialStoreHolder and StorageHolderLink, each a real Sidecar on T2's exchange and
// the real sockets engine (sidecartest.StorageSocketWorld, whose header says what stands in for what):
//
//	Fs129Refused        a device the store does not admit reaches the pairing route alone, evs's and gkm's guards
//	                    refusing it as hosted evs refuses a caller it does not admit; a device revoked, one suspended
//	                    and one parked in the store's log each loses its open stream to RST_REVOKED and is denied its
//	                    next at admission
//	Fs129Reached        the twin: the same devices, all admitted and none refused, each reaching I's service over
//	                    evs/store alone, the guard naming the device the stream's Hello verified, a body crossing whole,
//	                    no Authorization, Cookie or bearer crossing, Dial refusing evs/store, and api minting no evs or
//	                    gkm token for the network
//	Fs129ForgedHolder   forged: a lying sockets service answers each Find naming I with impostor X's evs/store
//	                    listener, X a device of the network listening under the same mark and Genesis digest; D's check
//	                    before OPEN, that the verified sidecar is I, refuses every such ticket, so nothing reaches X and,
//	                    with no listener of I's to open, D's link shows I offline
//	Fs129HonestHolder   its twin: the same world with an honest service, D reaching I and nothing reaching X
//
// Clauses beside the cases (STORAGE-814 T44's join and designation; D-TEAM-35, D-TEAM-37), each a refusal beside the
// twin that must succeed:
//
//	store designations refused                  the owner's desk, a real Sidecar in a real daemon (sidecartest's
//	                                            Fs98World), serves storage.designate: a hook's and an MCP session and an
//	                                            unconfirmed control call never reach it, and the confirmed act is refused
//	                                            STORAGE_REFUSED on Pro, for a read_only subject, for one the log does not
//	                                            admit, and for a member's device once an Owner's stands, nothing signed;
//	                                            an Owner's next device is named and the one before it is an indexer no
//	                                            more; the twin designates the desk itself, which every reader names
//	                                            the store indexer. The network was Pro when the desk first read its tier,
//	                                            so its store in use is the hosted one where its acts post: a Community
//	                                            device's own island log is seeded by no track yet
//	forged listing stopped at the safety number the joining device D lists evs/store through the real sockets engine
//	                                            and reads each store marked network over its holder's stream: H's, the
//	                                            honest log designating H, and the forger F's, a log of the same network
//	                                            id under another Genesis designating F and admitting D. Both verify; the
//	                                            number the person reads on the network's own device does not match F's,
//	                                            so F's is declined and nothing joins it, then H's is confirmed and joined
//	                                            once the honest log admits D; the twin lists H alone and joins it
//	local store moved names the new holder      once D confirmed H's store, H answers local_store_moved naming H2: the
//	                                            join names H2 and follows nothing on that word, then joins H2 with no
//	                                            second comparison once the move's designations land and H2 lists the
//	                                            store's Genesis; the twin's H keeps the store, and D joins it
//	offline with no network listener           evs/store lists an island's mark alone: the store indexer offline,
//	                                            nothing compared or joined; the twin lists H's store marked network
//
// Each join clause's stores serve their logs at GET /network/config/projection over evs/store as a held store's log
// route does, from logs of their own on an api of their own (newFs129Log), since a held store's own log is seeded by
// no track yet; a device's island under the island mark is the socket world's holder. FS-129's other clauses (the
// store's first migration, relayed and direct paths' debits, S2's pushes over a real evs engine on the held store) are
// other tracks', and its wakes and search cases later gates'. The exhaustive schedules (RunRow's explorer, every
// write's lost response and the child processes) are the review phase's, so fs129_test.go runs each schedule fixed
// beside its twin. No FI oracle binds a held store's reads yet, so the schedules check their own clauses at each step,
// and after every step the row's own invariants: FS-129/no-token, that no token crossed to the holder or a listed
// store and api minted none; in the forged case, FS-129/impostor-untouched; in the join clauses, FS-129/join-honest,
// that D's store in use and its join are its island or the honest store under the honest Genesis; and in the
// designation clause, FS-129/store-indexer, that no refused designation ever lands.

package fault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs129 = Register("FS-129", "", []Tier{TierT2}, Twin(Fs129Refused, Fs129Reached))

var Fs129Forged = Register("FS-129", "forged", []Tier{TierT2}, Twin(Fs129ForgedHolder, Fs129HonestHolder))

// A step's bound in real time, a failure's alone.
const fs129StepTimeout = 3 * time.Minute

// One schedule's world, built in its first step.
type fs129World struct {
	settings *sidecartest.StorageSocketWorldSettings
	socket   *sidecartest.StorageSocketWorld
	// each device's open hints stream, between the steps that open and judge it
	hints map[string]*fs129Hints
}

// One open hints stream and its reader.
type fs129Hints struct {
	conn   net.Conn
	reader *sidecar.StorageHintReader
}

// The first step: the world on the Net.
func (self *fs129World) setup() *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			self.socket = sidecartest.NewStorageSocketWorld(fsTeamFailer{}, net, self.settings)
			return nil
		})
	}}
}

// The last step: the world closed; the Net closes its Sidecars.
func (self *fs129World) close() *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		for _, hints := range self.hints {
			hints.conn.Close()
		}
		if self.socket != nil {
			self.socket.Close()
		}
		return nil
	}}
}

// An action on the world, its waits bounded and a failure the world raises its error.
func (self *fs129World) step(body func(ctx context.Context) error) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		ctx, cancel := context.WithTimeout(ctx, sidecartest.Scaled(fs129StepTimeout))
		defer cancel()
		return fsTeamCatch(func() error {
			return body(ctx)
		})
	}
}

// read's answer, or, once ctx ends first, conn closed and ctx's error.
func fs129Bounded[T any](ctx context.Context, conn net.Conn, read func() (T, error)) (T, error) {
	type answer struct {
		value T
		err   error
	}
	done := make(chan answer, 1)
	go func() {
		value, err := read()
		done <- answer{value: value, err: err}
	}()
	select {
	case answer := <-done:
		return answer.value, answer.err
	case <-ctx.Done():
		conn.Close()
		var zero T
		return zero, fmt.Errorf("a read on a holder's stream never returned: %w", ctx.Err())
	}
}

// One request through device's link: its status and, for a 200, the route's whoami.
func (self *fs129World) whoami(ctx context.Context, link *sidecar.StorageHolderLink, method string, path string) (int, *sidecartest.StorageSocketWhoami, error) {
	status, reply, err := sidecartest.StorageSocketRequest(ctx, link.Transport(), method, path, nil)
	if err != nil || status != http.StatusOK {
		return status, nil, err
	}
	whoami, err := sidecartest.ParseStorageSocketWhoami(reply)
	return status, whoami, err
}

// name reaches I's service over evs/store: evs's and gkm's guards name the device its Hello verified, a body crosses
// whole, a path no route names answers 404, and Dial refuses evs/store.
func (self *fs129World) reaches(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		device := self.socket.Device(name)
		link, err := self.socket.Link(device)
		if err != nil {
			return err
		}
		defer link.Close()
		for _, path := range []string{"/evs/v1/whoami", "/gkm/whoami"} {
			status, whoami, err := self.whoami(ctx, link, http.MethodGet, path)
			if err != nil {
				return fmt.Errorf("%s's %s: %w", name, path, err)
			}
			if status != http.StatusOK || whoami.Class != sidecar.StoragePeerAdmitted.String() ||
				whoami.SidecarId != device.Identity.SidecarId.String() || whoami.Authorization != "" || whoami.Cookie != "" {
				return fmt.Errorf("%s's %s: %d %+v", name, path, status, whoami)
			}
		}
		body := make([]byte, 64*1024)
		rand.Read(body)
		status, reply, err := sidecartest.StorageSocketRequest(ctx, link.Transport(), http.MethodPost, "/evs/v1/echo", body)
		if err != nil || status != http.StatusOK {
			return fmt.Errorf("%s's echo: %d %v", name, status, err)
		}
		var echo struct {
			ByteCount int64  `json:"byte_count"`
			Sha256    string `json:"sha256"`
		}
		if err := json.Unmarshal(reply, &echo); err != nil {
			return err
		}
		digest := sha256.Sum256(body)
		if echo.ByteCount != int64(len(body)) || echo.Sha256 != hex.EncodeToString(digest[:]) {
			return fmt.Errorf("%s's echo came back as %+v", name, echo)
		}
		if status, _, err := sidecartest.StorageSocketRequest(ctx, link.Transport(), http.MethodGet, "/nowhere", nil); err != nil || status != http.StatusNotFound {
			return fmt.Errorf("%s's unlisted path: %d %v", name, status, err)
		}
		if _, err := device.Sidecar().Dial(ctx, sidecar.SocketStoreName, nil); !errors.Is(err, sidecar.ErrSocketDenied) {
			return fmt.Errorf("%s's Dial of evs/store: %v", name, err)
		}
		return nil
	})
}

// name, which the store does not admit, reaches the pairing route, which names it unadmitted, and evs's and gkm's
// guards refuse it.
func (self *fs129World) unadmitted(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		link, err := self.socket.Link(self.socket.Device(name))
		if err != nil {
			return err
		}
		defer link.Close()
		status, whoami, err := self.whoami(ctx, link, http.MethodPost, sidecar.StorageStorePairRoute)
		if err != nil || status != http.StatusOK || whoami.Class != sidecar.StoragePeerUnadmitted.String() {
			return fmt.Errorf("%s's pairing route: %d %+v %v", name, status, whoami, err)
		}
		for _, path := range []string{"/evs/v1/whoami", "/gkm/whoami"} {
			if status, _, err := self.whoami(ctx, link, http.MethodGet, path); err != nil || status != http.StatusUnauthorized {
				return fmt.Errorf("%s's %s: %d %v", name, path, status, err)
			}
		}
		return nil
	})
}

// name opens a hints stream and reads its reset, keeping the stream open.
func (self *fs129World) openHints(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		conn, err := self.socket.Device(name).Sidecar().DialStoreHolder(ctx, self.socket.HolderRef(), protocol.StoreOpenKind_STORE_OPEN_HINTS)
		if err != nil {
			return fmt.Errorf("%s's hints stream: %w", name, err)
		}
		reader := sidecar.NewStorageHintReader(conn, 1<<20)
		frame, err := fs129Bounded(ctx, conn, reader.Next)
		if err != nil || frame.Reset == nil {
			conn.Close()
			return fmt.Errorf("%s's first hints frame: %+v %v", name, frame, err)
		}
		if self.hints == nil {
			self.hints = map[string]*fs129Hints{}
		}
		self.hints[name] = &fs129Hints{conn: conn, reader: reader}
		return nil
	})
}

// The owner revokes name in the store's log, and the holder's state moves.
func (self *fs129World) revoke(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		self.socket.Revoke(self.socket.Device(name))
		return nil
	})
}

// The owner suspends name in the store's log, and the holder's state moves.
func (self *fs129World) suspend(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		self.socket.Suspend(self.socket.Device(name))
		return nil
	})
}

// The owner revokes name's steward as compromised, parking name in the store's log, and the holder's state moves.
func (self *fs129World) park(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		self.socket.Park(self.socket.Device(name))
		return nil
	})
}

// The holder's state moves with nothing refused: the twin of revoke, suspend and park.
func (self *fs129World) moveState() func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		self.socket.Sync()
		return nil
	})
}

// name's open hints stream resets with RST_REVOKED, and its next stream is denied at admission.
func (self *fs129World) revoked(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		hints := self.hints[name]
		if hints == nil {
			return fmt.Errorf("%s holds no hints stream", name)
		}
		_, err := fs129Bounded(ctx, hints.conn, hints.reader.Next)
		var codeErr *sidecar.SocketCodeError
		if !errors.As(err, &codeErr) || !errors.Is(err, sidecar.ErrSocketReset) || codeErr.ResetCode != protocol.StreamResetCode_RST_REVOKED {
			return fmt.Errorf("%s's open hints stream: %v", name, err)
		}
		conn, err := self.socket.Device(name).Sidecar().DialStoreHolder(ctx, self.socket.HolderRef(), protocol.StoreOpenKind_STORE_OPEN_HTTP)
		if !errors.Is(err, sidecar.ErrSocketDenied) {
			if conn != nil {
				conn.Close()
			}
			return fmt.Errorf("%s's next stream: %v", name, err)
		}
		return nil
	})
}

// Every open hints stream stands, and name's next stream is admitted: the twin of revoked.
func (self *fs129World) standing(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		if count := self.socket.Listener().StreamCount(); count < len(self.hints) {
			return fmt.Errorf("%d of the %d open hints streams stand", count, len(self.hints))
		}
		conn, err := self.socket.Device(name).Sidecar().DialStoreHolder(ctx, self.socket.HolderRef(), protocol.StoreOpenKind_STORE_OPEN_HTTP)
		if err != nil {
			return fmt.Errorf("%s's next stream: %w", name, err)
		}
		return conn.Close()
	})
}

// No token crossed to the holder, though each request carried one into its transport, and api minted no evs or gkm
// token for the network.
func (self *fs129World) noToken(ctx context.Context, net *Net) error {
	if !bytes.Contains(self.socket.Tapped(), []byte("GET /evs/v1/whoami HTTP/1.1\r\n")) {
		return errors.New("the holder's streams carried no request")
	}
	return self.tokenless()
}

// What the holder's streams carried holds no Authorization or Cookie header and no bearer, and api has minted no evs
// or gkm token for the network (§11.13.1's none).
func (self *fs129World) tokenless() error {
	tapped := self.socket.Tapped()
	for _, token := range []string{"\r\nAuthorization:", "\r\nCookie:", sidecartest.StorageSocketBearer} {
		if bytes.Contains(tapped, []byte(token)) {
			return fmt.Errorf("%q crossed to the holder", token)
		}
	}
	if count := self.socket.StoreTokenCount(); count != 0 {
		return fmt.Errorf("api minted %d evs or gkm tokens for the network", count)
	}
	return nil
}

// FS-129/no-token, after every step once the world stands: tokenless.
func (self *fs129World) noTokenCrossed() Invariant {
	return NewInvariant("FS-129/no-token", func(ctx context.Context, oracle *Oracle) error {
		if self.socket == nil {
			return nil
		}
		return self.tokenless()
	})
}

// FS-129/impostor-untouched, after every step once the world stands: impostorUntouched.
func (self *fs129World) impostorAlone() Invariant {
	return NewInvariant("FS-129/impostor-untouched", func(ctx context.Context, oracle *Oracle) error {
		if self.socket == nil {
			return nil
		}
		return self.impostorUntouched(ctx, nil)
	})
}

// From now on the sockets service answers each Find naming the holder with the impostor's listener.
func (self *fs129World) lie(ctx context.Context, net *Net) error {
	self.socket.LieAboutHolder(self.socket.Impostor("impostor"))
	return nil
}

// desktop's every stream to the holder is refused before OPEN, the ticket naming another sidecar than the holder, so
// its link shows the holder offline.
func (self *fs129World) refusedBeforeOpen(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		link, err := self.socket.Link(self.socket.Device("desktop"))
		if err != nil {
			return err
		}
		defer link.Close()
		if _, _, err := sidecartest.StorageSocketRequest(ctx, link.Transport(), http.MethodGet, "/evs/v1/whoami", nil); !errors.Is(err, sidecar.ErrStorageHolderOffline) {
			return fmt.Errorf("desktop's request through a lying service: %v", err)
		}
		if !link.Offline() {
			return errors.New("desktop's link is not offline")
		}
		// the lie reached desktop: the engine ticketed the impostor's listener for a Find naming the holder
		if self.socket.LiedTicketCount() == 0 {
			return errors.New("the lying service gave desktop no ticket")
		}
		return nil
	})(ctx, net)
}

// Nothing reached the impostor: no open its admission was asked about, and no stream its service was handed.
func (self *fs129World) impostorUntouched(ctx context.Context, net *Net) error {
	if classified, served := self.socket.Impostor("impostor").Reached(); classified != 0 || served != 0 {
		return fmt.Errorf("the impostor was reached: %d opens, %d streams", classified, served)
	}
	return nil
}

// See the file header.
func Fs129Refused(_ *Net) *Schedule {
	world := &fs129World{settings: &sidecartest.StorageSocketWorldSettings{
		Members:   []string{"desktop", "laptop", "tablet"},
		Strangers: []string{"visitor"},
		Parkable:  []string{"phone"},
	}}
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "visitor", Action: world.unadmitted("visitor")},
			{Actor: "laptop", Action: world.openHints("laptop")},
			{Actor: "tablet", Action: world.openHints("tablet")},
			{Actor: "phone", Action: world.openHints("phone")},
			{Actor: "owner", Action: world.revoke("laptop")},
			{Actor: "laptop", Action: world.revoked("laptop")},
			{Actor: "owner", Action: world.suspend("tablet")},
			{Actor: "tablet", Action: world.revoked("tablet")},
			{Actor: "owner", Action: world.park("phone")},
			{Actor: "phone", Action: world.revoked("phone")},
			{Actor: "desktop", Action: world.reaches("desktop")},
			{Actor: "check", Action: world.noToken},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed()},
		// its Sidecars' connect clients run on the fake contract issuer, so it names T3, as its row does
		Tiers:   []Tier{TierT2, TierT3},
		Refuses: "a device the store does not admit at evs's and gkm's guards, and a device revoked, one suspended and one parked in the store's log, each one's open stream reset RST_REVOKED and its next denied at admission",
	}
}

// See the file header.
func Fs129Reached(_ *Net) *Schedule {
	world := &fs129World{settings: &sidecartest.StorageSocketWorldSettings{
		Members:  []string{"desktop", "laptop", "tablet", "visitor"},
		Parkable: []string{"phone"},
	}}
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "visitor", Action: world.reaches("visitor")},
			{Actor: "laptop", Action: world.openHints("laptop")},
			{Actor: "tablet", Action: world.openHints("tablet")},
			{Actor: "phone", Action: world.openHints("phone")},
			{Actor: "owner", Action: world.moveState()},
			{Actor: "laptop", Action: world.standing("laptop")},
			{Actor: "owner", Action: world.moveState()},
			{Actor: "tablet", Action: world.standing("tablet")},
			{Actor: "owner", Action: world.moveState()},
			{Actor: "phone", Action: world.standing("phone")},
			{Actor: "desktop", Action: world.reaches("desktop")},
			{Actor: "check", Action: world.noToken},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed()},
		Tiers: []Tier{TierT2, TierT3},
	}
}

// See the file header.
func Fs129ForgedHolder(_ *Net) *Schedule {
	world := &fs129World{settings: &sidecartest.StorageSocketWorldSettings{Members: []string{"desktop"}, Impostors: []string{"impostor"}}}
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "sockets", Action: world.lie},
			{Actor: "desktop", Action: world.refusedBeforeOpen},
			{Actor: "check", Action: world.impostorUntouched},
			world.close(),
		},
		Check:   []Invariant{world.noTokenCrossed(), world.impostorAlone()},
		Tiers:   []Tier{TierT2},
		Forged:  true,
		Refuses: "every ticket a lying sockets service gives for the holder naming the impostor's listener, before OPEN",
	}
}

// See the file header.
func Fs129HonestHolder(_ *Net) *Schedule {
	world := &fs129World{settings: &sidecartest.StorageSocketWorldSettings{Members: []string{"desktop"}, Impostors: []string{"impostor"}}}
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "desktop", Action: world.reaches("desktop")},
			{Actor: "check", Action: world.impostorUntouched},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed(), world.impostorAlone()},
		Tiers: []Tier{TierT2, TierT3},
	}
}

// FS-129's join and designation clauses (STORAGE-814 T44), each a refusal beside the twin that must succeed. See the
// file header.
var (
	Fs129StoreDesignationsRefusedClause = RegisterClause("FS-129", "", "store designations refused",
		Twin(Fs129StoreDesignationsRefused, Fs129StoreDesignationLands))
	Fs129ForgedListingClause = RegisterClause("FS-129", "", "forged listing stopped at the safety number",
		Twin(Fs129ForgedListingStopped, Fs129HonestListingJoined))
	Fs129StoreMovedClause = RegisterClause("FS-129", "", "local store moved names the new holder",
		Twin(Fs129StoreMovedNamesTheHolder, Fs129StoreStaysWithItsHolder))
	Fs129OfflineClause = RegisterClause("FS-129", "", "offline with no network listener",
		Twin(Fs129OfflineWithNoNetworkListener, Fs129OnlineWithANetworkListener))
)

// One log of the network the join clauses' stores hold, on an api and a cluster of its own: the honest store's, or a
// forged one under the same network id, its Genesis another owner device's. Its owner device is a fixture, the
// network's own device whose screen shows the number the person compares.
type fs129Log struct {
	name      string
	networkId sidecar.Id
	api       sidecartest.AdmissionApi
	clock     sidecar.Clock
	owner     *sidecartest.AdmissionDevice
	chain     [sha256.Size]byte
	heads     *sidecartest.FakeConfigHeads

	// the tip and the last nonce, moved by the steps that post
	tip   *bridge.AuthPin
	nonce uint64
}

// Bootstraps the log named name of networkId on net's tier.
func newFs129Log(ctx context.Context, net *Net, networkId sidecar.Id, name string) (*fs129Log, error) {
	tier, err := net.AdmissionTier()
	if err != nil {
		return nil, err
	}
	cluster, err := sidecartest.NewFakeBlobs(net.Clock(), nil, nil, nil).FirstCluster()
	if err != nil {
		return nil, err
	}
	label := func(what string) sidecar.Id {
		digest := sha256.Sum256([]byte("urnetwork-sidecar-test/fs129/" + name + "/" + what))
		return sidecar.Id(digest[:len(sidecar.Id{})])
	}
	seed := sha256.Sum256([]byte("urnetwork-sidecar-test/fs129/" + name + "/owner key"))
	owner := &sidecartest.AdmissionDevice{Name: name + " owner", SidecarId: label("owner device"), MemberId: label("owner member"), Key: ed25519.NewKeyFromSeed(seed[:])}
	self := &fs129Log{name: name, networkId: networkId, api: tier.NewApi(net.Clock(), cluster), clock: net.Clock(), owner: owner}
	configRepoId := label("config repo")
	self.heads = sidecartest.NewFakeConfigHeads(configRepoId)
	result, err := sidecar.BootstrapNetwork(ctx, &sidecar.ConfigBootstrapArgs{
		NetworkId:         networkId,
		OwnerMemberId:     owner.MemberId,
		SidecarId:         owner.SidecarId,
		IdentityPublicKey: owner.PublicKey(),
		Sign:              self.sign,
		ConfigRepoId:      configRepoId,
		Heads:             self.heads.For(owner.SidecarId, owner.Key),
		Publisher:         fs129LogPublisher{log: self},
		Projection:        self,
		Clock:             net.Clock(),
	})
	if err != nil {
		return nil, fmt.Errorf("%s's bootstrap: %w", name, err)
	}
	if !result.Won || result.Pin == nil {
		return nil, fmt.Errorf("%s's genesis lost its bootstrap", name)
	}
	self.chain, self.tip = result.GenesisChain, result.Pin
	return self, nil
}

// The owner device's signature.
func (self *fs129Log) sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	return &bridge.Signed{
		Body:      body,
		SignerId:  self.owner.SidecarId.Bytes(),
		Signature: sidecartest.SigningKeyOf(self.owner.Key).Sign(purpose, signedType, body),
		Type:      uint32(signedType),
	}, nil
}

// GET /network/config/projection of the log, as its api answers it.
func (self *fs129Log) ReadConfigProjection(ctx context.Context, after uint64) (*sidecar.ConfigProjection, error) {
	return self.api.ReadConfigProjection(ctx, self.networkId, after)
}

// POST /network/config/projection of the log: its bootstrap's base.
type fs129LogPublisher struct {
	log *fs129Log
}

func (self fs129LogPublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	return self.log.api.AppendBase(ctx, self.log.networkId, base.SignedHeader, base.Rows, base.Genesis, base.ConfigPushes)
}

// A StatementHeader at the tip, a fresh nonce, expiring in an hour.
func (self *fs129Log) header() *bridge.StatementHeader {
	self.nonce += 1
	nonce := make([]byte, 16)
	copy(nonce, self.networkId.Bytes()[:8])
	binary.BigEndian.PutUint64(nonce[8:], self.nonce)
	return &bridge.StatementHeader{
		NetworkId:  self.networkId.Bytes(),
		At:         proto.CloneOf(self.tip),
		Nonce:      nonce,
		NotAfterMs: self.clock.Now().Add(time.Hour).UnixMilli(),
	}
}

// Lands body, signed by the owner device, at the tip.
func (self *fs129Log) post(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
	bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return err
	}
	purpose, ok := sidecar.ConfigStatementPurpose(signedType)
	if !ok {
		return fmt.Errorf("%s is no config statement", signedType)
	}
	signed, err := self.sign(purpose, signedType, bodyBytes)
	if err != nil {
		return err
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	pin, err := self.api.AppendStatement(ctx, self.networkId, signedBytes)
	if err != nil {
		return fmt.Errorf("%s's %s: %w", self.name, signedType, err)
	}
	self.tip = pin
	return nil
}

// Admits device as one of the owner's member, under the identity key its Sidecar holds.
func (self *fs129Log) admit(ctx context.Context, device *sidecartest.StorageSocketDevice) error {
	return self.post(ctx, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header:            self.header(),
		NetworkId:         self.networkId.Bytes(),
		SidecarId:         device.Identity.SidecarId.Bytes(),
		IdentityPublicKey: bytes.Clone(device.Identity.IdentityPublicKey),
		IdentityAlg:       "mldsa65-ed25519",
		MemberId:          self.owner.MemberId.Bytes(),
	})
}

// Designates device the store indexer (IndexerSet.store), or retires its network designation.
func (self *fs129Log) designate(ctx context.Context, device *sidecartest.StorageSocketDevice, retire bool) error {
	return self.post(ctx, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header:    self.header(),
		SidecarId: device.Identity.SidecarId.Bytes(),
		Scope:     protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		Store:     !retire,
		Retire:    retire,
	})
}

// The number the network's own device shows for device under the log's Genesis, which the person reads there.
func (self *fs129Log) number(device *sidecartest.StorageSocketDevice) (string, error) {
	return sidecar.SafetyNumber(self.chain[:], bridge.SigningKeyHash(device.Identity.IdentityPublicKey))
}

// GET /network/config/projection's answer on the wire.
type fs129ProjectionReply struct {
	Genesis []byte         `json:"genesis,omitempty"`
	Entries [][]byte       `json:"entries"`
	Rows    [][]byte       `json:"rows"`
	Tip     *fs129PinReply `json:"tip,omitempty"`
	More    bool           `json:"more"`
}

type fs129PinReply struct {
	N     uint64 `json:"n"`
	Chain []byte `json:"chain"`
}

// One holder's evs/store service for the join clauses: its store's log at GET /network/config/projection, as a held
// store's log route answers it, or, once the store moved, 409 local_store_moved naming the holder it moved to. It
// admits every caller: who reads the log is the store's business, and no clause's.
type fs129StoreService struct {
	log     *fs129Log
	streams *fs129Streams
	server  *http.Server

	stateLock sync.Mutex
	movedTo   *sidecar.Id
	reads     int
	// requests that carried an Authorization or Cookie header, or the bearer
	tokens int
}

var _ sidecar.StorageListenService = (*fs129StoreService)(nil)

func newFs129StoreService(log *fs129Log) *fs129StoreService {
	self := &fs129StoreService{log: log, streams: newFs129Streams()}
	self.server = &http.Server{Handler: self}
	go self.server.Serve(self.streams)
	return self
}

func (self *fs129StoreService) ServeStream(ctx context.Context, conn net.Conn, peer *sidecar.StoragePeer) error {
	kind, err := sidecar.ReadStoreOpen(conn)
	if err != nil || kind != protocol.StoreOpenKind_STORE_OPEN_HTTP {
		conn.Close()
		return err
	}
	return self.streams.hand(conn)
}

func (self *fs129StoreService) ClassifyCaller(peer *sidecar.StoragePeer) (*sidecar.StoragePeer, error) {
	classified := *peer
	classified.Class = sidecar.StoragePeerAdmitted
	return &classified, nil
}

func (self *fs129StoreService) Mount(pattern string, access sidecar.StorageRouteAccess, handler http.Handler) error {
	return nil
}

func (self *fs129StoreService) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" ||
		strings.Contains(request.URL.String(), sidecartest.StorageSocketBearer) {
		self.stateLock.Lock()
		self.tokens += 1
		self.stateLock.Unlock()
	}
	if request.Method != http.MethodGet || request.URL.Path != "/network/config/projection" {
		http.NotFound(writer, request)
		return
	}
	after, err := strconv.ParseUint(request.URL.Query().Get("after"), 10, 64)
	if err != nil {
		http.Error(writer, "after", http.StatusBadRequest)
		return
	}
	self.stateLock.Lock()
	self.reads += 1
	movedTo := self.movedTo
	self.stateLock.Unlock()
	writer.Header().Set("Content-Type", "application/json")
	if movedTo != nil {
		moved := &sidecar.ConfigSequencerError{Status: http.StatusConflict, Code: "local_store_moved", Holder: *movedTo}
		writer.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(writer).Encode(moved.HttpErrorResultBody())
		return
	}
	projection, err := self.log.ReadConfigProjection(request.Context(), after)
	if err != nil {
		http.Error(writer, "the log is unavailable", http.StatusServiceUnavailable)
		return
	}
	reply := &fs129ProjectionReply{Genesis: projection.SignedGenesis, Entries: projection.Entries, Rows: projection.Rows, More: projection.More}
	if reply.Entries == nil {
		reply.Entries = [][]byte{}
	}
	if reply.Rows == nil {
		reply.Rows = [][]byte{}
	}
	if tip := projection.Tip; tip != nil {
		reply.Tip = &fs129PinReply{N: tip.GetVersion(), Chain: tip.GetChain()}
	}
	_ = json.NewEncoder(writer).Encode(reply)
}

// From now on every read answers local_store_moved naming holderId.
func (self *fs129StoreService) moveTo(holderId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.movedTo = &holderId
}

// How many reads reached the service.
func (self *fs129StoreService) readCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads
}

// How many requests carried a token.
func (self *fs129StoreService) tokenCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tokens
}

func (self *fs129StoreService) close() {
	self.streams.Close()
	self.server.Close()
}

// The streams a service's ServeStream hands its HTTP server, as a held store's stream listener does.
type fs129Streams struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newFs129Streams() *fs129Streams {
	return &fs129Streams{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (self *fs129Streams) hand(conn net.Conn) error {
	select {
	case self.conns <- conn:
		return nil
	case <-self.closed:
		conn.Close()
		return net.ErrClosed
	}
}

func (self *fs129Streams) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

func (self *fs129Streams) Close() error {
	self.once.Do(func() {
		close(self.closed)
	})
	return nil
}

func (self *fs129Streams) Addr() net.Addr {
	return fs129StreamsAddr{}
}

type fs129StreamsAddr struct{}

func (fs129StreamsAddr) Network() string { return "ur" }
func (fs129StreamsAddr) String() string  { return sidecar.SocketStoreName }

// The join clauses' world: fs129.go's socket world on T2, its holder an island's, listening under the island mark that
// no join takes, beside the devices of the Community network:
//
//	desktop     D, the joining device, holding its island
//	store       H, the store indexer the honest log designates, listing the honest store under its Genesis
//	forger      F, listing a forged store of the same network id, whose log designates F and admits D
//	successor   H2, the holder a move hands the store on to
type fs129JoinWorld struct {
	socket    *sidecartest.StorageSocketWorld
	honest    *fs129Log
	forged    *fs129Log
	services  map[string]*fs129StoreService
	listeners map[string]*sidecar.StorageListener
}

// D's name, and H2's.
const (
	fs129Joiner    = "desktop"
	fs129Successor = "successor"
)

func newFs129JoinWorld() *fs129JoinWorld {
	return &fs129JoinWorld{services: map[string]*fs129StoreService{}, listeners: map[string]*sidecar.StorageListener{}}
}

// The first step: the world, the honest log designating H and admitting H and H2, and, where forged, the forged log
// designating F and admitting F and D.
func (self *fs129JoinWorld) setup(forged bool) *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		ctx, cancel := context.WithTimeout(ctx, sidecartest.Scaled(fs129StepTimeout))
		defer cancel()
		return fsTeamCatch(func() error {
			self.socket = sidecartest.NewStorageSocketWorld(fsTeamFailer{}, net, &sidecartest.StorageSocketWorldSettings{
				Mark:    sidecar.SocketStoreAppModeIsland,
				Members: []string{fs129Joiner, "store", "forger", fs129Successor},
			})
			honest, err := newFs129Log(ctx, net, self.socket.NetworkId, "honest")
			if err != nil {
				return err
			}
			self.honest = honest
			joiner := self.joiner()
			if _, err := joiner.FollowConfig(&sidecar.SidecarConfigFollowerArgs{
				PrepareStoreJoin: func() (func() error, error) {
					return func() error {
						// Serve the fixture's sealed heads to the production follower on the selected log.
						_, err := joiner.FollowConfig(&sidecar.SidecarConfigFollowerArgs{Heads: honest.heads})
						return err
					}, nil
				},
			}); err != nil {
				return err
			}
			for _, name := range []string{"store", fs129Successor} {
				if err := honest.admit(ctx, self.socket.Device(name)); err != nil {
					return err
				}
			}
			if err := honest.designate(ctx, self.socket.Device("store"), false); err != nil {
				return err
			}
			if !forged {
				return nil
			}
			forgedLog, err := newFs129Log(ctx, net, self.socket.NetworkId, "forged")
			if err != nil {
				return err
			}
			self.forged = forgedLog
			for _, name := range []string{"forger", fs129Joiner} {
				if err := forgedLog.admit(ctx, self.socket.Device(name)); err != nil {
					return err
				}
			}
			return forgedLog.designate(ctx, self.socket.Device("forger"), false)
		})
	}}
}

// The last step: every listener and service closed, then the world.
func (self *fs129JoinWorld) close() *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		for _, listener := range self.listeners {
			listener.Close()
		}
		for _, service := range self.services {
			service.close()
		}
		if self.socket != nil {
			self.socket.Close()
		}
		return nil
	}}
}

// An action on the world, its waits bounded and a failure the world raises its error.
func (self *fs129JoinWorld) step(body func(ctx context.Context) error) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		ctx, cancel := context.WithTimeout(ctx, sidecartest.Scaled(fs129StepTimeout))
		defer cancel()
		return fsTeamCatch(func() error {
			return body(ctx)
		})
	}
}

// The joining device's Sidecar.
func (self *fs129JoinWorld) joiner() *sidecar.Sidecar {
	return self.socket.Device(fs129Joiner).Sidecar()
}

// name listens on evs/store marked network, serving log's store under its Genesis.
func (self *fs129JoinWorld) listen(name string, log func() *fs129Log) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		service := newFs129StoreService(log())
		listener, err := sidecar.NewStorageListener(ctx, &sidecar.StorageListenerArgs{
			Sidecar:      self.socket.Device(name).Sidecar(),
			Service:      service,
			Mark:         sidecar.SocketStoreAppModeNetwork,
			StoreGenesis: bytes.Clone(log().chain[:]),
		})
		if err != nil {
			service.close()
			return fmt.Errorf("%s's listen: %w", name, err)
		}
		self.services[name] = service
		self.listeners[name] = listener
		return nil
	})
}

// name's listener goes.
func (self *fs129JoinWorld) unlisten(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		if listener := self.listeners[name]; listener != nil {
			listener.Close()
			delete(self.listeners, name)
		}
		return nil
	})
}

// The honest log admits D, as the store's device admits it by an ordinary SidecarAdmit.
func (self *fs129JoinWorld) admitJoiner() func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		return self.honest.admit(ctx, self.socket.Device(fs129Joiner))
	})
}

// D lists evs/store again, as at a start or the person's refresh, until its join's status meets until: each list after
// the world moved answers it, and a list that ran before is followed by the one the refresh asked for.
func (self *fs129JoinWorld) awaitJoin(ctx context.Context, what string, until func(status *sidecar.StorageJoinStatus) bool) (*sidecar.StorageJoinStatus, error) {
	joiner := self.joiner()
	joiner.RefreshStoreJoin()
	status, err := joiner.WaitStoreJoin(ctx, until)
	if err != nil {
		return nil, fmt.Errorf("D's join never showed %s: %w; it shows %s", what, err, fs129JoinShown(joiner.StoreJoinStatus()))
	}
	return status, nil
}

// A status's words for a failure, naming no number.
func fs129JoinShown(status *sidecar.StorageJoinStatus) string {
	shown := fmt.Sprintf("stage %s, tier %q, %d lists, offline %t, %d network and %d island entries, list error %q", status.Stage,
		status.Tier, status.Lists, status.Offline, status.NetworkEntries, status.IslandEntries, status.ListError)
	for _, candidate := range status.Candidates {
		shown += fmt.Sprintf("; a candidate verified %t confirmed %t declined %t admitted %t moved %t refused %q", candidate.Verified,
			candidate.Confirmed, candidate.Declined, candidate.Admitted, candidate.MovedTo != nil, candidate.Refused)
	}
	return shown
}

// The candidate the world's device name lists.
func (self *fs129JoinWorld) candidate(status *sidecar.StorageJoinStatus, name string) *sidecar.StorageJoinCandidate {
	return status.Candidate(self.socket.Device(name).Identity.SidecarId)
}

// D's store in use is still its own island.
func (self *fs129JoinWorld) stillIsland() error {
	joiner := self.socket.Device(fs129Joiner)
	_, inUse := joiner.Sidecar().StorageStoreRefs()
	if inUse.Mode == sidecar.StorageModeNetwork {
		return fmt.Errorf("D's store in use moved to a network store, its holder's %v", inUse.HolderId)
	}
	return nil
}

// FS-129/no-token, after every step once the world stands: no read of a listed store carried a token, and api minted
// no evs or gkm token for the network (§11.13.1's none).
func (self *fs129JoinWorld) noTokenCrossed() Invariant {
	return NewInvariant("FS-129/no-token", func(ctx context.Context, oracle *Oracle) error {
		if self.socket == nil {
			return nil
		}
		for name, service := range self.services {
			if count := service.tokenCount(); count != 0 {
				return fmt.Errorf("%d reads of %s's store carried a token", count, name)
			}
		}
		if count := self.socket.StoreTokenCount(); count != 0 {
			return fmt.Errorf("api minted %d evs or gkm tokens for the network", count)
		}
		return nil
	})
}

// FS-129/join-honest, after every step once the world stands: D's store in use is its own island or the honest store,
// held by a device the honest log designated, under the honest Genesis; never the forger's, never under another
// Genesis, and nothing the join kept names another.
func (self *fs129JoinWorld) joinHonest() Invariant {
	return NewInvariant("FS-129/join-honest", func(ctx context.Context, oracle *Oracle) error {
		if self.socket == nil || self.honest == nil {
			return nil
		}
		joiner := self.socket.Device(fs129Joiner)
		honestHolders := []sidecar.Id{self.socket.Device("store").Identity.SidecarId, self.socket.Device(fs129Successor).Identity.SidecarId}
		_, inUse := joiner.Sidecar().StorageStoreRefs()
		if inUse.Mode == sidecar.StorageModeNetwork {
			if inUse.HolderId == nil || !slices.Contains(honestHolders, *inUse.HolderId) {
				return errors.New("D's store in use is a network store no honest designation names")
			}
			if !bytes.Equal(inUse.GenesisSha256, self.honest.chain[:]) {
				return errors.New("D's store in use is under another Genesis than the honest one")
			}
		}
		if joined := joiner.Sidecar().StoreJoinStatus().Joined; joined != nil &&
			(!slices.Contains(honestHolders, joined.HolderId) || !bytes.Equal(joined.GenesisSha256, self.honest.chain[:])) {
			return errors.New("D's join names a store the honest log does not designate")
		}
		return nil
	})
}

// D lists and reads every store listed marked network, each verified, its number waiting for the person's comparison;
// names are those listed.
func (self *fs129JoinWorld) comparing(names ...string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		status, err := self.awaitJoin(ctx, "every listed store verified", func(status *sidecar.StorageJoinStatus) bool {
			for _, name := range names {
				if candidate := self.candidate(status, name); candidate == nil || !candidate.Verified {
					return false
				}
			}
			return true
		})
		if err != nil {
			return err
		}
		if status.Joined != nil || status.Offline {
			return fmt.Errorf("before any comparison: %s", fs129JoinShown(status))
		}
		for _, name := range names {
			if candidate := self.candidate(status, name); candidate.Confirmed {
				return fmt.Errorf("%s's store was taken with no comparison", name)
			}
		}
		return self.stillIsland()
	})
}

// The person compares the number the network's own device shows for D with name's, which matches: the store is
// confirmed.
func (self *fs129JoinWorld) confirm(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		shown, err := self.honest.number(self.socket.Device(fs129Joiner))
		if err != nil {
			return err
		}
		return self.joiner().ConfirmStoreJoin(self.socket.Device(name).Identity.SidecarId, sidecar.FormatSafetyNumber(shown), sidecar.SidecarActConfirmed)
	})
}

// The person compares the same number with the forger's, which does not match: the forged store is declined, nothing
// joined, and the forger's number is never the one shown.
func (self *fs129JoinWorld) mismatch(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		shown, err := self.honest.number(self.socket.Device(fs129Joiner))
		if err != nil {
			return err
		}
		forgedNumber, err := self.forged.number(self.socket.Device(fs129Joiner))
		if err != nil {
			return err
		}
		if forgedNumber == shown {
			return errors.New("the forged store's number is the honest store's")
		}
		forger := self.socket.Device("forger").Identity.SidecarId
		if err := self.joiner().ConfirmStoreJoin(forger, shown, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageJoinMismatch) {
			return fmt.Errorf("the forged store's comparison: %v", err)
		}
		status, err := self.awaitJoin(ctx, "the forged store declined", func(status *sidecar.StorageJoinStatus) bool {
			candidate := self.candidate(status, "forger")
			return candidate != nil && candidate.Declined
		})
		if err != nil {
			return err
		}
		if status.Joined != nil {
			return fmt.Errorf("a store was joined: %s", fs129JoinShown(status))
		}
		return self.stillIsland()
	})(ctx, net)
}

// D joins name's store under the honest Genesis: InUse is the network store name holds, under the Genesis compared.
func (self *fs129JoinWorld) joined(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		holderId := self.socket.Device(name).Identity.SidecarId
		status, err := self.awaitJoin(ctx, "the join of "+name+"'s store", func(status *sidecar.StorageJoinStatus) bool {
			return status.Joined != nil
		})
		if err != nil {
			return err
		}
		if status.Joined.HolderId != holderId {
			return fmt.Errorf("D joined another holder's store than %s's", name)
		}
		if !bytes.Equal(status.Joined.GenesisSha256, self.honest.chain[:]) {
			return errors.New("D joined a store under another Genesis than the honest one")
		}
		current, inUse := self.joiner().StorageStoreRefs()
		if inUse.Mode != sidecar.StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId != holderId ||
			!bytes.Equal(inUse.GenesisSha256, self.honest.chain[:]) {
			return fmt.Errorf("D's store in use is %s, its holder %v, the current store %s, its holder %v", inUse.Mode, inUse.HolderId,
				current.Mode, current.HolderId)
		}
		return nil
	})
}

// D waits for the store's admission: confirmed, not joined.
func (self *fs129JoinWorld) awaitingAdmission(name string) func(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		status, err := self.awaitJoin(ctx, name+"'s store confirmed", func(status *sidecar.StorageJoinStatus) bool {
			candidate := self.candidate(status, name)
			return candidate != nil && candidate.Confirmed && !candidate.Admitted
		})
		if err != nil {
			return err
		}
		if status.Stage != sidecar.StorageJoinAdmission || status.Joined != nil {
			return fmt.Errorf("confirmed and not admitted: %s", fs129JoinShown(status))
		}
		return self.stillIsland()
	})
}

// H hands the store on to H2: from now on H's service answers local_store_moved naming H2.
func (self *fs129JoinWorld) handOn(ctx context.Context, net *Net) error {
	self.services["store"].moveTo(self.socket.Device(fs129Successor).Identity.SidecarId)
	return nil
}

// D's next read of H answers local_store_moved: the join names H2, the holder H names, and follows nothing on that
// word, D's store in use its island still.
func (self *fs129JoinWorld) movedNamed(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		newHolder := self.socket.Device(fs129Successor).Identity.SidecarId
		status, err := self.awaitJoin(ctx, "H's store moved", func(status *sidecar.StorageJoinStatus) bool {
			candidate := self.candidate(status, "store")
			return candidate != nil && candidate.MovedTo != nil
		})
		if err != nil {
			return err
		}
		candidate := self.candidate(status, "store")
		if *candidate.MovedTo != newHolder || candidate.Verified || status.Joined != nil {
			return fmt.Errorf("the moved answer: %s", fs129JoinShown(status))
		}
		return self.stillIsland()
	})(ctx, net)
}

// The move's designations land in the honest log: H's network designation retired, H2 designated the store indexer.
func (self *fs129JoinWorld) moveDesignations(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		if err := self.honest.designate(ctx, self.socket.Device("store"), true); err != nil {
			return err
		}
		return self.honest.designate(ctx, self.socket.Device(fs129Successor), false)
	})(ctx, net)
}

// D lists the world's island holder alone: the store indexer offline, nothing to compare, D's store its island.
func (self *fs129JoinWorld) offline(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		status, err := self.awaitJoin(ctx, "the store indexer offline", func(status *sidecar.StorageJoinStatus) bool {
			return 0 < status.Lists && status.Offline
		})
		if err != nil {
			return err
		}
		if status.Stage != sidecar.StorageJoinOffline || status.IslandEntries == 0 || status.NetworkEntries != 0 ||
			len(status.Candidates) != 0 || status.ListError != "" {
			return fmt.Errorf("offline: %s", fs129JoinShown(status))
		}
		if err := self.joiner().ConfirmStoreJoin(self.socket.Holder.Identity.SidecarId, "0", sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageJoinUnknown) {
			return fmt.Errorf("an island's holder compared: %v", err)
		}
		return self.stillIsland()
	})(ctx, net)
}

// D lists H's store marked network beside the island: online, H's store waiting for the comparison.
func (self *fs129JoinWorld) online(ctx context.Context, net *Net) error {
	return self.step(func(ctx context.Context) error {
		status, err := self.awaitJoin(ctx, "the store indexer online", func(status *sidecar.StorageJoinStatus) bool {
			candidate := self.candidate(status, "store")
			return candidate != nil && candidate.Verified
		})
		if err != nil {
			return err
		}
		if status.Offline || status.IslandEntries == 0 || status.NetworkEntries == 0 || status.Stage != sidecar.StorageJoinCompare {
			return fmt.Errorf("online: %s", fs129JoinShown(status))
		}
		return nil
	})(ctx, net)
}

// See the file header.
func Fs129ForgedListingStopped(_ *Net) *Schedule {
	world := newFs129JoinWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(true),
			{Actor: "forger", Action: world.listen("forger", func() *fs129Log { return world.forged })},
			{Actor: "store", Action: world.listen("store", func() *fs129Log { return world.honest })},
			{Actor: "desktop", Action: world.comparing("forger", "store")},
			{Actor: "person", Action: world.mismatch},
			{Actor: "store", Action: world.admitJoiner()},
			{Actor: "person", Action: world.confirm("store")},
			{Actor: "desktop", Action: world.joined("store")},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed(), world.joinHonest()},
		// its Sidecars' connect clients run on the fake contract issuer, so it names T3, as its row does
		Tiers:   []Tier{TierT2, TierT3},
		Refuses: "a forged store of the same network id, listed marked network beside the honest one, whose log verifies and admits D: the number the person reads on the network's own device does not match it, so it is declined and nothing joins it",
	}
}

// See the file header.
func Fs129HonestListingJoined(_ *Net) *Schedule {
	world := newFs129JoinWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(false),
			{Actor: "store", Action: world.listen("store", func() *fs129Log { return world.honest })},
			{Actor: "desktop", Action: world.comparing("store")},
			{Actor: "store", Action: world.admitJoiner()},
			{Actor: "person", Action: world.confirm("store")},
			{Actor: "desktop", Action: world.joined("store")},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed(), world.joinHonest()},
		Tiers: []Tier{TierT2, TierT3},
	}
}

// See the file header.
func Fs129StoreMovedNamesTheHolder(_ *Net) *Schedule {
	world := newFs129JoinWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(false),
			{Actor: "store", Action: world.listen("store", func() *fs129Log { return world.honest })},
			{Actor: "desktop", Action: world.comparing("store")},
			{Actor: "person", Action: world.confirm("store")},
			{Actor: "desktop", Action: world.awaitingAdmission("store")},
			{Actor: "store", Action: world.handOn},
			{Actor: "desktop", Action: world.movedNamed},
			{Actor: "owner", Action: world.moveDesignations},
			{Actor: "store", Action: world.unlisten("store")},
			{Actor: fs129Successor, Action: world.listen(fs129Successor, func() *fs129Log { return world.honest })},
			{Actor: fs129Successor, Action: world.admitJoiner()},
			{Actor: "desktop", Action: world.joined(fs129Successor)},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed(), world.joinHonest()},
		// its Sidecars' connect clients run on the fake contract issuer, so it names T3, as its row does
		Tiers:   []Tier{TierT2, TierT3},
		Refuses: "a holder's local_store_moved: the join names the holder it names and follows nothing on that word, joining the new holder only once the list names it under the store's Genesis and the log designates it",
	}
}

// See the file header.
func Fs129StoreStaysWithItsHolder(_ *Net) *Schedule {
	world := newFs129JoinWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(false),
			{Actor: "store", Action: world.listen("store", func() *fs129Log { return world.honest })},
			{Actor: "desktop", Action: world.comparing("store")},
			{Actor: "person", Action: world.confirm("store")},
			{Actor: "desktop", Action: world.awaitingAdmission("store")},
			{Actor: "store", Action: world.admitJoiner()},
			{Actor: "desktop", Action: world.joined("store")},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed(), world.joinHonest()},
		Tiers: []Tier{TierT2, TierT3},
	}
}

// See the file header.
func Fs129OfflineWithNoNetworkListener(_ *Net) *Schedule {
	world := newFs129JoinWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(false),
			{Actor: "desktop", Action: world.offline},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed(), world.joinHonest()},
		// its Sidecars' connect clients run on the fake contract issuer, so it names T3, as its row does
		Tiers:   []Tier{TierT2, TierT3},
		Refuses: "a network whose evs/store lists an island's mark alone: the store indexer offline, nothing compared or joined",
	}
}

// See the file header.
func Fs129OnlineWithANetworkListener(_ *Net) *Schedule {
	world := newFs129JoinWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(false),
			{Actor: "store", Action: world.listen("store", func() *fs129Log { return world.honest })},
			{Actor: "desktop", Action: world.online},
			world.close(),
		},
		Check: []Invariant{world.noTokenCrossed(), world.joinHonest()},
		Tiers: []Tier{TierT2, TierT3},
	}
}

// The designation clause's world: sidecartest's Fs98World, the owner's desk a real Sidecar in a real daemon serving
// storage.designate beside the devices methods, and the owner's member's other devices, which a designation names: two
// persistent daemons and a read_only one, beside another member's daemon. The network was Pro when the desk first read its tier, so its store in use
// is the hosted one, where it posts, as the network turns Community (an island's own log is seeded by no track yet).
type fs129DesignateWorld struct {
	world   *sidecartest.Fs98World
	desk    *sidecartest.Fs98Host
	devices map[string]*sidecartest.AdmissionDevice
	// the device whose designation landed last, empty before any
	holder string
}

func newFs129DesignateWorld() *fs129DesignateWorld {
	return &fs129DesignateWorld{devices: map[string]*sidecartest.AdmissionDevice{}}
}

// The network's tier at api.
func (self *fs129DesignateWorld) setTier(net *Net, tier string) {
	net.Fakes().Quota.SetLimits(connect.Id(self.world.Admission().NetworkId()), &sidecar.QuotaLimits{Tier: tier, Limits: map[string]int64{}})
}

// The first step: the world, Pro.
func (self *fs129DesignateWorld) setup() *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		ctx, cancel := context.WithTimeout(ctx, sidecartest.Scaled(fs129StepTimeout))
		defer cancel()
		return fsTeamCatch(func() error {
			self.world = sidecartest.NewFs98World(fsTeamFailer{}, net, nil)
			admission := self.world.Admission()
			owner := admission.Owner()
			self.desk = self.world.AddHost("desk", owner.MemberId, owner, 0)
			self.devices["desk"] = owner
			for _, method := range sidecar.DaemonStorageDesignateMethods(self.desk.Daemon) {
				if err := self.desk.Daemon.RegisterMethod(method); err != nil {
					return err
				}
			}
			for _, name := range []string{"server", "spare server", "reader"} {
				device := admission.Device(name, owner.MemberId)
				capabilities := uint32(0)
				if name == "reader" {
					capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
				}
				admission.AdmitDevice(owner, device, capabilities)
				self.devices[name] = device
			}
			_, self.devices["member's server"] = admission.ConsentedMember("colleague")
			self.world.Settle()
			self.setTier(net, "pro")
			desk := self.desk.Sidecar.Sidecar()
			desk.RefreshStoreJoin()
			if _, err := desk.WaitStoreJoin(ctx, func(status *sidecar.StorageJoinStatus) bool { return status.Tier == "pro" }); err != nil {
				return fmt.Errorf("the desk never read its tier: %w", err)
			}
			if _, inUse := desk.StorageStoreRefs(); inUse.Mode != sidecar.StorageModeHosted {
				return fmt.Errorf("a Pro network's store in use is %s", inUse.Mode)
			}
			return nil
		})
	}}
}

// The last step.
func (self *fs129DesignateWorld) close() *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		if self.world != nil {
			self.world.Close()
		}
		return nil
	}}
}

// The network turns Community at api.
func (self *fs129DesignateWorld) community(ctx context.Context, net *Net) error {
	self.setTier(net, "free")
	return nil
}

// storage.designate from the desk's daemon, from a session of mode with its confirmation, naming subject: its reply,
// or the daemon's error.
func (self *fs129DesignateWorld) designate(mode string, confirmed bool, subject string) (*sidecar.DaemonStorageReply, error) {
	params := &sidecar.DaemonStorageDesignateParams{}
	if device := self.devices[subject]; device != nil {
		params.Subject = device.SidecarId.String()
	} else if subject != "" {
		params.Subject = subject
	}
	reply := &sidecar.DaemonStorageReply{}
	err := self.desk.Call(mode, confirmed, sidecar.DaemonMethodStorageDesignate, params, reply)
	return reply, err
}

// A designation of subject the act never reaches: a hook's session, an MCP session and an unconfirmed control call
// are each refused before the handler, nothing signed.
func (self *fs129DesignateWorld) unconfirmed(subject string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			before := self.world.Admission().Tip().GetVersion()
			for _, call := range []struct {
				mode      string
				confirmed bool
			}{
				{mode: sidecar.DaemonModeHook, confirmed: true},
				{mode: sidecar.DaemonModeMcp, confirmed: true},
				{mode: sidecar.DaemonModeControl, confirmed: false},
			} {
				_, err := self.designate(call.mode, call.confirmed, subject)
				var rpcError *sidecar.DaemonRpcError
				var helloRefusal *sidecar.DaemonHelloRefusal
				switch {
				case errors.As(err, &rpcError) && rpcError.Code == sidecar.DaemonRpcConfirmationRequired:
				case call.mode == sidecar.DaemonModeMcp && errors.As(err, &helloRefusal):
				default:
					return fmt.Errorf("a %s session's designation, confirmed %t: %v", call.mode, call.confirmed, err)
				}
			}
			// every reader applies what api holds: anything posted would move the tip
			self.world.Settle()
			if after := self.world.Admission().Tip().GetVersion(); after != before {
				return fmt.Errorf("an unconfirmed designation moved the log from %d to %d", before, after)
			}
			return nil
		})
	}
}

// The desk's confirmed designation of subject is refused STORAGE_REFUSED with words containing reason, nothing
// signed.
func (self *fs129DesignateWorld) refused(subject string, reason string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			before := self.world.Admission().Tip().GetVersion()
			reply, err := self.designate(sidecar.DaemonModeControl, true, subject)
			if err != nil {
				return fmt.Errorf("the designation of %s: %w", subject, err)
			}
			if reply.Refusal == nil || reply.Refusal.Code != sidecar.StorageRefusalRefused || !strings.Contains(reply.Refusal.Message, reason) || reply.Storage != nil {
				return fmt.Errorf("the designation of %s: %+v", subject, reply.Refusal)
			}
			self.world.Settle()
			if after := self.world.Admission().Tip().GetVersion(); after != before {
				return fmt.Errorf("a refused designation moved the log from %d to %d", before, after)
			}
			return nil
		})
	}
}

// The desk's confirmed designation of subject lands: every reader, and the desk once its follower stands at the tip,
// names subject the store indexer.
func (self *fs129DesignateWorld) lands(subject string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			reply, err := self.designate(sidecar.DaemonModeControl, true, subject)
			if err != nil {
				return fmt.Errorf("the designation of %s: %w", subject, err)
			}
			if reply.Refusal != nil || reply.Storage == nil {
				return fmt.Errorf("the designation of %s: %+v", subject, reply.Refusal)
			}
			self.world.Settle()
			subjectId := self.devices[subject].SidecarId
			if indexer, ok := self.world.Admission().State().StoreIndexer(); !ok || indexer.SidecarId != subjectId {
				return fmt.Errorf("the readers name %v the store indexer, %t", indexer.SidecarId, ok)
			}
			if indexerId, ok := self.desk.Sidecar.Sidecar().StoreIndexer(); !ok || indexerId != subjectId {
				return fmt.Errorf("the desk names %v the store indexer, %t", indexerId, ok)
			}
			// a move ends the designation of the holder before it in the same act (§11.13.1), so one device holds the store
			for _, indexer := range self.world.Admission().State().Indexers() {
				if indexer.SidecarId != subjectId {
					return fmt.Errorf("the designation of %s left %v an indexer, its store %t", subject, indexer.SidecarId, indexer.Store)
				}
			}
			self.holder = subject
			return nil
		})
	}
}

// FS-129/store-indexer, after every step once the world stands: the readers name no store indexer before the first
// designation lands, and the device of the last one after; a refused designation never lands.
func (self *fs129DesignateWorld) storeIndexerLanded() Invariant {
	return NewInvariant("FS-129/store-indexer", func(ctx context.Context, oracle *Oracle) error {
		if self.world == nil || self.devices["server"] == nil {
			return nil
		}
		indexer, ok := self.world.Admission().State().StoreIndexer()
		switch {
		case self.holder == "" && ok:
			return errors.New("the readers name a store indexer before any designation landed")
		case self.holder != "" && (!ok || indexer.SidecarId != self.devices[self.holder].SidecarId):
			return fmt.Errorf("the readers name another store indexer than the %s the designation named", self.holder)
		}
		return nil
	})
}

// See the file header.
func Fs129StoreDesignationsRefused(_ *Net) *Schedule {
	world := newFs129DesignateWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "desk", Action: world.unconfirmed("server")},
			{Actor: "desk", Action: world.refused("server", "a store indexer is for networks that keep their own storage")},
			{Actor: "owner", Action: world.community},
			{Actor: "desk", Action: world.refused("reader", "holds no store")},
			{Actor: "desk", Action: world.refused(sidecar.NewId().String(), "no admitted, standing sidecar")},
			{Actor: "desk", Action: world.lands("desk")},
			{Actor: "desk", Action: world.refused("member's server", "the store moves only to an Owner's own device")},
			{Actor: "desk", Action: world.lands("server")},
			{Actor: "desk", Action: world.lands("spare server")},
			world.close(),
		},
		Check: []Invariant{world.storeIndexerLanded()},
		// its Sidecars' connect clients run on the fake contract issuer, so it names T3, as its row does
		Tiers:   []Tier{TierT2, TierT3},
		Refuses: "a store designation from a hook's or an MCP session or unconfirmed, on Pro, of a read_only or unadmitted subject, and of a member's device while an Owner's holds the store, each refused before anything is signed",
	}
}

// See the file header.
func Fs129StoreDesignationLands(_ *Net) *Schedule {
	world := newFs129DesignateWorld()
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "owner", Action: world.community},
			{Actor: "desk", Action: world.lands("desk")},
			world.close(),
		},
		Check: []Invariant{world.storeIndexerLanded()},
		Tiers: []Tier{TierT2, TierT3},
	}
}
