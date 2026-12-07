//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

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
// FS-129's other clauses (the designation and its refusals, the store's first migration, the safety number, the
// listeners list's join, relayed and direct paths' debits, S2's pushes over a real evs engine on the held store) are
// other tracks', and its wakes and search cases later gates'. The exhaustive schedules (RunRow's explorer, every
// write's lost response and the child processes) are the review phase's, so fs129_test.go runs each schedule fixed
// beside its twin. No FI oracle binds a held store's reads yet, so the schedules check their own clauses at each step,
// and after every step the row's own invariants: FS-129/no-token, that no token crossed to the holder and api minted
// none, and, in the forged case, FS-129/impostor-untouched.

package fault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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
