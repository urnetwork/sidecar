//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An import's room on an enrolled enclave's own Sidecar: the daemon outside the container gives it what starts its
// containers, and this file the rest: who may call it, its public reads through the enclave's exits, and the person's
// vault, which the enclave reads and never writes.
package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync"
)

// Public reads and connections through a device's own exits (§8.2). No request carries a credential, and every address
// an answer gives is checked before it is dialed. A read has a session of its own. Lookups and connections that overlap
// share one: a device holds few sessions and has the next wait for one, and a package manager opens more connections than
// that.
type ProgramImportExits struct {
	egress func() (*SidecarEgress, error)
	// Holds one value while the shared session is looked for or opened, so what comes meanwhile joins it.
	turn chan struct{}

	stateLock sync.Mutex
	shared    *programImportExit
}

// A session that lookups and connections share. The last one's end closes it.
type programImportExit struct {
	session *SidecarEgressSession
	// Both under the lock of ProgramImportExits. How many use it, and whether one of them reached nothing through it, so
	// the next leaves by another exit where there is one.
	uses   int
	failed bool
}

var _ ProgramImportRoomExits = (*ProgramImportExits)(nil)

// The exits of device.
func NewProgramImportExits(device *Sidecar) *ProgramImportExits {
	return newProgramImportExits(device.SidecarEgress)
}

// The exits of the egress that egress answers at each use.
func newProgramImportExits(egress func() (*SidecarEgress, error)) *ProgramImportExits {
	return &ProgramImportExits{egress: egress, turn: make(chan struct{}, 1)}
}

// The shared session for one more use, nil where none stands. One that failed is joined only where anyway says so, and
// else answered as failed.
func (self *ProgramImportExits) join(anyway bool) (exit *programImportExit, failed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	exit = self.shared
	if exit == nil || exit.session.ended() || exit.session.exitChanged() {
		return nil, false
	}
	if exit.failed && !anyway {
		return nil, true
	}
	exit.uses += 1
	return exit, exit.failed
}

// Begins a use of the shared session, opening one where none stands. One that failed is left for another exit where the
// egress has a window free, and serves on where it has none: every lookup and connection of the setup waits behind this
// one, so nothing waits here for a window while an exit stands. Its caller ends the use (leave).
func (self *ProgramImportExits) enter(ctx context.Context) (*programImportExit, error) {
	egress, err := self.egress()
	if err != nil {
		return nil, err
	}
	select {
	case self.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-self.turn }()
	standing, failed := self.join(false)
	if standing != nil {
		return standing, nil
	}
	sessionCtx := ctx
	if failed {
		sessionCtx = newDeviceCall(&DeviceCallArgs{Settings: &DeviceLimitSettings{WaitTimeoutDivisor: 0}, Clock: egress.clock}).context(ctx)
	}
	session, err := egress.Session(sessionCtx, &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto, Fresh: failed})
	if err != nil {
		if exit, _ := self.join(true); exit != nil {
			// no other exit opens, and what failed through this one may have been its host's own fault
			return exit, nil
		}
		return nil, err
	}
	exit := &programImportExit{session: session, uses: 1}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// what uses the one before keeps it to its end
	self.shared = exit
	return exit, nil
}

// Ends a use of exit, and exit with its last. err is what the use came to.
func (self *ProgramImportExits) leave(exit *programImportExit, err error) error {
	code := SidecarEgressCodeOf(err)
	last := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		exit.failed = exit.failed || code == SidecarEgressCodeTimeout || code == SidecarEgressCodeUnreachable
		exit.uses -= 1
		if exit.uses == 0 && self.shared == exit {
			self.shared = nil
		}
		return exit.uses == 0
	}()
	if !last {
		return nil
	}
	return exit.session.Close()
}

// Runs read over one session, within the time a fetch has.
func (self *ProgramImportExits) session(ctx context.Context, read func(ctx context.Context, session *SidecarEgressSession, settings *FetchSettings) error) error {
	egress, err := self.egress()
	if err != nil {
		return err
	}
	settings := egress.Settings()
	ctx, cancel := context.WithTimeout(ctx, settings.FetchTimeout)
	defer cancel()
	session, err := egress.Session(ctx, &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto})
	if err != nil {
		return err
	}
	defer session.Close()
	return read(ctx, session, settings)
}

// One public address's bytes, up to limit.
func (self *ProgramImportExits) read(ctx context.Context, target *url.URL, limit int64) (data []byte, err error) {
	err = self.session(ctx, func(ctx context.Context, session *SidecarEgressSession, settings *FetchSettings) error {
		data, err = readProgramImportPublic(ctx, session, target, limit, int64(settings.FetchHeaderMaxByteCount))
		return err
	})
	return data, err
}

// The addresses no egress may reach, as this device's exits hold them now.
func (self *ProgramImportExits) AddressCheck(ctx context.Context) (check *EgressAddressCheck, err error) {
	err = self.session(ctx, func(ctx context.Context, session *SidecarEgressSession, _ *FetchSettings) error {
		check = session.Check()
		return nil
	})
	return check, err
}

// See ProgramImportResolver.
func (self *ProgramImportExits) PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	exit, err := self.enter(ctx)
	if err != nil {
		return nil, err
	}
	addresses, err := exit.session.Resolve(ctx, host)
	return addresses, errors.Join(err, self.leave(exit, err))
}

// See ProgramImportReader.
func (self *ProgramImportExits) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	target, root, err := programImportArchiveURL(repository, commit)
	if err != nil {
		return nil, "", "", err
	}
	data, err := self.read(ctx, target, limit)
	if err != nil {
		return nil, "", "", err
	}
	return data, root, target.Host, nil
}

// See ProgramImportReader.
func (self *ProgramImportExits) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	target, err := importSourceUrl(address)
	if err != nil {
		return nil, err
	}
	return self.read(ctx, target, limit)
}

// Dials host at one of addresses on TCP 443, each checked again. The connection uses the session until it is closed.
func (self *ProgramImportExits) DialPublic(ctx context.Context, host string, addresses []netip.Addr) (net.Conn, error) {
	exit, err := self.enter(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := exit.session.DialPinned(ctx, host, serviceEgressHttpsPort, addresses)
	if err != nil {
		return nil, errors.Join(err, self.leave(exit, err))
	}
	return &programImportConn{Conn: conn, leave: func() error { return self.leave(exit, nil) }}, nil
}

// A connection that uses a shared egress session.
type programImportConn struct {
	net.Conn
	leave func() error
	once  sync.Once
}

// Ends this side's sending alone, so what the host still answers arrives. A connection that cannot refuses, and whoever
// asked closes it.
func (self *programImportConn) CloseWrite() error {
	half, ok := self.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.ErrUnsupported
	}
	return half.CloseWrite()
}

// Closes the connection, and ends its use of the session once.
func (self *programImportConn) Close() error {
	err := self.Conn.Close()
	self.once.Do(func() { err = errors.Join(err, self.leave()) })
	return err
}

// Hosts an import's room for the enclave this Sidecar is, and listens for its person's own devices until the room ends.
// The daemon fills in what of args starts a container; who may call, the exits, the vault and the ledger are this
// Sidecar's.
func (self *Sidecar) HostProgramImportRoom(ctx context.Context, args ProgramImportRoomArgs) (*ProgramImportRoom, error) {
	dispatcher := self.runningSubprotocol()
	identity := self.currentIdentity()
	if dispatcher == nil || identity == nil || !self.webFetchEnclave() || ctx.Err() != nil {
		return nil, ErrProgramImportUnavailable
	}
	// A statement of anybody's moves the head a moment before its policy is installed. An owner who calls then, or whose
	// setup ends then, waits for that policy, as a model call by way of an enclave does.
	args.Authorize = func(ctx context.Context, deviceId Id) bool {
		current := self.currentIdentity()
		return current != nil && current.SidecarId == identity.SidecarId && self.settledModelEnclavePair(ctx, deviceId, identity.SidecarId) &&
			dispatcher == self.runningSubprotocol() && self.webFetchEnclave()
	}
	args.Exits, args.Clock, args.Billing = NewProgramImportExits(self), self.clock, self.BindImportBilling
	args.Grant = self.restoreContainerGrant
	args.Holds = func() map[Id]uint64 {
		ledger, err := self.BudgetLedger()
		if err != nil {
			return nil
		}
		return ledger.importRoomHolds()
	}
	args.ReadVault = func(ctx context.Context, vaultId Id, path string, out io.Writer) error {
		client := self.EvsClient()
		if client == nil {
			return ErrProgramImportUnavailable
		}
		_, err := client.Repo(vaultId).ReadHead(ctx, &EvsReadArgs{Path: path, Fresh: true, MaxByteCount: args.Settings.Layer.PackedMaxByteCount}, out)
		return err
	}
	room, err := NewProgramImportRoom(ctx, &args)
	if err != nil {
		return nil, err
	}
	remove, err := dispatcher.Listen(programImportRoomTarget, room.Accept)
	if err != nil {
		room.Close()
		return nil, err
	}
	context.AfterFunc(room.ctx, remove)
	return room, nil
}

// What an import's enclave holds of calls not yet settled, by call. Nil where its ledger cannot be read.
func (self *BudgetLedger) importRoomHolds() map[Id]uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runBudgetRetired || self.runBudgetNeedsCommit || self.state == nil || validateBudgetLedgerLegacy(self.state) != nil {
		return nil
	}
	holds := map[Id]uint64{}
	for _, hold := range self.state.Holds {
		raw, err := hex.DecodeString(hold.Call)
		if err != nil {
			return nil
		}
		id, err := IdFromBytes(raw)
		if err != nil {
			return nil
		}
		holds[id] = hold.AmountNanoUsd
	}
	return holds
}
