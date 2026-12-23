//go:build !ios_extension && !sidecar_http && !js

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

// Public reads and connections through a device's own exits (§8.2), one session for each. No request carries a
// credential, and every address an answer gives is checked before it is dialed.
type ProgramImportExits struct {
	device *Sidecar
}

var _ ProgramImportRoomExits = (*ProgramImportExits)(nil)

// The exits of device.
func NewProgramImportExits(device *Sidecar) *ProgramImportExits {
	return &ProgramImportExits{device: device}
}

// Runs read over one session, within the time a fetch has.
func (self *ProgramImportExits) session(ctx context.Context, read func(ctx context.Context, session *SidecarEgressSession, settings *FetchSettings) error) error {
	egress, err := self.device.SidecarEgress()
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
func (self *ProgramImportExits) PublicAddresses(ctx context.Context, host string) (addresses []netip.Addr, err error) {
	err = self.session(ctx, func(ctx context.Context, session *SidecarEgressSession, _ *FetchSettings) error {
		addresses, err = session.Resolve(ctx, host)
		return err
	})
	return addresses, err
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

// Dials host at one of addresses on TCP 443, each checked again. The session ends with the connection.
func (self *ProgramImportExits) DialPublic(ctx context.Context, host string, addresses []netip.Addr) (net.Conn, error) {
	egress, err := self.device.SidecarEgress()
	if err != nil {
		return nil, err
	}
	session, err := egress.Session(ctx, &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto})
	if err != nil {
		return nil, err
	}
	conn, err := session.DialPinned(ctx, host, 443, addresses)
	if err != nil {
		return nil, errors.Join(err, session.Close())
	}
	return &programImportConn{Conn: conn, session: session}, nil
}

// A connection whose egress session ends with it.
type programImportConn struct {
	net.Conn
	session *SidecarEgressSession
	once    sync.Once
}

// Closes the connection, and its egress session once.
func (self *programImportConn) Close() error {
	err := self.Conn.Close()
	self.once.Do(func() { err = errors.Join(err, self.session.Close()) })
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
	args.Authorize = func(deviceId Id) bool {
		state, installed, err := self.computePolicySnapshot()
		return err == nil && installed.self.Id == identity.SidecarId && dispatcher == self.runningSubprotocol() &&
			self.webFetchEnclave() && modelEnclavePair(state, deviceId, identity.SidecarId, self.clock.Now())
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
