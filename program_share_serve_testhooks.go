//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// One member's program share host behind §13.7's own front, for a test that signs visitors in through a real issuer
// (server's oauth): the page, its policy, the front, the sign-in and the reading of a share's versions are the
// production ones. What it stands in for is the vault, whose versions a test adds here, the config, whose answers a
// test gives, and the edge, whose streams Dial makes (tls_front_testhooks.go).
//
// Nothing here holds or derives a key. Only the sidecar_testhooks build has it, which no release leg is (§22.4).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What NewProgramShareTestHost takes.
type ProgramShareTestHostArgs struct {
	// The front's own args without Settings, Target, Listener and Policy, which the host gives it.
	Front *TlsFrontArgs
	// The device's config as the policy asks it: who is a member.
	Config TlsFrontPolicy
	// The share host's label, programs-<h>, and the DNS name it is served by.
	Host       string
	ServerName string
	// The program every share holds, and the sharing network's name.
	Program     *Program
	NetworkName string
}

// A member's share host for a test. It serves nothing before its first Pass, which a test calls itself.
type ProgramShareTestHost struct {
	args          *ProgramShareTestHostArgs
	server        *ProgramShareServer
	archive       []byte
	edgeNetworkId Id

	stateLock sync.Mutex
	mode      protocol.ProgramsShareMode
	versions  []*programShareVersion
	listener  *TlsFrontTestListener
}

// A host whose network lets a share go to any URnetwork account.
func NewProgramShareTestHost(ctx context.Context, args *ProgramShareTestHostArgs) (*ProgramShareTestHost, error) {
	settings := DefaultProgramSettings()
	stage, err := newAgentxStaging(nil, settings)
	if err != nil {
		return nil, err
	}
	var archive bytes.Buffer
	if err := errors.Join(stage.write(ctx, &archive, args.Program, args.Front.Clock.Now(), nil, settings), stage.Close()); err != nil {
		return nil, err
	}
	host := &ProgramShareTestHost{
		args: args, archive: archive.Bytes(), edgeNetworkId: NewId(), mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE,
	}
	host.server, err = newProgramShareServer(ctx, &programShareServerArgs{Source: host, Publisher: host, Clock: args.Front.Clock})
	if err != nil {
		return nil, err
	}
	return host, nil
}

// Adds a share written under an approval for audience; its id, as its link names it.
func (self *ProgramShareTestHost) Share(audience uint32) string {
	digest := sha256.Sum256(self.archive)
	shareId := NewId().Bytes()
	self.add(&programShareVersion{entryId: NewId(), actionId: NewId().Bytes(), body: &protocol.ProgramShareBody{
		ShareId: shareId, ProgramId: self.args.Program.Id.Bytes(), Host: self.args.Host, Piece: ProgramSharePieceWhole, AgentxSha256: digest[:],
		AgentxSize: uint64(len(self.archive)), CreatedMillis: self.args.Front.Clock.Now().UnixMilli(), Audience: audience,
	}})
	return programShareIdText(shareId)
}

// Adds a version of the share id over its newest that says audience, the person's own act.
func (self *ProgramShareTestHost) Rewrite(id string, audience uint32) {
	self.stateLock.Lock()
	var newest *programShareVersion
	for _, version := range self.versions {
		if programShareIdText(version.body.GetShareId()) == id {
			newest = version
		}
	}
	self.stateLock.Unlock()
	body := proto.Clone(newest.body).(*protocol.ProgramShareBody)
	body.Replaces, body.Audience = newest.entryId.Bytes(), audience
	self.add(&programShareVersion{entryId: NewId(), body: body})
}

// Appends a version to the test host.
func (self *ProgramShareTestHost) add(version *programShareVersion) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.versions = append(self.versions, version)
}

// Sets the network's programs.share as this device reads it.
func (self *ProgramShareTestHost) SetMode(mode protocol.ProgramsShareMode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mode = mode
}

// One of the server's passes, which registers the host while it serves a share.
func (self *ProgramShareTestHost) Pass(ctx context.Context) {
	self.server.pass(ctx)
}

// Ends the server and its front.
func (self *ProgramShareTestHost) Close() {
	self.server.Close()
}

// A visitor's connection to the front, the edge's stream behind it, which the caller handshakes on.
func (self *ProgramShareTestHost) Dial(ctx context.Context) (net.Conn, error) {
	self.stateLock.Lock()
	listener := self.listener
	self.stateLock.Unlock()
	if listener == nil {
		return nil, ErrSocketDenied
	}
	expireMillis := uint64(self.args.Front.Clock.Now().Add(time.Hour).UnixMilli())
	metadata, err := proto.Marshal(&protocol.TlsEdgeOpen{
		// a documentation address (RFC 5737)
		ClientIp: netip.MustParseAddr("198.51.100.7").AsSlice(), ClientPort: 40000, ServerName: self.args.ServerName,
		ConnectionId: NewId().Bytes(), ExpireTimeMillis: expireMillis,
	})
	if err != nil {
		return nil, err
	}
	pair, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer pair.Close()
	visitor, err := (&net.Dialer{}).DialContext(ctx, "tcp", pair.Addr().String())
	if err != nil {
		return nil, err
	}
	stream, err := pair.Accept()
	if err != nil {
		visitor.Close()
		return nil, err
	}
	ticket := &protocol.SocketTicket{DialerNetworkId: self.edgeNetworkId.Bytes(), GrantExpireTimeMillis: expireMillis}
	if !listener.Deliver(&programShareTestStream{TCPConn: stream.(*net.TCPConn)}, ticket, metadata) {
		visitor.Close()
		stream.Close()
		return nil, ErrSocketDenied
	}
	return visitor, nil
}

// The front's end of a visitor's connection.
type programShareTestStream struct {
	*net.TCPConn
}

// See TlsFrontTestStream.
func (self *programShareTestStream) Reset(code protocol.StreamResetCode) error {
	self.SetLinger(0)
	return self.Close()
}

// See programShareSource: the versions read as a serving device reads the vault's.
func (self *ProgramShareTestHost) Shares(ctx context.Context) (*ProgramCommunityShares, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	heads, err := programCommunityActiveShares(self.versions)
	if err != nil {
		return nil, err
	}
	shares := &ProgramCommunityShares{}
	for _, head := range heads {
		shares.Shares = append(shares.Shares, &ProgramCommunityShare{EntryId: head.version.entryId, Body: head.version.body, Audience: head.audience})
	}
	return shares, nil
}

// See programShareSource.
func (self *ProgramShareTestHost) Frozen(ctx context.Context, share *protocol.ProgramShareBody) (*ProgramShareFrozen, error) {
	return newProgramShareFrozenOf(self.archive), nil
}

// See programShareSource.
func (self *ProgramShareTestHost) Mode() (protocol.ProgramsShareMode, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.mode, nil
}

// See programSharePublisher: a front of its own, as the system publish makes one, on a listener Dial reaches.
func (self *ProgramShareTestHost) Publish(ctx context.Context, host string, origin *ProgramShareHostOrigin, handler http.Handler, policy TlsFrontPolicy, held func(now time.Time) bool) (io.Closer, error) {
	if !held(self.args.Front.Clock.Now()) {
		return nil, ErrSocketDenied
	}
	args := *self.args.Front
	listener := NewTlsFrontTestListener(self.edgeNetworkId)
	args.Settings = DefaultTlsFrontSettings()
	args.Settings.TargetProbeInterval = 0
	args.Target = &TlsFrontTarget{Name: "tls/443/" + host, ServerNames: []string{self.args.ServerName}, AppMode: "http", SystemPublish: true, Handler: handler}
	args.Listener, args.Policy = listener, policy
	front, err := NewTlsFront(ctx, &args)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listener = listener
	return front, nil
}

// See programSharePublisher.
func (self *ProgramShareTestHost) ConfigPolicy() TlsFrontPolicy {
	return self.args.Config
}

// See programSharePublisher.
func (self *ProgramShareTestHost) NetworkName(ctx context.Context) string {
	return self.args.NetworkName
}
