//go:build !ios_extension && !sidecar_http && !js

// A daemon’s private endpoint. The bridge delivers an already
// accepted overlay connection. No host listener or process starts here.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Resolve a delivered connection to the verified bridge principal on
// its current network. A socket address alone never identifies a peer.
type SshDeviceFlow func(context.Context, net.Conn) (Id, AclSubject, error)

// One endpoint shares limits across all connections to a device.
type SshDeviceEndpoint struct {
	// Set together by the agents daemon only. Devices never issue evidence.
	enclave  *sshEnclaveInstance
	commands sshCommandHost
	quote    func(context.Context, []byte, []byte) (*protocol.EnclaveEvidenceAnswer, error)
	// Whether this enclave takes a session with no evidence asked of it:
	// one in its person's own cloud, or a room that has no report to give.
	// The device decides, and a nil or false answer requires the request.
	unbound func() bool
	local   *sshDeviceIdentity
	flow    SshDeviceFlow
	target  *Harness
	editor  remoteHarnessFileReceiver
	writer  RecordWriter
	clock   Clock
	// Pacing measures intervals independently of the registry and receipts.
	pacing Clock

	stateLock sync.Mutex
	total     int
	clients   map[Id]int
}

// Use the enrolled device's registered signer, receiving Harness and
// local record writer. The editor shares this exact Sidecar.
func (self *Sidecar) NewSshDeviceEndpoint(flow SshDeviceFlow) (*SshDeviceEndpoint, error) {
	if flow == nil {
		return nil, ErrSshDeviceKeyRefused
	}
	local, err := self.sshAttachIdentity()
	if err != nil {
		return nil, err
	}
	if err := local.registry.VerifyDeviceHostKey(local.device, local.signer.PublicKey()); err != nil {
		return nil, err
	}
	target, err := self.Harness()
	if err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return &SshDeviceEndpoint{
		local: local, flow: flow, target: target, editor: self,
		writer: record.Writer(), clock: clockOrReal(self.clock),
	}, nil
}

// Count the authenticated client before accepting a session.
func (self *SshDeviceEndpoint) admit(peer Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.total >= self.local.settings.EnclaveSessionMaxCount || self.clients[peer] >= self.local.settings.ClientSessionMaxCount {
		return false
	}
	if self.clients == nil {
		self.clients = map[Id]int{}
	}
	self.total++
	self.clients[peer]++
	return true
}

// Drop the slot on every exit, including handshake and receipt failure.
func (self *SshDeviceEndpoint) release(peer Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.total--
	self.clients[peer]--
	if self.clients[peer] == 0 {
		delete(self.clients, peer)
	}
}

// Check the flow before each operation. The caller learns only that it was
// refused, and this device's log why.
func (self *SshDeviceEndpoint) checkFlow(ctx context.Context, conn net.Conn, grant *sshDeviceGrant) error {
	err := self.flowAllowed(ctx, conn, grant)
	if err != nil {
		self.refused(ctx, grant.source.Id, err)
	}
	return err
}

// checkFlow without its log line.
func (self *SshDeviceEndpoint) flowAllowed(ctx context.Context, conn net.Conn, grant *sshDeviceGrant) error {
	peer, err := self.flowPeer(ctx, conn)
	if err != nil {
		return err
	}
	if peer != grant.source.Id {
		return fmt.Errorf("%w: its key is another device's than its connection", ErrSshDeviceKeyRefused)
	}
	return grant.verifyFollowed(ctx)
}

// The device of this network that the bridge verified for conn.
func (self *SshDeviceEndpoint) flowPeer(ctx context.Context, conn net.Conn) (Id, error) {
	if ctx.Err() != nil || self.flow == nil {
		return Id{}, ErrSshDeviceKeyRefused
	}
	network, subject, err := self.flow(ctx, conn)
	if err != nil || network != self.local.network || subject.Kind != AclSubjectSidecar || subject.Deny != 0 {
		return Id{}, fmt.Errorf("%w: its connection is no device's of this network now", ErrSshDeviceKeyRefused)
	}
	return subject.Id, nil
}

// Logs why device is refused, unless the end of ctx refused it.
func (self *SshDeviceEndpoint) refused(ctx context.Context, device Id, err error) {
	if ctx.Err() == nil && self.target != nil && self.target.log != nil {
		self.target.log.Infof("[ssh]device %s is refused here: %v", device, err)
	}
}

// The check of a sign-in over conn, whose version line names the configuration that the caller signs in under. What lets
// it in may be in that one and not here yet: the device that files the grant it was given, and the one that registers its
// own key, know of it before any other. So a caller that is refused under an older configuration is judged again once
// this device has followed the log to the named one, for ConfigWaitTimeout at most. One that names none past this
// device's is refused at once.
func (self *SshDeviceEndpoint) checkSignIn(ctx context.Context, conn net.Conn, line []byte, check func() error) error {
	client := self.local.registry.client
	before := client.State()
	err := check()
	if err == nil {
		return nil
	}
	peer, peerErr := self.flowPeer(ctx, conn)
	if named := sshConfigNamed(line); peerErr == nil && before != nil && before.n < named && !configRowPaired(before.SidecarRow(peer)) {
		wait, cancel := context.WithTimeout(ctx, self.local.settings.ConfigWaitTimeout)
		_, waitErr := client.WaitForPin(wait, named)
		cancel()
		if waitErr == nil {
			err = check()
		} else {
			err = fmt.Errorf("%w; it signed in under configuration %d, which did not come here: %w", err, named, waitErr)
		}
	}
	if err != nil {
		self.refused(ctx, peer, err)
	}
	return err
}

// Authenticate one client over one delivered flow. PublicKeyCallback
// carries no identity. Only the verified callback may admit a caller.
func (self *SshDeviceEndpoint) Serve(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return ErrSshDeviceKeyRefused
	}
	defer conn.Close()
	if self == nil || self.local == nil || self.writer == nil || self.target == nil || self.flow == nil || ctx.Err() != nil {
		return ErrSshDeviceKeyRefused
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	idle, interval := self.local.settings.SessionIdleTimeout, self.local.settings.CommandRecheckInterval
	if idle <= 0 || interval <= 0 || conn.SetDeadline(sshTransportDeadline(idle)) != nil {
		return ErrSshDeviceKeyRefused
	}
	var grant *sshDeviceGrant
	config := &ssh.ServerConfig{
		PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, nil
		},
		VerifiedPublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, algorithm string) (*ssh.Permissions, error) {
			if err := self.checkSignIn(ctx, conn, meta.ClientVersion(), func() error {
				var peer Id
				if err := self.local.checkFollowed(ctx, func() error {
					owner, live := self.local.registry.Sidecar(key)
					if !live {
						return fmt.Errorf("%w: its key is no device's here", ErrSshDeviceKeyRefused)
					}
					peer = owner
					return nil
				}); err != nil {
					return err
				}
				if algorithm != ssh.KeyAlgoED25519 || meta.User() != "agent" && (meta.User() != "root" || self.enclave == nil || self.commands == nil) {
					return fmt.Errorf("%w: no session here is for its user or its kind of key", ErrSshDeviceKeyRefused)
				}
				candidate := &sshDeviceGrant{
					local: self.local, source: AclSidecarSubject(peer), sourceKey: key,
					target: self.local.device, targetKey: self.local.signer.PublicKey(),
					enclave: self.enclave,
				}
				// An agent's session is an attach until it signs a command's
				// purpose, which then needs its own rule (command).
				if meta.User() == "root" {
					candidate.login = "root"
				} else if self.enclave != nil && self.commands != nil {
					// Select the signed policy class before checking the flow.
					// Never retry a failed admission under another role.
					if err := self.local.checkFollowed(ctx, candidate.selectLogin); err != nil {
						return err
					}
				}
				if err := self.flowAllowed(ctx, conn, candidate); err != nil {
					return err
				}
				grant = candidate
				return nil
			}); err != nil {
				return nil, err
			}
			return &ssh.Permissions{}, nil
		},
	}
	config.AddHostKey(self.local.signer)
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return err
	}
	defer server.Close()
	if grant == nil {
		return ErrSshDeviceKeyRefused
	}
	if !self.admit(grant.source.Id) {
		err := fmt.Errorf("%w: too many sessions are open", ErrSshDeviceKeyRefused)
		self.refused(ctx, grant.source.Id, err)
		return err
	}
	defer self.release(grant.source.Id)
	var next ssh.NewChannel
	if self.enclave != nil {
		if next, err = self.sessionEvidence(ctx, conn, server.SessionID(), requests, channels, grant); err != nil {
			return err
		}
	}
	go ssh.DiscardRequests(requests)
	return self.serveChannels(ctx, conn, stop, grant, server.SessionID(), next, channels)
}

// The request order is fixed. Dispatch an independent command only on
// the measured guest after authentication. Everything else is RPC only.
func (self *SshDeviceEndpoint) serveRequests(ctx context.Context, link *sshDeviceLink, grant *sshDeviceGrant, exchange []byte, requests <-chan *ssh.Request, served *sshDeviceChannels) (result error) {
	request, ok := <-requests
	if !ok {
		return ErrHarnessRpcRefused
	}
	signed := &bridge.Signed{}
	if request.Type != enclaveStreamOrigin(self.enclave != nil) || !request.WantReply || proto.Unmarshal(request.Payload, signed) != nil {
		request.Reply(false, nil)
		return ErrHarnessAttachOriginRefused
	}
	expect := &HarnessAttachExpect{
		NetworkId: self.local.network, SidecarId: grant.source.Id, DeviceSidecarId: self.local.device, ExchangeHash: exchange,
	}
	if self.enclave != nil {
		expect.DeviceSidecarId, expect.EnclaveId, expect.Incarnation = Id{}, self.enclave.id, self.enclave.incarnation
	}
	header, err := VerifyHarnessAttachOrigin(signed, grant.identity, expect)
	if err != nil || header.Mode != HarnessAttachModeCarried || (!sshDeviceOriginAllowed(header.Origin, Id{}) && !sshLaunchRun(header.Origin)) ||
		len(grant.requested) != 0 && (header.Origin == nil || header.Origin.Kind != HarnessOriginPerson) ||
		self.checkFlow(ctx, link.conn, grant) != nil {
		request.Reply(false, nil)
		return ErrHarnessAttachOriginRefused
	}
	if self.enclave != nil {
		output := newEnclaveStreamWriter(ctx, self.pacing, link.channel,
			func() bool { return self.checkFlow(ctx, link.conn, grant) == nil },
			func() { _ = link.Close() })
		defer output.cancel()
		link.transmit = output
	}
	link.header = *header
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	request, ok = <-requests
	if !ok {
		// Probes have no purpose proof. A tainted parent may only
		// continue through its independently signed launch.
		if grant.login != "" || !sshDeviceOriginAllowed(header.Origin, Id{}) {
			return ErrHarnessAttachOriginRefused
		}
		return nil
	}
	if request.Type == sshEffectRequest {
		if !served.takesCommand() {
			request.Reply(false, nil)
			return sshCommandRefusal("a session has this connection")
		}
		return self.serveCommand(ctx, link, grant, expect, request, requests)
	}
	if grant.login != "" {
		if request.WantReply {
			request.Reply(false, nil)
		}
		return ErrSshCommandRefused
	}
	if !served.takesSession() {
		request.Reply(false, nil)
		return ErrHarnessRpcRefused
	}
	// its connection is its own from here on, and ends with it
	link.beside.Store(false)
	if request.Type == sshJoinRequest {
		id, valid := sshVerifyJoinProof(request.Payload, grant.identity, expect, header)
		if !request.WantReply || len(grant.requested) != 0 || !valid || self.checkFlow(ctx, link.conn, grant) != nil {
			request.Reply(false, nil)
			return ErrHarnessAttachOriginRefused
		}
		link.joinOnly = id
		if err := request.Reply(true, nil); err != nil {
			return err
		}
		request, ok = <-requests
		if !ok {
			return ErrHarnessRpcRefused
		}
	} else if request.Type == sshHostsRequest || request.Type == sshLaunchRequest {
		hosts := request.Type == sshHostsRequest
		if len(grant.requested) != 0 || grant.paired() || !request.WantReply || hosts && !sshVerifyHostsProof(request.Payload, grant.identity, expect, header) ||
			!hosts && !sshVerifyLaunchProof(request.Payload, grant.identity, expect, header) ||
			self.checkFlow(ctx, link.conn, grant) != nil {
			request.Reply(false, nil)
			return ErrHarnessAttachOriginRefused
		}
		link.hostsOnly, link.launchOnly = hosts, !hosts
		if err := request.Reply(true, nil); err != nil {
			return err
		}
		request, ok = <-requests
		if !ok {
			return ErrHarnessRpcRefused
		}
	}
	var exec struct{ Command string }
	if request.Type != "exec" || !request.WantReply || ssh.Unmarshal(request.Payload, &exec) != nil {
		request.Reply(false, nil)
		return ErrHarnessRpcRefused
	}
	sessionId, allowed := sshVerifiedSession(exec.Command, link)
	if link.joinOnly != (Id{}) {
		sessionId, allowed = link.joinOnly, exec.Command == sshJoinCommand(link.joinOnly) && sshJoinLink(link, link.joinOnly)
	}
	if len(grant.requested) != 0 && (exec.Command != "ur harness rpc --manage" || link.launchOnly || link.hostsOnly) ||
		!allowed || (!sshDeviceOriginAllowed(header.Origin, sessionId) && !sshDeviceRunLaunch(link, header.Origin)) || self.checkFlow(ctx, link.conn, grant) != nil {
		request.Reply(false, nil)
		return ErrHarnessRpcRefused
	}
	if sessionId != (Id{}) {
		agent, err := self.target.remoteSessionAgent(sessionId)
		if err != nil || link.joinOnly != (Id{}) && !sshJoinHolder(link, agent, sessionId) {
			request.Reply(false, nil)
			return ErrHarnessRpcRefused
		}
	}
	// QD-2019 pairs one opening and one close by this exchange,
	// independent of simultaneous logins by the same peer.
	action := sshDeviceAttachAction(exchange)
	opened := self.clock.Now().UnixMilli()
	if err := self.receipt(grant, action, opened, 0, link); err != nil {
		request.Reply(false, nil)
		return err
	}
	defer func() {
		closed := max(opened, self.clock.Now().UnixMilli())
		result = errors.Join(result, self.receipt(grant, action, opened, closed, link))
	}()
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	go ssh.DiscardRequests(requests)
	args := &HarnessRemoteSessionArgs{
		target:       grant.target,
		Link:         link,
		enclaveEntry: self.enclave != nil && len(grant.requested) == 0,
		Authorize: func(ctx context.Context, current HarnessAttachLink, peer Id) error {
			if current != link || peer != grant.source.Id {
				return ErrHarnessRpcRefused
			}
			return self.checkFlow(ctx, link.conn, grant)
		},
	}
	return self.target.serveRemoteAttach(ctx, args, sessionId, self.editor)
}

// Log opening before dispatch and closure with separate direction counts.
// Neither command text nor a workspace path belongs in the receipt.
func (self *SshDeviceEndpoint) receipt(grant *sshDeviceGrant, action [sha256.Size]byte, opened int64, closed int64, link *sshDeviceLink) error {
	return appendSshDeviceReceipt(self.writer, grant, action, opened, closed, link.read.Load(), link.written.Load())
}

// The action of one link in a record. The exchange names the link at both ends, so two devices that each write it say
// the same action.
func sshDeviceAttachAction(exchange []byte) [sha256.Size]byte {
	return sha256.Sum256(append([]byte("urnetwork-sidecar-v1/device-attach\x00"), exchange...))
}

// One link's opening, closed 0, or its close, in the record of the end that writes it.
func appendSshDeviceReceipt(writer RecordWriter, grant *sshDeviceGrant, action [sha256.Size]byte, opened int64, closed int64, clientByteCount uint64, serverByteCount uint64) error {
	user := grant.login
	if user == "" {
		user = "agent"
	}
	_, err := writer.Append(&RecordDraft{
		Kind: RecordKindReach, ActionId: action[:], Source: RecordSourceObserved, NoSession: true,
		Body: &protocol.ReachReceipt{
			Kind: uint32(RecordReachKindSsh), Owner: grant.target.Bytes(), Peers: [][]byte{grant.source.Id.Bytes()},
			SshUser: user, OpenedMillis: opened, ClosedMillis: closed,
			ClientByteCount: clientByteCount, ServerByteCount: serverByteCount,
		},
	})
	return err
}
