//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The calling end of a native device attach. Dial the selected device
// through the overlay, check its registered key before sending a signed
// origin, and bind the channel to its exact target and exchange hash.

package sidecar

import (
	"context"
	"net"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Dial only the overlay address of this network and device.
type SshDeviceDial func(ctx context.Context, networkId Id, deviceId Id) (net.Conn, error)

// Install the native device transport beside the host's separately
// verified enclave operations and its local reach observations.
func (self *Sidecar) InstallSshDeviceHarnesses(host RemoteHarnessHost, dial SshDeviceDial) (func(), error) {
	if dial == nil || host.Observe == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	host.shared = true
	otherOpen, otherManage := host.Open, host.Manage
	host.Open = func(ctx context.Context, target RemoteHarnessTarget, sessionId Id) (*HarnessRemoteSessionArgs, error) {
		if sessionId == (Id{}) {
			return nil, ErrHarnessRpcRefused
		}
		if target.DeviceId == (Id{}) && otherOpen != nil {
			return otherOpen(ctx, target, sessionId)
		}
		return self.openSshDeviceHarness(ctx, target, sessionId, dial)
	}
	host.Manage = func(ctx context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
		if target.DeviceId == (Id{}) && otherManage != nil {
			return otherManage(ctx, target)
		}
		return self.openSshDeviceHarness(ctx, target, Id{}, dial)
	}
	return self.InstallRemoteHarnessHost(host)
}

// Use the same caller, member and network observed during the listing.
func (self *Sidecar) openSshDeviceHarness(ctx context.Context, target RemoteHarnessTarget, sessionId Id, dial SshDeviceDial) (*HarnessRemoteSessionArgs, error) {
	if _, agent := HarnessCallFromContext(ctx); agent {
		return nil, ErrHarnessRpcRefused
	}
	if authority, ok := self.authority().(*ConfigAuthority); ok && authority != nil && self.settings != nil {
		sshFollowConfig(ctx, authority.client, self.settings.Ssh)
	}
	if target.scope == nil || !target.standing() || target.DeviceId == (Id{}) ||
		target.EnclaveId != (Id{}) || target.Incarnation != 0 || target.Name != "device:"+target.DeviceId.String() {
		return nil, ErrHarnessRpcRefused
	}
	local, err := self.followedSshIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if target.NetworkId != local.network || target.CallerId != local.device || target.DeviceId == local.device {
		return nil, ErrSshDeviceKeyRefused
	}
	conn, err := dial(ctx, local.network, target.DeviceId)
	if err != nil {
		return nil, err
	}
	return local.openSession(ctx, conn, target.DeviceId, sessionId, self.SignHarnessAttachOrigin)
}

// Sign only the carried person's origin for this authenticated channel.
func (self *sshDeviceIdentity) openSession(ctx context.Context, conn net.Conn, deviceId Id, sessionId Id,
	sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) (*HarnessRemoteSessionArgs, error) {
	return self.openDeviceChannel(ctx, conn, deviceId, sessionId, sign, HarnessPersonOrigin(), false)
}

// A probe stops immediately after the carried origin is accepted. A run
// origin alone grants only the restricted management list.
func (self *sshDeviceIdentity) openDeviceChannel(ctx context.Context, conn net.Conn, deviceId Id, sessionId Id,
	sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error), origin *HarnessOrigin, probe bool) (*HarnessRemoteSessionArgs, error) {
	return self.openAttachChannel(ctx, conn, deviceId, sessionId, sign, origin, probe, nil, nil)
}

// Open the same restricted channel on a device or on an attested
// incarnation. Both sides check the selected target before the origin.
func (self *sshDeviceIdentity) openAttachChannel(ctx context.Context, conn net.Conn, deviceId Id, sessionId Id,
	sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error), origin *HarnessOrigin, probe bool,
	enclave *sshEnclaveInstance, verifier *EnclaveVerifier) (*HarnessRemoteSessionArgs, error) {
	if conn == nil {
		return nil, ErrSshDeviceKeyRefused
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	keep := false
	defer func() {
		if !keep {
			stop()
			conn.Close()
		}
	}()
	idle, interval := self.settings.SessionIdleTimeout, self.settings.CommandRecheckInterval
	if !sshLaunchAllowed(ctx, deviceId, sessionId, origin, probe) || idle <= 0 || interval <= 0 || sign == nil || ctx.Err() != nil || conn.SetDeadline(sshTransportDeadline(idle)) != nil {
		return nil, ErrSshDeviceKeyRefused
	}
	grant := &sshDeviceGrant{
		local: self, source: AclSidecarSubject(self.device), target: deviceId, sourceKey: self.signer.PublicKey(),
		enclave: enclave,
	}
	user := "agent"
	command, _ := ctx.Value(sshCommandDialKey{}).(*sshCommandDial)
	if command != nil {
		if enclave == nil || !command.allowed(ctx, deviceId, sessionId, origin, probe) {
			return nil, ErrHarnessRpcRefused
		}
		user, grant.login = command.user, command.user
	}
	client, err := self.login(ctx, conn, user, grant, verifier)
	if err != nil {
		return nil, err
	}
	if len(grant.requested) != 0 && (origin == nil || origin.Kind != HarnessOriginPerson || sessionId != (Id{})) {
		return nil, ErrHarnessRpcRefused
	}
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		return nil, err
	}
	if command == nil {
		go ssh.DiscardRequests(requests)
	}
	binding, err := self.bindOrigin(channel, client.SessionID(), grant, origin, sign)
	if err != nil {
		return nil, err
	}
	if probe {
		return nil, grant.verifyFollowed(ctx)
	}
	if command != nil {
		if !command.allowed(ctx, deviceId, sessionId, origin, probe) || grant.verifyFollowed(ctx) != nil {
			return nil, ErrHarnessRpcRefused
		}
		return nil, command.serve(self.commandLink(client.SessionID(), channel, conn, stop, grant, origin), requests, binding, sign)
	}
	rpcCommand := "ur harness rpc --manage"
	_, hostsOnly := ctx.Value(sshSchedulerTarget{}).(Id)
	_, launchOnly := ctx.Value(sshLaunchTarget{}).(Id)
	if launchOnly && hostsOnly || (launchOnly || hostsOnly) && len(grant.requested) != 0 {
		return nil, ErrHarnessRpcRefused
	}
	joinOnly, joining := ctx.Value(sshJoinTarget{}).(Id)
	if joining {
		if launchOnly || hostsOnly || joinOnly == (Id{}) || joinOnly != sessionId || len(grant.requested) != 0 || grant.verifyFollowed(ctx) != nil {
			return nil, ErrHarnessRpcRefused
		}
		rpcCommand, err = grant.requestJoin(channel, binding, sessionId, sign)
		if err != nil {
			return nil, err
		}
	} else if hostsOnly {
		if sessionId != (Id{}) || !sshSameHostRun(origin, sshSchedulerOrigin(ctx, deviceId)) || grant.verifyFollowed(ctx) != nil {
			return nil, ErrHarnessRpcRefused
		}
		proof, err := sshHostsProof(binding, sign)
		if err != nil {
			return nil, err
		}
		if accepted, err := channel.SendRequest(sshHostsRequest, true, proof); err != nil || !accepted ||
			!sshSameHostRun(origin, sshSchedulerOrigin(ctx, deviceId)) || grant.verifyFollowed(ctx) != nil {
			return nil, ErrHarnessAttachOriginRefused
		}
		rpcCommand = sshHostsCommand
	} else if launchOnly {
		if !sshLaunchAllowed(ctx, deviceId, sessionId, origin, probe) || grant.verifyFollowed(ctx) != nil {
			return nil, ErrHarnessRpcRefused
		}
		proof, err := sshLaunchProof(binding, sign)
		if err != nil {
			return nil, err
		}
		if accepted, err := channel.SendRequest(sshLaunchRequest, true, proof); err != nil || !accepted ||
			!sshLaunchAllowed(ctx, deviceId, sessionId, origin, probe) || grant.verifyFollowed(ctx) != nil {
			return nil, ErrHarnessAttachOriginRefused
		}
		rpcCommand = sshLaunchCommand
	} else if sessionId != (Id{}) {
		rpcCommand = "ur harness rpc --session " + sessionId.String()
	}
	if accepted, err := channel.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{Command: rpcCommand})); err != nil || !accepted {
		return nil, ErrHarnessRpcRefused
	}
	if err := grant.verifyFollowed(ctx); err != nil {
		return nil, err
	}
	link := &sshDeviceLink{exchange: append([]byte(nil), client.SessionID()...),
		channel: channel, conn: conn, stop: stop, idle: idle, hostsOnly: hostsOnly, launchOnly: launchOnly, joinOnly: joinOnly, grant: grant,
		header: HarnessAttachHeader{SidecarId: self.device, Mode: HarnessAttachModeCarried, Origin: origin},
	}
	if enclave != nil {
		link.receive = &enclaveStreamReader{source: channel}
	}
	if sshAgentManagement(link) && enclave == nil {
		link.signText = func(exchange []byte) (*bridge.Signed, error) {
			bound := *binding
			bound.ExchangeHash = exchange
			statement, err := NewHarnessAttachOrigin(&bound)
			if err != nil {
				return nil, err
			}
			return sign(statement)
		}
	}
	keep = true
	// a check that meets a configuration on its way waits for it, as the peer's does: a launch over this link makes one
	link.recheck(self.registry.client.clock, interval, func() bool { return grant.verifyFollowed(ctx) == nil })
	args := link.sessionArgs(grant)
	if hostsOnly {
		args.target = deviceId
		authorize := args.Authorize
		args.Authorize = func(ctx context.Context, current HarnessAttachLink, peer Id) error {
			if !sshDeviceRunHosts(current, sshSchedulerOrigin(ctx, deviceId)) {
				return ErrHarnessRpcRefused
			}
			return authorize(ctx, current, peer)
		}
	}
	return args, nil
}

// A device's version line up to the position of the configuration it signs in under, which follows in decimal. SSH takes
// what comes after the first space as a comment (RFC 4253 4.2), so a host of an earlier release reads past it.
const sshConfigVersionLine = "SSH-2.0-Go config "

// The version line of a sign-in at target. It names the newest configuration this device checked, for a host that has
// not heard of it yet (SshDeviceEndpoint.checkSignIn). A paired device keeps a log of its own, in which a position of
// this one's says nothing, and gets the ssh package's line.
func (self *sshDeviceIdentity) versionLine(target Id) string {
	if self.registry == nil || self.registry.client == nil {
		return ""
	}
	state := self.registry.client.State()
	if state == nil || configRowPaired(state.SidecarRow(target)) {
		return ""
	}
	return sshConfigVersionLine + strconv.FormatUint(state.n, 10)
}

// The position that a version line names, 0 for none.
func sshConfigNamed(line []byte) uint64 {
	text, _ := strings.CutPrefix(string(line), sshConfigVersionLine)
	named, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0
	}
	return named
}

// Signs in over conn as user, once the peer proved the key that the configuration has for grant's target, and has an
// enclave prove where evidence binds a session (challenge). It takes no channel from the peer. The caller closes conn.
func (self *sshDeviceIdentity) login(ctx context.Context, conn net.Conn, user string, grant *sshDeviceGrant, verifier *EnclaveVerifier) (ssh.Conn, error) {
	deviceId, enclave := grant.target, grant.enclave
	var hostKey ssh.PublicKey
	config := &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(self.signer)},
		ClientVersion:     self.versionLine(deviceId),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			// Judge the key under the newest configuration this device was told of.
			if enclave != nil && verifier == nil {
				return ErrSshDeviceKeyRefused
			}
			if err := self.checkFollowed(ctx, func() error {
				if enclave == nil {
					return self.registry.VerifyDeviceHostKey(deviceId, key)
				}
				if !enclave.matchesKey(self.registry, deviceId, key) {
					return errSshEnclaveHostKey
				}
				return nil
			}); err != nil {
				return err
			}
			hostKey = key
			return nil
		},
	}
	client, channels, requests, err := ssh.NewClientConn(conn, "device:"+deviceId.String(), config)
	if err != nil {
		return nil, err
	}
	grant.targetKey = hostKey
	if err := grant.verifyFollowed(ctx); err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(requests)
	go func() {
		for channel := range channels {
			channel.Reject(ssh.Prohibited, "a device accepts no reverse channels")
		}
	}()
	if enclave != nil {
		if err := enclave.challenge(ctx, client, conn, verifier, self.settings); err != nil || grant.verifyFollowed(ctx) != nil {
			return nil, ErrEnclaveEvidenceInvalid
		}
	}
	return client, nil
}

// Has the peer accept origin's signed statement on channel, bound to the connection and to grant's target.
func (self *sshDeviceIdentity) bindOrigin(channel ssh.Channel, exchange []byte, grant *sshDeviceGrant, origin *HarnessOrigin,
	sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) (*HarnessAttachOriginArgs, error) {
	binding := &HarnessAttachOriginArgs{
		NetworkId: self.network, SidecarId: self.device, DeviceSidecarId: grant.target, ExchangeHash: exchange,
		Mode: HarnessAttachModeCarried, Origin: origin,
	}
	if grant.enclave != nil {
		binding.DeviceSidecarId, binding.EnclaveId, binding.Incarnation = Id{}, grant.enclave.id, grant.enclave.incarnation
	}
	statement, err := NewHarnessAttachOrigin(binding)
	if err != nil {
		return nil, err
	}
	signed, err := sign(statement)
	if err != nil {
		return nil, err
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	if accepted, err := channel.SendRequest(enclaveStreamOrigin(grant.enclave != nil), true, body); err != nil || !accepted {
		return nil, ErrHarnessAttachOriginRefused
	}
	return binding, nil
}

// The link of one command on channel. Its close ends conn unless the link is beside others.
func (self *sshDeviceIdentity) commandLink(exchange []byte, channel ssh.Channel, conn net.Conn, stop func() bool, grant *sshDeviceGrant, origin *HarnessOrigin) *sshDeviceLink {
	link := &sshDeviceLink{exchange: append([]byte(nil), exchange...), channel: channel, conn: conn, stop: stop, idle: self.settings.SessionIdleTimeout, grant: grant,
		header: HarnessAttachHeader{SidecarId: self.device, Mode: HarnessAttachModeCarried, Origin: origin}}
	if grant.enclave != nil {
		link.receive = &enclaveStreamReader{source: channel}
	}
	return link
}
