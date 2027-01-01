//go:build !ios_extension && !sidecar_http && !js

// An in-memory SSH exchange between two synthetic enrolled devices.
// A buffered transport lets both peers send their SSH identification
// strings before either peer reads, without opening a socket.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The fixture ends each channel with its context.
type testSshDeviceConn struct {
	HarnessAttachLink
}

// A synthetic local address, never consulted for identity.
func (*testSshDeviceConn) LocalAddr() net.Addr {
	return &net.TCPAddr{}
}

// The same address on every flow, including the rejected ones.
func (*testSshDeviceConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{}
}

// Only the owning context sets the test deadline.
func (*testSshDeviceConn) SetDeadline(time.Time) error {
	return nil
}

// The in-memory pipe has one lifetime for both directions.
func (*testSshDeviceConn) SetReadDeadline(time.Time) error {
	return nil
}

// A blocked writer wakes on closure.
func (*testSshDeviceConn) SetWriteDeadline(time.Time) error {
	return nil
}

// Both sides see the same verified log and their own independent keys.
type testSshDevices struct {
	net     *testEnclaveNet
	local   *sshDeviceIdentity
	desktop testConfigDevice
	server  *SshDeviceEndpoint
	// Optional observation of each distinct server connection.
	accepted func(*testSshDeviceConn)
	// guards the receipts and their actions: connections that end together append side by side, as RecordWriter allows
	receiptLock sync.Mutex
	receipts    []*protocol.ReachReceipt
	actions     [][]byte
	refuse      bool
	editor      testHarnessFileReceiver
	agent       *harnessAgent
	// the calling device's own copy of the network's log, where a test's caller lists its harnesses from it
	roster *testEnclaveNet
}

// Record only well-formed reach receipts on the connection's server.
func (self *testSshDevices) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	if self.refuse || draft.Kind != RecordKindReach || !draft.NoSession || draft.Source != RecordSourceObserved {
		return nil, ErrRecordDraftInvalid
	}
	if err := RecordBodyValidate(draft.Kind, draft.Body); err != nil {
		return nil, err
	}
	self.receiptLock.Lock()
	defer self.receiptLock.Unlock()
	self.actions = append(self.actions, bytes.Clone(draft.ActionId))
	self.receipts = append(self.receipts, draft.Body.(*protocol.ReachReceipt))
	return nil, nil
}

// A phone, the user's desktop and one open desktop agent.
func newTestSshDevices(t *testing.T) *testSshDevices {
	t.Helper()
	network := newTestEnclaveNet(t)
	desktop := network.admitRemoteHarnessDevice("desktop")
	client := newTestSshConfigClient(t, network)
	identity := func(device testConfigDevice, name string) *sshDeviceIdentity {
		key := testConfigDeviceKey(name)
		testFileSshKey(network, device, testConfigId(name), key.Public().(ed25519.PublicKey))
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return &sshDeviceIdentity{
			network: network.networkId, device: device.sidecarId, registry: NewSshKeyRegistry(client),
			signer: signer, settings: DefaultSshSettings(), active: func() bool { return true },
		}
	}
	h := &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{2}, Id{11}, "editor", "fixture/example")
	h.agents[agent.id] = agent
	world := &testSshDevices{net: network, local: identity(network.sponsorDevice, "phone ssh"), desktop: desktop, agent: agent}
	world.server = &SshDeviceEndpoint{
		local: identity(desktop, "desktop ssh"), target: h, writer: world, editor: &world.editor, clock: client.clock,
		flow: func(context.Context, net.Conn) (Id, AclSubject, error) {
			return network.networkId, AclSidecarSubject(network.sponsorDevice.sidecarId), nil
		},
	}
	return world
}

// The phone's identity key signs the actual exchange hash.
func (self *testSshDevices) sign(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		return nil, err
	}
	phone := self.net.sponsorDevice
	if self.local.device == self.desktop.sidecarId {
		phone = self.desktop
	}
	return &bridge.Signed{
		Body: body, SignerId: phone.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_ATTACH_ORIGIN),
		Signature: phone.signingKey().Sign(HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN, body),
	}, nil
}

// The SSH server consumes the receiving end and reports its final status.
func (self *testSshDevices) connect(t *testing.T) (context.Context, net.Conn, <-chan error) {
	t.Helper()
	// a link lasts as long as its test: a limit in real time ends it under a test that a loaded machine slows down
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	caller, host := NewHarnessAttachPipe(nil, nil)
	t.Cleanup(func() { caller.Close() })
	done := make(chan error, 1)
	peer := &testSshDeviceConn{HarnessAttachLink: host}
	if self.accepted != nil {
		self.accepted(peer)
	}
	go func() {
		done <- self.server.Serve(ctx, peer)
	}()
	return ctx, &testSshDeviceConn{HarnessAttachLink: caller}, done
}

// The real client and server reach management and existing sessions,
// with exactly one receipt pair and no management editor.
func TestSshDeviceEndpointJoinsHarnessRpc(t *testing.T) {
	for _, manage := range []bool{true, false} {
		world := newTestSshDevices(t)
		ctx, conn, done := world.connect(t)
		runId := world.agent.run.Id()
		if manage {
			runId = Id{}
		}
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, runId, world.sign)
		if err != nil {
			t.Fatal(err)
		}
		if manage {
			session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
			if err != nil {
				t.Fatal(err)
			}
			agents, err := session.listAgents(ctx)
			if err != nil || len(agents) != 1 || agents[0].Id != world.agent.id {
				t.Fatalf("management = %+v, %v", agents, err)
			}
			session.Close()
		} else {
			session, err := NewHarnessRemoteSession(ctx, args)
			if err != nil {
				t.Fatal(err)
			}
			response, err := session.Call(ctx, NewHarnessRpcCommand("state", HarnessRpcGetState))
			if err != nil || !response.Success {
				t.Fatalf("state = %+v, %v", response, err)
			}
			session.Close()
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if manage && len(world.editor.grants) != 0 || !manage && (len(world.editor.grants) != 1 || world.editor.grants[0] != world.agent.id) {
			t.Fatalf("management %t editor grants = %v", manage, world.editor.grants)
		}
		if len(world.receipts) != 2 || len(world.actions[0]) != 32 || !bytes.Equal(world.actions[0], world.actions[1]) {
			t.Fatalf("receipt count = %d", len(world.receipts))
		}
		open, close := world.receipts[0], world.receipts[1]
		if open.ClosedMillis != 0 || open.OpenedMillis == 0 || close.OpenedMillis != open.OpenedMillis ||
			close.ClosedMillis < open.OpenedMillis || close.ClientByteCount == 0 || close.ServerByteCount == 0 ||
			close.SshUser != "agent" || !bytes.Equal(close.Owner, world.desktop.sidecarId.Bytes()) ||
			len(close.Peers) != 1 || !bytes.Equal(close.Peers[0], world.local.device.Bytes()) {
			t.Fatalf("receipts = %v", world.receipts)
		}
	}
}

// A refusal at login, on the signed origin or at the opening receipt
// reaches no workspace. Releasing the attempt also releases its slot.
func TestSshDeviceEndpointRefusesCallerTheRuleDoesNotName(t *testing.T) {
	for _, reason := range []string{"other member", "wrong flow", "denied", "network", "inactive", "wrong target", "exchange", "receipt", "limit"} {
		world := newTestSshDevices(t)
		network := world.net.networkId
		source := AclSidecarSubject(world.local.device)
		switch reason {
		case "other member":
			key := testConfigDeviceKey("foreign registered key")
			testFileSshKey(world.net, world.net.owner, testConfigId("foreign key"), key.Public().(ed25519.PublicKey))
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			world.local.signer, world.local.device = signer, world.net.owner.sidecarId
			source = AclSidecarSubject(world.local.device)
		case "wrong flow":
			source = AclSidecarSubject(world.net.owner.sidecarId)
		case "denied":
			source.Deny = AclReasonAbuseHalt
		case "network":
			network = testConfigId("foreign network")
		case "inactive":
			world.server.local.active = func() bool { return false }
		case "receipt":
			world.refuse = true
		case "limit":
			world.server.local.settings.ClientSessionMaxCount = 0
		}
		world.server.flow = func(context.Context, net.Conn) (Id, AclSubject, error) {
			return network, source, nil
		}
		sign := func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
			switch reason {
			case "wrong target":
				statement.DeviceSidecarId = world.net.owner.sidecarId.Bytes()
			case "exchange":
				statement.ExchangeHash = bytes.Repeat([]byte{7}, len(statement.ExchangeHash))
			}
			return world.sign(statement)
		}
		ctx, conn, done := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, world.agent.run.Id(), sign)
		if err == nil || args != nil {
			t.Fatalf("accepted %s", reason)
		}
		if server := <-done; server == nil || len(world.receipts) != 0 || len(world.editor.grants) != 0 || world.server.total != 0 {
			t.Fatalf("server after %s: %v, receipts %d, grants %d, slots %d", reason, server, len(world.receipts), len(world.editor.grants), world.server.total)
		}
	}
}

// An otherwise valid key of another device is refused at the client
// before its origin signer runs. The error identifies the selected target.
func TestSshClientDeviceHostKeyFromConfigOnly(t *testing.T) {
	world := newTestSshDevices(t)
	world.server.local.signer = world.local.signer
	ctx, conn, done := world.connect(t)
	signed := false
	_, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
		signed = true
		return nil, ErrHarnessRpcRefused
	})
	if err == nil || signed || !strings.Contains(err.Error(), world.desktop.sidecarId.String()) {
		t.Fatalf("mismatched host key = %v, signed %t", err, signed)
	}
	if err := <-done; err == nil || len(world.receipts) != 0 {
		t.Fatalf("mismatched server = %v, receipts %d", err, len(world.receipts))
	}
}

// A withdrawal at the signed head interrupts an already authenticated session.
func TestSshDeviceEndpointGrantRechecked(t *testing.T) {
	world := newTestSshDevices(t)
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, world.agent.run.Id(), world.sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewHarnessRemoteSession(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	world.net.mustPost(world.desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
		Header: world.net.header(), KeyId: testConfigId("desktop ssh").Bytes(),
	})
	if got, err := session.Call(ctx, NewHarnessRpcCommand("late", HarnessRpcGetState)); got != nil || !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("revoked connection = %v, %v", got, err)
	}
	<-done
}

// Publishes a head whose access policy is rules alone.
func (self *testEnclaveNet) setPolicyRules(rules ...*protocol.AclRule) {
	self.t.Helper()
	state := self.log.State()
	rows, acl := state.Rows(), &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), acl); err != nil {
		self.t.Fatal(err)
	}
	slices.SortFunc(rules, func(a, b *protocol.AclRule) int { return bytes.Compare(a.GetRuleId(), b.GetRuleId()) })
	acl.HasDocument, acl.Rules = true, rules
	for _, memberId := range state.MemberIds() {
		// a rule for one person names an atom the rows hold beside it
		atom := AclDerivedAtom(AclDerivedAtomMember, memberId.Bytes()).Bytes()
		named := slices.ContainsFunc(rules, func(rule *protocol.AclRule) bool {
			return slices.ContainsFunc(rule.GetSrcAtoms(), func(src []byte) bool { return bytes.Equal(src, atom) })
		})
		if named && !slices.ContainsFunc(acl.GetAtoms(), func(row *protocol.AclAtom) bool { return bytes.Equal(row.GetAtom(), atom) }) {
			acl.Atoms = append(acl.Atoms, &protocol.AclAtom{Atom: atom, MemberIds: [][]byte{memberId.Bytes()}})
		}
	}
	rows.Acl = testConfigMarshal(self.t, acl)
	version := state.Base().GetConfigVersion() + 1
	if verdict := self.pushBase(self.owner, rows, self.n, version, state.threshold); !verdict.Accepted() {
		self.t.Fatalf("the policy's base: %v", verdict.Refusal)
	}
}

// Moves clock to a link's next recheck, and waits until the link has asked for its grant there and waits for the one
// after it: a grant that a test ends then has ended after that recheck, and before the next.
func testSshDeviceRecheck(ctx context.Context, t *testing.T, clock *testConfigClock, interval time.Duration) {
	t.Helper()
	clock.Advance(interval)
	testSshDeviceWaits(ctx, t, clock, interval)
}

// Waits until clock holds a wait of interval.
func testSshDeviceWaits(ctx context.Context, t *testing.T, clock *testConfigClock, interval time.Duration) {
	t.Helper()
	for {
		select {
		case armed := <-clock.armed:
			if armed == interval {
				return
			}
		case <-ctx.Done():
			t.Fatal("the link asks for its grant no more")
		}
	}
}

// Either end closes a link nobody uses at the first recheck after its grant ends, though the other end learns nothing:
// a rule taken out of the policy, a device suspended or a network's first policy without the rule. While the grant
// stands the link stays, a policy with the rule in it included, and the next session opens under it.
func TestSshDeviceLinkClosesWhenItsGrantEnds(t *testing.T) {
	for _, ends := range []string{"rule out", "suspended", "a policy without the rule"} {
		for _, atCaller := range []bool{false, true} {
			world := newTestSshDevices(t)
			interval := world.local.settings.CommandRecheckInterval
			caller := newTestSshConfigClient(t, world.net)
			world.local.registry = NewSshKeyRegistry(caller)
			clock := world.server.clock.(*testConfigClock)
			if atCaller {
				clock = caller.clock.(*testConfigClock)
			}
			if ends != "a policy without the rule" {
				world.net.setPolicyRules(testAclAttachRule())
			}
			ctx, conn, done := world.connect(t)
			args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, world.agent.run.Id(), world.sign)
			if err != nil {
				t.Fatalf("%s: %v", ends, err)
			}
			testSshDeviceWaits(ctx, t, clock, interval)
			for range 3 {
				testSshDeviceRecheck(ctx, t, clock, interval)
			}
			select {
			case err := <-done:
				t.Fatalf("%s: a link whose grant stands ended: %v", ends, err)
			default:
			}
			switch ends {
			case "suspended":
				world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
					Header: world.net.header(), Subject: world.desktop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("desktop"),
				})
			default:
				world.net.setPolicyRules()
			}
			clock.Advance(interval)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatalf("%s, at the caller %t: the link stayed open", ends, atCaller)
			}
			if _, err := args.Link.Read(make([]byte, 1)); err == nil {
				t.Errorf("%s: the ended link gave a byte", ends)
			}
			args.Link.Close()
			if ends != "rule out" {
				continue
			}
			// put back, a new session opens
			world.net.setPolicyRules(testAclAttachRule())
			ctx, conn, done = world.connect(t)
			if args, err = world.local.openSession(ctx, conn, world.desktop.sidecarId, world.agent.run.Id(), world.sign); err != nil {
				t.Fatalf("the rule put back: %v", err)
			}
			args.Link.Close()
			<-done
		}
	}
}

// A recheck that meets a configuration on its way waits for it, at either end, and is judged by it: a link stays through
// a change that isn't about it, as while the first agent that a person starts on another device over it makes their
// agents repo, and ends with one that takes the caller's key.
func TestSshDeviceLinkRecheckFollowsConfig(t *testing.T) {
	for _, atCaller := range []bool{false, true} {
		for _, isRevoked := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				world := newTestSshDevices(t)
				interval := world.local.settings.CommandRecheckInterval
				world.local.registry = NewSshKeyRegistry(newTestSshConfigClient(t, world.net))
				client := world.server.local.registry.client
				if atCaller {
					client = world.local.registry.client
				}
				client.position = NewMonitorValue(world.net.n)
				client.stopped = NewMonitorValue[*ConfigForkError](nil)
				clock := client.clock.(*testConfigClock)
				ctx, conn, done := world.connect(t)
				args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, world.agent.run.Id(), world.sign)
				if err != nil {
					t.Fatal(err)
				}
				testSshDeviceWaits(ctx, t, clock, interval)
				client.noteHint(world.net.n + 1)
				clock.Advance(interval)
				synctest.Wait()
				select {
				case err := <-done:
					t.Fatalf("at the caller %t: a recheck with a configuration on its way ended the link: %v", atCaller, err)
				default:
				}
				if isRevoked {
					world.net.mustPost(world.net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
						Header: world.net.header(), KeyId: testConfigId("phone ssh").Bytes(),
					})
				} else {
					world.net.admitRemoteHarnessDevice("tablet")
				}
				client.position.Set(world.net.n)
				if !isRevoked {
					testSshDeviceWaits(ctx, t, clock, interval)
					testSshDeviceRecheck(ctx, t, clock, interval)
					args.Link.Close()
				}
				<-done
				args.Link.Close()
			})
		}
	}
}

// The network's configuration is on its way to the caller as its link's recheck comes, as while the agent that it just
// launched over the link gets a repo. The check waits for the configuration, which takes nothing from either end, and the
// link stays.
func TestSshDeviceLinkStaysWhileTheConfigMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newTestSshDevices(t)
		client := newTestSshConfigClient(t, world.net)
		client.position = NewMonitorValue(world.net.n)
		client.stopped = NewMonitorValue[*ConfigForkError](nil)
		world.local.registry = NewSshKeyRegistry(client)
		ctx, conn, done := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			t.Fatal(err)
		}
		stays := func(when string) {
			t.Helper()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("%s: the link ended: %v", when, err)
			default:
			}
		}
		for _, device := range []string{"tablet", "watch"} {
			client.noteHint(world.net.n + 1)
			client.clock.(*testConfigClock).Advance(world.local.settings.CommandRecheckInterval)
			stays("a configuration on its way")
			world.net.admitRemoteHarnessDevice(device)
			client.position.Set(world.net.n)
			stays("the configuration followed")
		}
		args.Link.Close()
		<-done
	})
}

// Even after the caller proves its key and sends a valid origin,
// the endpoint runs no shell, subsystem, forwarding or arbitrary exec.
func TestSshDeviceEndpointRefusesShellSftpForwards(t *testing.T) {
	for _, kind := range []string{"shell", "subsystem", "pty-req", "env", "exec", "direct-tcpip"} {
		world := newTestSshDevices(t)
		_, conn, done := world.connect(t)
		config := &ssh.ClientConfig{
			User: "agent", Auth: []ssh.AuthMethod{ssh.PublicKeys(world.local.signer)},
			HostKeyCallback: ssh.FixedHostKey(world.server.local.signer.PublicKey()),
		}
		client, channels, requests, err := ssh.NewClientConn(conn, "device:"+world.desktop.sidecarId.String(), config)
		if err != nil {
			t.Fatal(err)
		}
		peer := ssh.NewClient(client, channels, requests)
		if kind == "direct-tcpip" {
			if _, _, err := peer.OpenChannel(kind, nil); err == nil {
				t.Fatal("a forwarding channel opened")
			}
		} else {
			channel, requests, err := peer.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(requests)
			statement, err := NewHarnessAttachOrigin(&HarnessAttachOriginArgs{
				NetworkId: world.local.network, SidecarId: world.local.device, DeviceSidecarId: world.desktop.sidecarId,
				ExchangeHash: client.SessionID(), Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin(),
			})
			if err != nil {
				t.Fatal(err)
			}
			signed, err := world.sign(statement)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := channel.SendRequest(enclaveStreamOrigin(false), true, testConfigMarshal(t, signed)); !ok || err != nil {
				t.Fatalf("valid origin = %t, %v", ok, err)
			}
			command := "sftp"
			if kind == "exec" {
				command = "ur harness rpc --manage extra"
			}
			payload := ssh.Marshal(struct{ Name string }{Name: command})
			if ok, _ := channel.SendRequest(kind, true, payload); ok {
				t.Fatalf("%s request succeeded", kind)
			}
		}
		peer.Close()
		if err := <-done; err == nil || len(world.receipts) != 0 || len(world.editor.grants) != 0 {
			t.Fatalf("%s result = %v, receipts %d, grants %d", kind, err, len(world.receipts), len(world.editor.grants))
		}
	}
}

// Session ids and all options must have their exact canonical spelling.
func TestSshDeviceSessionCommand(t *testing.T) {
	id := testConfigId("run")
	command := "ur harness rpc --session " + id.String()
	for _, accepted := range []string{command, command + " --harness ur"} {
		if got, ok := sshDeviceSession(accepted); !ok || got != id {
			t.Fatalf("session %q = %v, %t", accepted, got, ok)
		}
	}
	for _, rejected := range []string{"", "ur harness rpc", "ur harness rpc --manage ", command + " --harness pig",
		command + " --new", command + "\n", command + "\x00", command + " --harness ur --harness ur", " " + command} {
		if _, ok := sshDeviceSession(rejected); ok {
			t.Errorf("accepted %q", rejected)
		}
	}
}

// A check that meets a configuration on its way waits for it and is judged by
// it, so a change nobody meant for this link doesn't end it. A change that
// never comes refuses, and so does one that takes the caller's key.
func TestSshDeviceGrantFollowsConfig(t *testing.T) {
	for _, by := range []string{"itself", "a link", "a continuation"} {
		testSshDeviceGrantFollowsConfig(t, by)
	}
}

// The check itself, the one that a link makes for each call, or the one that a person's continuation on another device
// makes before it is sent and once it runs there.
func testSshDeviceGrantFollowsConfig(t *testing.T, by string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		world := newTestSshDevices(t)
		net, host := world.net, world.server.local
		client := host.registry.client
		client.position = NewMonitorValue(net.n)
		client.stopped = NewMonitorValue[*ConfigForkError](nil)
		grant := &sshDeviceGrant{
			local: host, source: AclSidecarSubject(world.local.device), sourceKey: world.local.signer.PublicKey(),
			target: host.device, targetKey: host.signer.PublicKey(),
		}
		check := grant.verifyFollowed
		switch by {
		case "a link":
			link := &sshDeviceLink{}
			authorize := link.sessionArgs(grant).Authorize
			check = func(ctx context.Context) error { return authorize(ctx, link, grant.source.Id) }
		case "a continuation":
			grant.local = world.local
			link := &sshDeviceLink{grant: grant, header: HarnessAttachHeader{SidecarId: grant.source.Id, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()}}
			session := &HarnessRemoteSession{target: grant.target, codec: &HarnessRpcCodec{link: link}}
			target := HarnessDeviceTarget{Network: net.networkId, Caller: grant.source.Id, Device: grant.target}
			check = func(ctx context.Context) error {
				if !target.ownsManagement(ctx, session) {
					return ErrSshDeviceKeyRefused
				}
				return nil
			}
		}
		if err := check(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, change := range []struct {
			name string
			post func()
			want error
		}{
			{name: "another device", post: func() { net.admitRemoteHarnessDevice("tablet") }},
			{name: "nothing", want: ErrSshDeviceKeyRefused},
			{name: "the caller's key revoked", post: func() {
				net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: testConfigId("phone ssh").Bytes()})
			}, want: ErrSshDeviceKeyRefused},
		} {
			client.noteHint(net.n + 1)
			if err := grant.verify(); !errors.Is(err, ErrSshDeviceKeyRefused) {
				t.Fatalf("%s: a check behind the configuration gave %v", change.name, err)
			}
			begun := time.Now()
			done := make(chan error, 1)
			go func() { done <- check(t.Context()) }()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("%s: the check didn't wait for the configuration: %v", change.name, err)
			default:
			}
			if change.post != nil {
				change.post()
				client.position.Set(net.n)
			}
			if err := <-done; !errors.Is(err, change.want) {
				t.Fatalf("%s: the check gave %v, want %v", change.name, err, change.want)
			}
			if took := time.Since(begun); change.post == nil && took != host.settings.ConfigWaitTimeout || change.post != nil && took != 0 {
				t.Fatalf("%s: the check took %s", change.name, took)
			}
		}
	})
}

// A log that calls told with each line.
type testToldLog struct {
	Logger
	told func(line string)
}

// Hands the line over.
func (self *testToldLog) Infof(format string, args ...any) { self.told(fmt.Sprintf(format, args...)) }

// The run's own agent makes a configuration at its start, which can arrive while its first command looks for the way to
// an enclave. The route is looked for again under each such configuration, and refused under one that stands.
func TestSshCommandRouteFollowsConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newTestSshDevices(t)
		net, client := world.net, world.server.local.registry.client
		client.position = NewMonitorValue(net.n)
		client.stopped = NewMonitorValue[*ConfigForkError](nil)
		core := &Sidecar{settings: DefaultSidecarSettings()}
		core.authorities.authority = &ConfigAuthority{client: client}
		moves, looks := 0, 0
		core.log = &testToldLog{told: func(line string) {
			if !strings.Contains(line, "[ssh]no route for a command: ") {
				t.Errorf("the log says %q", line)
			}
			looks += 1
			if looks <= moves {
				client.noteHint(net.n + 1)
				net.admitRemoteHarnessDevice(fmt.Sprintf("tablet%d", net.n))
				client.position.Set(net.n)
			}
		}}
		for _, moves = range []int{0, 1, 3} {
			looks = 0
			if route, err := core.resolveSshCommand(t.Context(), "build1", "agent"); route != nil || !errors.Is(err, ErrSshCommandRefused) || looks != moves+1 {
				t.Errorf("%d configurations arrived: %d looks, %v", moves, looks, err)
			}
		}
	})
}

// A clock that calls read before each reading.
type testReadClock struct {
	Clock
	read func()
}

// The time, once read has returned.
func (self *testReadClock) Now() time.Time {
	self.read()
	return self.Clock.Now()
}

// The network's configuration moves at one look at it after another while a phone opens a link to a desktop, and to an
// agents' enclave. Every look judges the change that came, which takes nothing from either end, and none refuses the link.
func TestSshHandshakeFollowsConfig(t *testing.T) {
	for _, enclave := range []bool{false, true} {
		for look := int64(1); ; look++ {
			var world *testSshDevices
			var verifier *EnclaveVerifier
			var host *sshEnclaveInstance
			if enclave {
				caller, verify, instance := testSshIncarnation(t)
				world, verifier, host = caller, verify.verifier, instance
			} else {
				world = newTestSshDevices(t)
			}
			client := world.server.local.registry.client
			client.position = NewMonitorValue(world.net.n)
			client.stopped = NewMonitorValue[*ConfigForkError](nil)
			var looks atomic.Int64
			client.clock = &testReadClock{Clock: client.clock, read: func() {
				if looks.Add(1) == look {
					world.net.admitRemoteHarnessDevice("tablet")
				}
			}}
			ctx, conn, done := world.connect(t)
			_, err := world.local.openAttachChannel(ctx, conn, world.server.local.device, Id{}, world.sign, HarnessPersonOrigin(), true, host, verifier)
			if err != nil {
				t.Fatalf("enclave %t: a change at look %d refused the link: %v, and its host said %v", enclave, look, err, <-done)
			}
			<-done
			if looks.Load() < look {
				if look < 3 {
					t.Fatalf("enclave %t: a link took %d looks at the configuration", enclave, look-1)
				}
				break
			}
		}
	}
}
