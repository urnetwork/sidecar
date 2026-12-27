//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Synthetic devices use the real SSH and RPC paths without sockets.
package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The extra challenge is bound to one exchange, member, target and
// untainted run. A signed roster origin alone proves no scheduler access.
func TestSshDeviceHostsProof(t *testing.T) {
	core, _, keys := newIdentityTestSidecar(t)
	expect, args := testHarnessDeviceAttachExpect(core.Identity(), NewId())
	args.Mode, args.Origin = HarnessAttachModeCarried, HarnessRunOrigin(NewId(), NewId(), false)
	statement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := core.SignHarnessAttachOrigin(statement)
	if err != nil {
		t.Fatal(err)
	}
	key := keys.identityPublicKey()
	first, err := VerifyHarnessAttachOrigin(signed, key, expect)
	if err != nil {
		t.Fatal(err)
	}
	normal, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sshHostsProof(args, core.SignHarnessAttachOrigin)
	if err != nil || !sshVerifyHostsProof(proof, key, expect, first) {
		t.Fatalf("valid scheduler refused: %v", err)
	}
	if sshVerifyHostsProof(normal, key, expect, first) {
		t.Fatal("ordinary origin accepted twice")
	}
	other := *expect
	other.DeviceSidecarId = NewId()
	if sshVerifyHostsProof(proof, key, &other, first) {
		t.Fatal("retargeted proof")
	}
	other = *expect
	other.ExchangeHash = []byte("another session")
	if sshVerifyHostsProof(proof, key, &other, first) {
		t.Fatal("replayed proof")
	}
	for _, origin := range []*HarnessOrigin{
		HarnessRunOrigin(NewId(), *args.Origin.AgentId, false), HarnessRunOrigin(*args.Origin.RunId, NewId(), false),
		HarnessRunOrigin(*args.Origin.RunId, *args.Origin.AgentId, true), HarnessPersonOrigin(), nil,
	} {
		fake := *first
		fake.Origin = origin
		if sshVerifyHostsProof(proof, key, expect, &fake) {
			t.Fatal("rebound principal")
		}
	}
	proof[len(proof)-1] ^= 1
	if sshVerifyHostsProof(proof, key, expect, first) {
		t.Fatal("modified proof")
	}
}

// A dedicated receipt cannot open a list, shell, file or program path.
func TestSshDeviceHostsExclusive(t *testing.T) {
	if _, ok := sshHostsSession(sshHostsCommand, false); ok {
		t.Fatal("flag alone granted access")
	}
	for _, command := range []string{"ur harness rpc --manage", "ur harness rpc --session " + NewId().String(), sshHostsCommand + " ", sshHostsCommand + " --hosts-only", sshHostsCommand + "\n", sshHostsCommand + " --session " + NewId().String()} {
		if _, ok := sshHostsSession(command, true); ok {
			t.Fatalf("accepted %q", command)
		}
	}
	world := newTestSshDevices(t)
	ctx, conn, done := world.connect(t)
	target := world.desktop.sidecarId
	h := world.server.target
	sample := testHarnessHostSample(h.clock, target)
	h.hosts = testHarnessHostPool(t, h.clock, &sample).hosts
	_, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	if sshSchedulerOrigin(ctx, target) != nil {
		t.Fatal("plain call obtained scheduler origin")
	}
	ctx = context.WithValue(ctx, harnessSchedulerAgent{}, agent)
	ctx = context.WithValue(ctx, sshSchedulerTarget{}, target)
	origin := sshSchedulerOrigin(ctx, target)
	if origin == nil || sshSchedulerOrigin(ctx, NewId()) != nil {
		t.Fatal("unbound scheduler target")
	}
	args, err := world.local.openDeviceChannel(ctx, conn, target, Id{}, world.sign, origin, false)
	if err != nil {
		t.Fatal(err)
	}
	args.target = target
	if sshDeviceRunList(args.Link, origin) || !sshDeviceRunHosts(args.Link, origin) {
		t.Fatal("mixed management grants")
	}
	remote, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	for _, name := range []string{HarnessRpcLaunchAgent, HarnessRpcGetState, HarnessRpcListAgents, HarnessRpcContinue, HarnessRpcUiResponse, "ur_file_read"} {
		if _, err := remote.call(ctx, NewHarnessRpcCommand("refused", name), name); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := remote.callStream(ctx, NewHarnessRpcCommand("watch", HarnessRpcHosts), HarnessRpcHosts, nil, &harnessRemoteEventStream{}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("capacity query opened a stream: %v", err)
	}
	// Try the unauthorized list at the receiver as well as the caller.
	refused := testHarnessManageResponse(t, remote.codec, NewHarnessRpcCommand("list", HarnessRpcListAgents))
	if refused.Success || len(refused.Data) != 0 {
		t.Fatal("scheduler saw roster")
	}
	mixed := NewHarnessRpcCommand("mixed", HarnessRpcHosts)
	if err := mixed.SetField("run", NewId()); err != nil {
		t.Fatal(err)
	}
	refused = testHarnessManageResponse(t, remote.codec, mixed)
	if refused.Success || len(refused.Data) != 0 {
		t.Fatal("mixed command reached a sample")
	}
	got, err := remote.Hosts(ctx)
	if err != nil || got.SidecarId != target {
		t.Fatalf("host response %+v, %v", got, err)
	}
	if err := agent.run.Taint(ctx, harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	if sshSchedulerOrigin(ctx, target) != nil {
		t.Fatal("tainted run retained scheduler grant")
	}
	if _, err := remote.Hosts(ctx); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("late taint released a sample: %v", err)
	}
	remote.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(world.receipts) != 2 || len(world.editor.grants) != 0 {
		t.Fatal("missing reach receipts or file authority acquired")
	}
}

// A second signed device proof cannot widen the other mode's dispatch
// or change the requested operation to a roster call.
func TestSshDeviceHostsAndLaunchExclusive(t *testing.T) {
	origin := HarnessRunOrigin(NewId(), NewId(), false)
	for _, pair := range []struct {
		hosts   bool
		launch  bool
		command string
	}{
		{hosts: true, command: sshHostsCommand},
		{launch: true, command: sshLaunchCommand},
		{hosts: true, launch: true},
		{command: "ur harness rpc --manage"},
	} {
		link := &sshDeviceLink{
			hostsOnly: pair.hosts, launchOnly: pair.launch,
			header: HarnessAttachHeader{Mode: HarnessAttachModeCarried, SidecarId: NewId(), Origin: origin},
		}
		for _, command := range []string{sshLaunchCommand, sshHostsCommand, "ur harness rpc --manage", sshLaunchCommand + " --hosts-only", sshHostsCommand + " --launch-only", sshLaunchCommand + " ", sshHostsCommand + "\n"} {
			if id, ok := sshVerifiedSession(command, link); ok != (command == pair.command) || id != (Id{}) {
				t.Fatalf("hosts %t launch %t accepted %q = %t", pair.hosts, pair.launch, command, ok)
			}
		}
		if sshDeviceRunList(link, origin) != (!pair.hosts && !pair.launch) ||
			sshDeviceRunHosts(link, origin) != (pair.hosts && !pair.launch) ||
			sshDeviceRunLaunch(link, origin) != (!pair.hosts && pair.launch) {
			t.Fatalf("mixed grant hosts %t launch %t", pair.hosts, pair.launch)
		}
	}
	_, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	target := NewId()
	ctx := context.WithValue(t.Context(), harnessSchedulerAgent{}, agent)
	ctx = context.WithValue(ctx, sshSchedulerTarget{}, target)
	command := context.WithValue(ctx, sshCommandDialKey{}, &sshCommandDial{})
	if sshSchedulerOrigin(command, target) != nil || sshLaunchAllowed(command, target, Id{}, HarnessRunOrigin(agent.run.Id(), agent.id, false), false) {
		t.Fatal("a command cannot share the device scheduler origin")
	}
	run := agent.run.Id()
	joined := context.WithValue(ctx, sshJoinTarget{}, run)
	if sshSchedulerOrigin(joined, target) != nil || sshLaunchAllowed(joined, target, run, HarnessPersonOrigin(), false) ||
		sshLaunchAllowed(joined, target, Id{}, HarnessPersonOrigin(), true) ||
		sshLaunchAllowed(joined, target, Id{}, HarnessRunOrigin(run, agent.id, false), false) {
		t.Fatal("mixed Join and scheduler context accepted")
	}
	for _, link := range []*sshDeviceLink{{hostsOnly: true}, {launchOnly: true}, {}} {
		link.joinOnly = run
		link.header = HarnessAttachHeader{Mode: HarnessAttachModeCarried, SidecarId: NewId(), Origin: origin}
		if sshDeviceRunHosts(link, origin) || sshDeviceRunLaunch(link, origin) || sshDeviceRunList(link, origin) {
			t.Fatal("a joined link acquired run-level rights")
		}
		for _, cmd := range []string{sshHostsCommand, sshLaunchCommand, "ur harness rpc --manage", "ur harness rpc --session " + run.String()} {
			if _, allowed := sshVerifiedSession(cmd, link); allowed {
				t.Fatal("generic command admitted on a joined link")
			}
		}
	}
	if sshSchedulerOrigin(ctx, target) == nil {
		t.Fatal("unavailable host origin")
	}
	ctx = context.WithValue(ctx, sshLaunchAgent{}, agent)
	ctx = context.WithValue(ctx, sshLaunchTarget{}, target)
	if sshSchedulerOrigin(ctx, target) != nil || sshLaunchOrigin(ctx, target) != nil ||
		sshLaunchAllowed(ctx, target, Id{}, HarnessRunOrigin(agent.run.Id(), agent.id, false), false) {
		t.Fatal("mixed device launch and scheduler context accepted")
	}
}

// A requested membership grant permits a limited agent projection. Even
// a real sample on that device and the exact target give no host access.
func TestSshDeviceHostsRequestedRefusal(t *testing.T) {
	world, _, sign := testSshRequested(t)
	ctx, conn, done := world.connect(t)
	target := world.desktop.sidecarId
	h := world.server.target
	sample := testHarnessHostSample(h.clock, target)
	h.hosts = testHarnessHostPool(t, h.clock, &sample).hosts
	args, err := world.local.openSession(ctx, conn, target, Id{}, sign)
	if err != nil {
		t.Fatal(err)
	}
	args.target = target
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if got, err := session.Hosts(ctx); got != nil || !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("requested member received a sample: %v, %v", got, err)
	}
	for _, addressed := range []bool{false, true} {
		cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcHosts)
		if addressed {
			if err := cmd.SetField("agent", world.agent.id); err != nil {
				t.Fatal(err)
			}
		}
		rejected := testHarnessManageResponse(t, session.codec, cmd)
		if rejected.Success || len(rejected.Data) != 0 {
			t.Fatal("requested member received host metadata")
		}
	}
	if rows, err := session.listAgents(ctx); err != nil || len(rows) != 1 || rows[0].Id != world.agent.id {
		t.Fatalf("refusal lost the intended permission: %v, %v", rows, err)
	}
	session.Close()
	<-done
	if len(world.receipts) != 2 {
		t.Fatalf("receipts = %d", len(world.receipts))
	}
}

// A requested management link cannot negotiate a restricted purpose or
// carry the proof bits of a scheduler or child launcher.
func TestSshDeviceHostsRejectRequestedPurpose(t *testing.T) {
	origin := HarnessRunOrigin(NewId(), NewId(), false)
	link := &sshDeviceLink{
		grant:  &sshDeviceGrant{requested: []byte{1}},
		header: HarnessAttachHeader{Mode: HarnessAttachModeCarried, SidecarId: NewId(), Origin: origin},
	}
	for _, hosts := range []bool{false, true} {
		link.hostsOnly, link.launchOnly = hosts, !hosts
		for _, command := range []string{"ur harness rpc --manage", sshLaunchCommand, sshHostsCommand} {
			if _, ok := sshVerifiedSession(command, link); ok {
				t.Fatalf("mixed purpose accepted %q", command)
			}
		}
		if sshDeviceRunHosts(link, origin) || sshDeviceRunLaunch(link, origin) || sshAgentManagement(link) {
			t.Fatal("mixed management grant authorized a run")
		}
	}
}

// A person's management link shows a paired device no sample of this one's capacity, though it takes the person's other
// asks, and shows an own device one (D-ACL-29).
func TestSshDeviceManagementSamplesNoPairedDevice(t *testing.T) {
	paired := newTestSshPaired(t)
	own := paired.net.device("own desktop", paired.net.ownerMemberId)
	paired.net.admitDevice(paired.net.owner, own, 0)
	paired.net.registerRemoteHarnessKey(own, "own desktop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	host := paired.net.owner
	sample := testHarnessHostSample(paired.harness.clock, host.sidecarId)
	pool, err := NewHarnessHostPool(paired.harness.settings.Hosts, paired.harness.clock, HarnessHostSource{
		Local: true, SidecarId: host.sidecarId, Allowed: func(context.Context) bool { return true },
		Sample: func(context.Context) (*HarnessHostSample, error) { return &sample, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	paired.harness.hosts = pool
	for _, c := range []struct {
		caller  testConfigDevice
		key     string
		allowed bool
	}{
		{caller: paired.laptop, key: "laptop ssh"},
		{caller: own, key: "own desktop ssh", allowed: true},
	} {
		local, ctx, conn, _ := paired.connect(t, c.caller, c.key, host, "own ssh")
		args, err := local.openSession(ctx, conn, host.sidecarId, Id{}, testSshPairedSign(c.caller))
		if err != nil {
			t.Fatal(err)
		}
		args.target = host.sidecarId
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		read, err := session.Hosts(ctx)
		if c.allowed != (err == nil && read != nil && read.SidecarId == host.sidecarId) {
			t.Errorf("%s reads %+v, %v", c.key, read, err)
		}
		if state, err := session.ManageAgent(ctx, paired.agent.id, HarnessRpcGetState, ""); err != nil || state == nil {
			t.Errorf("%s: the link's other asks: %v", c.key, err)
		}
		session.Close()
	}
}

// No scheduler places a child on a paired device or samples it, in either direction: its Harness keeps the child's
// records in its own island, where the parent reads nothing (D-ACL-29). The same call to an own device goes through.
func TestSshDeviceHostsRefusedBetweenPairedDevices(t *testing.T) {
	paired := newTestSshPaired(t)
	own := paired.net.device("own desktop", paired.net.ownerMemberId)
	paired.net.admitDevice(paired.net.owner, own, 0)
	paired.net.registerRemoteHarnessKey(own, "own desktop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	_, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	for _, c := range []struct {
		what    string
		caller  testConfigDevice
		key     string
		host    testConfigDevice
		hostKey string
		allowed bool
	}{
		{what: "to the paired laptop", caller: paired.net.owner, key: "own ssh", host: paired.laptop, hostKey: "laptop ssh"},
		{what: "from the paired laptop", caller: paired.laptop, key: "laptop ssh", host: paired.net.owner, hostKey: "own ssh"},
		{what: "to an own device", caller: paired.net.owner, key: "own ssh", host: own, hostKey: "own desktop ssh", allowed: true},
	} {
		local, ctx, conn, done := paired.connect(t, c.caller, c.key, c.host, c.hostKey)
		ctx = context.WithValue(ctx, harnessSchedulerAgent{}, agent)
		ctx = context.WithValue(ctx, sshSchedulerTarget{}, c.host.sidecarId)
		_, err := local.openDeviceChannel(ctx, conn, c.host.sidecarId, Id{}, testSshPairedSign(c.caller), sshSchedulerOrigin(ctx, c.host.sidecarId), false)
		if c.allowed != (err == nil) {
			t.Errorf("a scheduler's link %s: %v", c.what, err)
		}
		conn.Close()
		<-done
	}
}
