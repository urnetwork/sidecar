//go:build !sidecar_http && !ios_extension && !js

// §9.4's rotation of K_sock where it runs, on the config writer's world and the follower world's hosted Sidecars:
//
//	head     the head a writer saves next rotates the key for a removal, one rotation for one removal: a writer that
//	         stopped between its push and its base, or restarted in the overlap, rotates nothing again, and the first
//	         head past the overlap clears the previous key
//	flow     a device that removes another has saved the head that rotates the key before the call returns
//	missed   a removal made while no writer's device ran is carried out by the first that comes on, and a batched one
//	         a day after it
//	alarm    a member device that writes no config raises socket_key_overdue once, a day after a removal no writer has
//	         rotated for
//	classes  which entries leave a rotation due at once, batched, or not at all
//
// Every wait is on a client's log, a compiled head or an event; time moves only where a test moves it.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// head's socket/key, checked.
func testSocketKeyOf(t *testing.T, head *sidecar.ConfigHead) *protocol.SocketKeyFile {
	t.Helper()
	file, err := sidecar.ParseSocketKeyFile(head.File(sidecar.ConfigHeadSocketKeyPath))
	if err != nil {
		t.Fatalf("the head's socket/key: %v", err)
	}
	return file
}

// Fails unless after is before rotated once: a fresh current key, before's kept beside it, covering the entry at n.
func testSocketKeyRotated(t *testing.T, label string, before *protocol.SocketKeyFile, after *protocol.SocketKeyFile, n uint64) {
	t.Helper()
	if bytes.Equal(after.GetCurrentKey(), before.GetCurrentKey()) || !bytes.Equal(after.GetPreviousKey(), before.GetCurrentKey()) ||
		after.GetRotatedAtMs() == 0 || after.GetCoveredMs() != after.GetRotatedAtMs() || after.GetCoveredN() < n {
		t.Fatalf("%s: socket/key does not hold one rotation covering %d: rotated at %d, covering %d and %d, previous kept %v", label, n,
			after.GetRotatedAtMs(), after.GetCoveredN(), after.GetCoveredMs(), bytes.Equal(after.GetPreviousKey(), before.GetCurrentKey()))
	}
}

// A ref that keeps the newest push it committed.
type testSocketKeyRef struct {
	sidecar.ConfigHeadRef
	pushed *sidecar.ConfigHeadPush
}

// Commits, and keeps the push.
func (self *testSocketKeyRef) CommitConfigHead(ctx context.Context, push *sidecar.ConfigHeadPush) error {
	if err := self.ConfigHeadRef.CommitConfigHead(ctx, push); err != nil {
		return err
	}
	self.pushed = push
	return nil
}

var errTestSocketKeyStopped = errors.New("the writer stopped before its base")

// A publisher of a device that stops once its head is pushed.
type testSocketKeyStopped struct{}

// Stopped: the head was pushed and no base follows.
func (self testSocketKeyStopped) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	return nil, errTestSocketKeyStopped
}

// The desktop's first head after it revoked the owner's first device rotates K_sock once. The desktop stops between
// that head's push and its base; started again, it publishes the same key and rotates nothing, nor does a head saved in
// the overlap. A desktop started past the overlap clears the previous key with its next head, and the heads after it
// leave the key alone: the removal is covered for good. SaveBridgeBlock then needs no head.
func TestARemovalRotatesTheSocketKeyOnceAcrossRestarts(t *testing.T) {
	net := newTestCarryNet(t)
	world := net.world
	created := testSocketKeyOf(t, world.genesis.Push.Head)
	if len(created.GetPreviousKey()) != 0 || created.GetCoveredN() != 0 {
		t.Fatalf("the network's first socket/key covers %d", created.GetCoveredN())
	}
	client := world.client()
	revokedAt := world.caughtUp(client).SidecarRow(world.owner.sidecarId).GetRevokedAt()
	if revokedAt == 0 {
		t.Fatal("the owner's first device is not revoked")
	}
	ref := &testSocketKeyRef{ConfigHeadRef: world.heads.For(net.desktop.sidecarId, net.desktop.key)}
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock = sidecartest.NewFakeClock(world.clock.Now())
	settings.Random = func() float64 { return 0 }
	settings.BridgeBlockRandom = testBlockNoDraw()
	settings.Log = sidecar.NewNoopLogger()
	stopped, err := sidecar.NewConfigWriter(world.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: net.desktop.sidecarId, Sign: net.desktop.sign(), Client: client, Heads: ref,
		Publisher: testSocketKeyStopped{}, Settings: settings, BridgeBlock: sidecar.WithBridgeBlock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stopped.SaveHead(world.ctx, testBlockPolicy("{}")); !errors.Is(err, errTestSocketKeyStopped) || ref.pushed == nil {
		t.Fatalf("the head of a writer that stops: %v", err)
	}
	stopped.Close()
	rotated := testSocketKeyOf(t, ref.pushed.Head)
	testSocketKeyRotated(t, "the stopped writer's head", created, rotated, revokedAt)

	again, writer := net.writer(net.desktop)
	if _, err := writer.PublishBase(world.ctx, false); err != nil {
		t.Fatalf("the base of the head left behind: %v", err)
	}
	if file := testSocketKeyOf(t, testBlockHead(t, world, world.caughtUp(again))); !proto.Equal(file, rotated) {
		t.Fatal("the writer started again rotated the key again")
	}
	if _, err := writer.SaveHead(world.ctx, testBlockPolicy(`{"grants": []}`)); err != nil {
		t.Fatalf("a head in the overlap: %v", err)
	}
	if file := testSocketKeyOf(t, testBlockHead(t, world, world.caughtUp(again))); !proto.Equal(file, rotated) {
		t.Fatal("a head saved in the overlap changed socket/key")
	}

	world.clock.Advance(sidecar.DefaultSocketKeyRingSettings().Overlap)
	past, writer := net.writer(net.desktop)
	for i, policy := range []string{"{}", `{"grants": []}`} {
		if _, err := writer.SaveHead(world.ctx, testBlockPolicy(policy)); err != nil {
			t.Fatalf("head %d past the overlap: %v", i, err)
		}
		file := testSocketKeyOf(t, testBlockHead(t, world, world.caughtUp(past)))
		if !bytes.Equal(file.GetCurrentKey(), rotated.GetCurrentKey()) || len(file.GetPreviousKey()) != 0 || file.GetRotatedAtMs() != 0 ||
			file.GetCoveredN() != rotated.GetCoveredN() || file.GetCoveredMs() != rotated.GetCoveredMs() {
			t.Fatalf("head %d past the overlap: previous key kept %v, covering %d", i, len(file.GetPreviousKey()) != 0, file.GetCoveredN())
		}
	}
	if pin, err := writer.SaveBridgeBlock(world.ctx); pin != nil || err != nil {
		t.Fatalf("a head was saved though nothing is due: %v, %v", pin, err)
	}
}

// newTestCarryFollowWorld, whose hosted Sidecars wait no random time before they save a head for a due rotation.
func newTestSocketKeyWorld(t *testing.T) *configFollowWorld {
	t.Helper()
	world := newTestCarryFollowWorld(t)
	base := world.settings
	world.settings = func() *sidecar.SidecarConfigFollowerSettings {
		settings := base()
		settings.SocketKeyRing = sidecar.DefaultSocketKeyRingSettings()
		settings.SocketKeyRing.RotateDelayMax = 0
		return settings
	}
	return world
}

// Declares tag:ci, which every member owns, and answers its atom.
func testSocketKeyTag(t *testing.T, network *sidecartest.AdmissionNet) sidecar.Id {
	t.Helper()
	plan, _ := network.SaveAclPolicy([]byte(`{"tagOwners": {"tag:ci": ["autogroup:member"]}, "grants": []}`), sidecartest.AclSaveMembers{})
	tagId, found := sidecartest.AclTagAtom(plan, "ci")
	if !found {
		t.Fatal("the saved policy declares no tag:ci")
	}
	return tagId
}

// Waits until the newest base client holds names a head whose socket/key covers the entry at n, and answers the file.
func testSocketKeyCovers(t *testing.T, world *configFollowWorld, network *sidecartest.AdmissionNet, client *sidecar.ConfigClient, n uint64) *protocol.SocketKeyFile {
	t.Helper()
	landed := make(chan struct{}, 1)
	defer client.AddEntryCallback(func(entry *sidecar.SidecarAuthorityEntry) {
		select {
		case landed <- struct{}{}:
		default:
		}
	})()
	guard := time.After(configFollowTestTimeout)
	for {
		file := testSocketKeyOf(t, testCarryBaseHead(t, world, network, client.State()))
		if n <= file.GetCoveredN() {
			return file
		}
		select {
		case <-landed:
		case <-guard:
			t.Fatalf("no head rotated K_sock for the entry at %d: socket/key covers %d", n, file.GetCoveredN())
		}
	}
}

// The owner's hosted device, in ur daemon's shape, revokes a lost laptop. Before RevokeDevice returns its own flow has
// saved a head that rotates K_sock, and the device's listeners then register under both keys.
func TestARevocationRotatesTheSocketKeyBeforeItReturns(t *testing.T) {
	world := newTestSocketKeyWorld(t)
	network := world.networks[0]
	lost := network.Device("lost laptop", network.Owner().MemberId)
	network.AdmitDevice(network.Owner(), lost, 0)
	running := world.host(network, nil)
	client := world.standing(running, network)
	testCarryConfirmedOnly(t, client)
	component, err := running.NewSocketComponent(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	remove, err := running.AddComponent(component)
	if err != nil {
		component.Close()
		t.Fatal(err)
	}
	defer remove()
	before := testSocketKeyOf(t, testCarryBaseHead(t, world, network, client.State()))

	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	plan, err := running.PreviewDeviceRevoke(ctx, lost.SidecarId, sidecar.DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	entry, _, err := running.RevokeDevice(ctx, plan.PlanId, nil, nil)
	if err != nil || entry == nil {
		t.Fatalf("the revocation: %v, %v", entry, err)
	}
	after := testSocketKeyOf(t, testCarryBaseHead(t, world, network, client.State()))
	testSocketKeyRotated(t, "the head the revocation's flow saved", before, after, entry.GetVersion())

	nowMs := world.net.Clock().Now().UnixMilli()
	guard := time.After(configFollowTestTimeout)
	for {
		_, changed := running.ConfigFollower().AclFollower().Local()
		if ring := running.SocketKeyRing(); ring != nil {
			if paths, err := ring.RegisterTokenPaths("app/demo", nowMs); err != nil {
				t.Fatal(err)
			} else if len(paths) == 2 {
				break
			}
		}
		select {
		case <-changed:
		case <-guard:
			t.Fatal("the device's listeners do not register under both keys in the overlap")
		}
	}
}

// A laptop is revoked while no device that writes the config runs, by a statement alone. The owner's device that comes
// on next rotates K_sock for it. An agent lost after that is a batched shrink: the device rotates again once a day has
// passed since, and not before.
func TestADeviceThatComesOnRotatesTheSocketKeyItMissed(t *testing.T) {
	world := newTestSocketKeyWorld(t)
	network := world.networks[0]
	owner := network.Owner()
	tagId := testSocketKeyTag(t, network)
	notAfter := network.Clock().Now().Add(30 * 24 * time.Hour).UnixMilli()
	delegation := network.Delegate(owner, "ci", []sidecar.Id{tagId}, 10, notAfter)
	agent := network.Device("ci agent", sidecar.Id{})
	network.MustLand(network.SignByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, network.Admission(agent, []sidecar.Id{tagId}, false, notAfter, 0)))
	lost := network.Device("lost laptop", owner.MemberId)
	network.AdmitDevice(owner, lost, 0)
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, network.Revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)))
	revokedAt := network.Tip().GetVersion()
	before := testSocketKeyOf(t, testCarryBaseHead(t, world, network, network.State()))
	if revokedAt <= before.GetCoveredN() {
		t.Fatalf("socket/key covers %d before any writer ran, the revocation is at %d", before.GetCoveredN(), revokedAt)
	}

	running := world.host(network, nil)
	client := world.standing(running, network)
	missed := testSocketKeyCovers(t, world, network, client, revokedAt)
	testSocketKeyRotated(t, "the head of the device that came on", before, missed, revokedAt)

	network.Sync()
	// api stamps the entry with this time, and its clock moves on a second with each entry
	agentRevokedMs := network.Clock().Now().UnixMilli()
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, network.Revocation(agent, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)))
	agentRevokedAt := network.Tip().GetVersion()
	client = world.standing(running, network)
	head := testCarryBaseHead(t, world, network, client.State())
	verdict, err := client.SocketKeyVerdictForTest(head, network.Clock().Now())
	batchDelay := sidecar.DefaultSocketKeyRingSettings().BatchDelay
	if err != nil || verdict.Due || verdict.DueAtMs != agentRevokedMs+batchDelay.Milliseconds() || !proto.Equal(testSocketKeyOf(t, head), missed) {
		t.Fatalf("after the agent's revocation at %d the verdict is %+v, %v", agentRevokedMs, verdict, err)
	}
	network.Wait(batchDelay)
	batched := testSocketKeyCovers(t, world, network, client, agentRevokedAt)
	if bytes.Equal(batched.GetCurrentKey(), missed.GetCurrentKey()) || !bytes.Equal(batched.GetPreviousKey(), missed.GetCurrentKey()) {
		t.Fatal("the batched rotation did not keep the key before it")
	}
}

// Hosts a member's device that writes no config head, standing at the tip.
func testSocketKeyMemberDevice(t *testing.T, world *configFollowWorld, network *sidecartest.AdmissionNet) (*sidecar.Sidecar, *sidecar.ConfigClient) {
	t.Helper()
	memberId := network.AdmitMember(network.Owner(), "watching", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	running, err := world.instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), running.Identity(), memberId, 0)
	client := world.standing(running, network)
	if client.State().IsConfigWriter(running.Identity().SidecarId) {
		t.Fatal("the member's device writes config heads")
	}
	return running, client
}

// No writer's device runs after a laptop's revocation. A day later a member's device raises socket_key_overdue, once:
// not again as the log and time go on, and the owner's next head rotates the key.
func TestAMemberDeviceAlarmsOnAnOverdueSocketKeyRotation(t *testing.T) {
	world := newTestSocketKeyWorld(t)
	network := world.networks[0]
	owner := network.Owner()
	lost := network.Device("lost laptop", owner.MemberId)
	network.AdmitDevice(owner, lost, 0)
	running, client := testSocketKeyMemberDevice(t, world, network)
	overdue := make(chan struct{}, 16)
	defer running.AddEventCallback(func(event sidecar.SidecarEvent) {
		if event.Kind == sidecar.SidecarEventSocketKeyOverdue {
			overdue <- struct{}{}
		}
	})()
	before := testSocketKeyOf(t, testCarryBaseHead(t, world, network, client.State()))
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, network.Revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)))
	revokedAt := network.Tip().GetVersion()
	world.standing(running, network)
	alarmDelay := sidecar.DefaultSocketKeyRingSettings().AlarmDelay
	network.Wait(alarmDelay - time.Minute)
	select {
	case <-overdue:
		t.Fatal("the alarm came before a day had passed")
	default:
	}
	network.Wait(time.Minute)
	select {
	case <-overdue:
	case <-time.After(configFollowTestTimeout):
		t.Fatal("no socket_key_overdue a day after the revocation")
	}
	// what a screen or ur status opened later shows of it
	if since := running.ConfigFollower().Status().SocketKeyOverdueSince; since.IsZero() || network.Clock().Now().Sub(since) < alarmDelay {
		t.Fatalf("the status names the overdue key since %v", since)
	}
	network.Wait(time.Hour)
	network.AdmitMember(owner, "another", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	network.SaveHead(testBlockPolicy(`{"grants": []}`))
	world.standing(running, network)
	testSocketKeyRotated(t, "the owner's next head", before, testSocketKeyCovers(t, world, network, client, revokedAt), revokedAt)
	if count := len(overdue); count != 0 {
		t.Fatalf("socket_key_overdue came %d more times", count)
	}
	guard := time.After(configFollowTestTimeout)
	for !running.ConfigFollower().Status().SocketKeyOverdueSince.IsZero() {
		select {
		case <-guard:
			t.Fatal("the status still names a key that rotated")
		default:
		}
		runtime.Gosched()
	}
}

// What each departure from the config repo's key holders leaves due, read by a member's device: at once, a day after,
// or nothing; and a rotation that covers it leaves nothing.
func TestSocketKeyRotationClassesOverTheLog(t *testing.T) {
	world := newTestSocketKeyWorld(t)
	network := world.networks[0]
	owner := network.Owner()
	tagId := testSocketKeyTag(t, network)
	running, client := testSocketKeyMemberDevice(t, world, network)
	now := func() int64 { return network.Clock().Now().UnixMilli() }
	verdict := func(label string) *sidecar.SocketKeyRotationVerdict {
		t.Helper()
		world.standing(running, network)
		verdict, err := client.SocketKeyVerdictForTest(testCarryBaseHead(t, world, network, client.State()), network.Clock().Now())
		if err != nil || verdict == nil {
			t.Fatalf("%s: the verdict: %v, %v", label, verdict, err)
		}
		return verdict
	}
	cover := func() {
		t.Helper()
		n := network.Tip().GetVersion()
		network.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			rotated, err := sidecar.RotateSocketKeyFile(testSocketKeyOf(t, head), n, now())
			if err != nil {
				return nil, err
			}
			fileBytes, err := sidecar.MarshalSocketKeyFile(rotated)
			if err != nil {
				return nil, err
			}
			return head.WithFile(sidecar.ConfigHeadSocketKeyPath, fileBytes)
		})
	}
	sign := func(signedType bridge.SignedType, body proto.Message) {
		t.Helper()
		network.MustLand(network.Sign(owner, signedType, body))
	}
	monthMs := (30 * 24 * time.Hour).Milliseconds()
	// a Delegation and an agent of it, admitted at the position answered
	agentOf := func(label string, ephemeral bool) (*sidecartest.AdmissionDelegation, *sidecartest.AdmissionDevice, uint64) {
		t.Helper()
		notAfter := now() + monthMs
		delegation := network.Delegate(owner, label, []sidecar.Id{tagId}, 10, notAfter)
		agent := network.Device(label+" agent", sidecar.Id{})
		if ephemeral {
			notAfter = now() + time.Hour.Milliseconds()
		}
		network.MustLand(network.SignByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, network.Admission(agent, []sidecar.Id{tagId}, ephemeral, notAfter, 0)))
		return delegation, agent, network.Tip().GetVersion()
	}
	revoke := func(device *sidecartest.AdmissionDevice, reason bridge.SidecarRevokeReason, sinceN uint64) {
		t.Helper()
		sign(bridge.SignedType_SIGNED_SIDECAR_REVOKE, network.Revocation(device, reason, sinceN))
	}
	batchDelayMs := sidecar.DefaultSocketKeyRingSettings().BatchDelay.Milliseconds()
	// when the one departure that is no entry comes
	expiresMs := int64(0)
	const immediate, batched, none = "at once", "a day after", "never"
	for _, c := range []struct {
		name string
		// what lands before the coverage; the function it answers makes the departure
		prepare func() func()
		want    string
	}{
		{"an admission", func() func() {
			return func() {
				network.AdmitDevice(owner, network.Device("new laptop", owner.MemberId), 0)
			}
		}, none},
		{"a lost member device", func() func() {
			laptop := network.Device("lost laptop", owner.MemberId)
			network.AdmitDevice(owner, laptop, 0)
			return func() {
				revoke(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)
			}
		}, immediate},
		{"a removed member", func() func() {
			memberId := network.AdmitMember(owner, "leaving", bridge.MemberRole_MEMBER_ROLE_MEMBER)
			network.AdmitDevice(owner, network.Device("leaving laptop", memberId), 0)
			return func() {
				sign(bridge.SignedType_SIGNED_MEMBER_REVOKE, network.MemberRevoke(memberId))
			}
		}, immediate},
		{"a compromised agent", func() func() {
			_, agent, admittedAt := agentOf("compromised", false)
			return func() {
				revoke(agent, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, admittedAt)
			}
		}, immediate},
		{"a lost agent of a Delegation", func() func() {
			_, agent, _ := agentOf("lost", false)
			return func() {
				revoke(agent, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)
			}
		}, batched},
		{"a covered agent's reap", func() func() {
			_, agent, _ := agentOf("reaped", true)
			return func() {
				revoke(agent, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED, 0)
			}
		}, none},
		{"a revoked Delegation", func() func() {
			delegation, _, _ := agentOf("ended", false)
			return func() {
				sign(bridge.SignedType_SIGNED_DELEGATION_REVOKE, network.DelegationRevoke(delegation.Id, 0))
			}
		}, batched},
		{"a leaked bundle", func() func() {
			delegation, _, admittedAt := agentOf("leaked", false)
			return func() {
				sign(bridge.SignedType_SIGNED_DELEGATION_REVOKE, network.DelegationRevoke(delegation.Id, admittedAt))
			}
		}, immediate},
		{"a Delegation's expiry", func() func() {
			expiresMs = now() + time.Hour.Milliseconds()
			network.Delegate(owner, "expiring", []sidecar.Id{tagId}, 10, expiresMs)
			return func() {
				network.Wait(time.Hour + time.Minute)
			}
		}, batched},
	} {
		depart := c.prepare()
		cover()
		if held := verdict(c.name); held.DueAtMs != 0 {
			t.Fatalf("%s: before it, with everything covered, a rotation is due at %d", c.name, held.DueAtMs)
		}
		// api stamps an entry with the time before its clock moves on for it
		departedMs := now()
		if expiresMs != 0 {
			departedMs = expiresMs
		}
		depart()
		got := verdict(c.name)
		wantDueAtMs := map[string]int64{immediate: departedMs, batched: departedMs + batchDelayMs, none: 0}[c.want]
		if got.DueAtMs != wantDueAtMs || got.Due != (c.want == immediate) {
			t.Errorf("%s: due %v at %d, want %s, at %d", c.name, got.Due, got.DueAtMs, c.want, wantDueAtMs)
		}
		cover()
		if held := verdict(c.name); held.DueAtMs != 0 {
			t.Errorf("%s: a rotation that covers it leaves one due at %d", c.name, held.DueAtMs)
		}
	}
}
