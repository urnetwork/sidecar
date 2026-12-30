// A computer that is in several networks and whose key store lost ur's key (DESIGN.md 5.9), over a real daemon with ur's
// own methods and ur unlock on a terminal: each network comes back by its own way, and one act brings back no other.

package cli

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The first network's recovery code, which a real binding on its own log made, and which seals its keychain's copy.
func bindTestUrRecoveryCode(t *testing.T, ctx context.Context, engines *enginenet.Engines, running *sidecar.Sidecar, memberId sidecar.Id) string {
	t.Helper()
	gkm, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: running, Gkm: gkm, OwnerMemberId: memberId}, nil); err != nil {
		t.Fatal(err)
	}
	follower := startUrConfigFollower(running, sidecar.NewNoopLogger())
	if follower == nil {
		t.Fatal("no config follower")
	}
	client, err := follower.WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := running.RotateRecovery(ctx, false, sidecar.SidecarActConfirmed, nil)
	if err != nil || rotation == nil || rotation.Entry == nil {
		t.Fatalf("binding: %v", err)
	}
	if err := engines.Sync(ctx, *running.NetworkId()); err != nil {
		t.Fatal(err)
	}
	if err := client.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	// the follower's own pass may be the one that applies the entry
	for {
		spans, err := running.RecoverySealSpans(rotation.KeySha256)
		if err != nil {
			t.Fatal(err)
		}
		if len(spans) == 1 {
			return strings.Join(rotation.Words, " ")
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the keychain has no copy for the code: %d spans", len(spans))
		default:
			runtime.Gosched()
		}
	}
}

// Regression test for ur unlock, which answered done and never took the pass once the first network was back, since ur was
// open again then.
func TestEachNetworkOfALostKeyComesBackByItsOwnWay(t *testing.T) {
	testNetworksOfALostKey(t, false)
}

// Too many wrong passes hold the pass of a lost key back too, and the status says for how long.
func TestNoPassOpensALostKeysNetworkForAWhile(t *testing.T) {
	testNetworksOfALostKey(t, true)
}

// Networks whose key is lost: one comes back by its code, one by the pass that the key had, or not, where wrong passes used
// up the tries, and nothing brings the third back.
func testNetworksOfALostKey(t *testing.T, limited bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	// two wrong tries, and then none is taken for a while
	instance, err := net.StartInstance("lost-keys", &sidecartest.TestInstanceArgs{Settings: func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.KeychainSettings.PassAttemptCount = 2
		return settings
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	memberId, byCode, byPass, gone := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	networkIds := []sidecar.Id{byCode, byPass, gone}
	sidecarIds := map[sidecar.Id]sidecar.Id{}
	for _, networkId := range networkIds {
		engines.Api().SetPersonalOwner(networkId, memberId)
		running, err := instance.AddSidecarIn(networkId, nil)
		if err != nil {
			t.Fatal(err)
		}
		sidecarIds[networkId] = running.Identity().SidecarId
	}
	words := bindTestUrRecoveryCode(t, ctx, engines, instance.Sidecar(byCode), memberId)
	const pass = "a synthetic pass"
	if err := instance.Instance().ChangePass(nil, []byte(pass)); err != nil {
		t.Fatal(err)
	}
	if err := instance.RestartWithoutKeys(gone); err != nil {
		t.Fatal(err)
	}

	daemon := startTestUrDaemonWith(t, shortTestDirectory(t), testCallerTable{parent: "bash"}, func(daemon *sidecar.Daemon) {
		for _, networkId := range networkIds {
			if err := daemon.AddSidecar(networkId, instance.Sidecar(networkId)); err != nil {
				t.Fatal(err)
			}
		}
		network := &urDaemonNetwork{instance: instance.Instance(), daemon: daemon, log: sidecar.NewNoopLogger()}
		if err := registerUrDaemonMethods(daemon, "test", network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	// What an app's page and ur status read: these networks say that their keys are lost, and no other one does. Those of
	// passOpens say that the pass opens them. The answer is how long no pass is taken.
	requireLost := func(when string, passOpens []sidecar.Id, lost ...sidecar.Id) int64 {
		t.Helper()
		status := &urStatusReply{}
		if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
			t.Fatal(err)
		}
		if len(status.Networks) != len(networkIds) {
			t.Errorf("%s: %d networks", when, len(status.Networks))
		}
		for _, network := range status.Networks {
			wantLost, wantPassOpens := slices.Contains(lost, network.NetworkId), slices.Contains(passOpens, network.NetworkId)
			isLost := network.State == string(sidecar.SidecarStateUnenrolled) && network.Reason == string(sidecar.SidecarReasonKeystoreLost)
			if isLost != wantLost || network.LostPassOpens != wantPassOpens {
				t.Errorf("%s: network %d is %s (%s), the pass opens it: %t", when, slices.Index(networkIds, network.NetworkId),
					network.State, network.Reason, network.LostPassOpens)
			}
		}
		return status.PassRetryAfterMs
	}
	requireBack := func(networkId sidecar.Id) {
		t.Helper()
		running := instance.Sidecar(networkId)
		if err := sidecartest.AwaitSidecarState(ctx, running, sidecar.SidecarStateOnline); err != nil {
			t.Fatal(err)
		}
		if identity := running.Identity(); identity == nil || identity.SidecarId != sidecarIds[networkId] {
			t.Error("a network came back as another device")
		}
	}
	unlock := func(wantCode int, passes ...string) string {
		t.Helper()
		tty := &testTty{lines: passes}
		cli.openTty = func() (urTty, error) { return tty, nil }
		stderr.Reset()
		if code := cli.main(ctx, []string{"ur", "unlock"}); code != wantCode {
			t.Fatalf("ur unlock with %d passes: exit %d: %s", len(passes), code, stderr.String())
		}
		if len(tty.lines) != 0 {
			t.Errorf("ur unlock left %d of %d passes", len(tty.lines), len(passes))
		}
		return stderr.String()
	}
	// the one whose own keychain is gone too is the only one that no pass opens
	requireLost("the key is gone", []sidecar.Id{byCode, byPass}, networkIds...)

	reply := &sidecar.DaemonKeychainRecoverReply{}
	params := &sidecar.DaemonKeychainRecoverParams{
		DaemonRecoveryScope: sidecar.DaemonRecoveryScope{Network: byCode.String(), ExpectedMemberId: memberId.String()}, Words: []byte(words)}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodKeychainRecover, params, true, reply); err != nil {
		t.Fatal(err)
	}
	requireBack(byCode)
	requireLost("one came back by its code", []sidecar.Id{byPass}, byPass, gone)
	if code := cli.main(ctx, []string{"ur", "status"}); code != urExitOk || strings.Count(stdout.String(), "ur unlock opens it with the pass you had then") != 1 {
		t.Errorf("ur status: exit %d: %s", code, stdout.String())
	}

	// ur unlock names the one it can open, and only that one. Wrong passes are on the count of every unlock.
	wrongCount := 1
	if limited {
		wrongCount = 2
	}
	for range wrongCount {
		if said := unlock(urExitFailed, "another pass"); !strings.Contains(said, byPass.String()) || strings.Contains(said, gone.String()) ||
			strings.Contains(said, byCode.String()) || !strings.Contains(said, sidecar.ErrSidecarPassRefused.Error()) {
			t.Errorf("ur unlock said %q", said)
		}
	}
	if limited {
		if said := unlock(urExitFailed, pass); !strings.Contains(said, sidecar.ErrSidecarPassLimited.Error()) {
			t.Errorf("after two wrong passes ur unlock said %q", said)
		}
		if waitMs := requireLost("wrong passes", []sidecar.Id{byPass}, byPass, gone); waitMs <= 0 {
			t.Error("the status says nothing of the wait")
		}
		return
	}
	if waitMs := requireLost("one wrong pass", []sidecar.Id{byPass}, byPass, gone); waitMs != 0 {
		t.Errorf("the status says to wait %d ms after one wrong pass", waitMs)
	}
	unlock(urExitOk, pass)
	requireBack(byPass)
	requireBack(byCode)
	requireLost("one came back by the pass", nil, gone)
	// nothing here opens the last one, so ur unlock is done, asks nothing and says so
	if said := unlock(urExitOk); said != "ur is open. Its key is kept on this computer, so it asks for no pass.\n" {
		t.Errorf("with nothing to open ur unlock said %q", said)
	}
	requireLost("at the end", nil, gone)
}

// A person who confirmed a new device by mistake: status goes on naming the old one, a daemon that starts then hosts the
// network, and the recovery code brings the old device back in the running daemon.
func TestUrDaemonHostsTheOldDeviceAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	instance, err := net.StartInstance("start-over", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	memberId, networkId, otherId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	sidecarIds := map[sidecar.Id]sidecar.Id{}
	for _, id := range []sidecar.Id{networkId, otherId} {
		engines.Api().SetPersonalOwner(id, memberId)
		running, err := instance.AddSidecarIn(id, nil)
		if err != nil {
			t.Fatal(err)
		}
		sidecarIds[id] = running.Identity().SidecarId
	}
	words := bindTestUrRecoveryCode(t, ctx, engines, instance.Sidecar(networkId), memberId)
	if err := instance.RestartWithoutKeys(); err != nil {
		t.Fatal(err)
	}

	var network *urDaemonNetwork
	var stopped []*sidecar.Sidecar
	daemon := startTestUrDaemonWith(t, shortTestDirectory(t), testCallerTable{parent: "bash"}, func(daemon *sidecar.Daemon) {
		network = &urDaemonNetwork{instance: instance.Instance(), daemon: daemon, log: sidecar.NewNoopLogger(),
			start: func(networkId *sidecar.Id) (*sidecar.Sidecar, error) { return instance.HostAgain(*networkId) },
			stop: func(running *sidecar.Sidecar) {
				stopped = append(stopped, running)
				running.Close()
			},
		}
		for _, id := range []sidecar.Id{networkId, otherId} {
			if err := daemon.AddSidecar(id, instance.Sidecar(id)); err != nil {
				t.Fatal(err)
			}
		}
		if err := registerUrDaemonMethods(daemon, "test", network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	requireKept := func(when string, want int) {
		t.Helper()
		status := &urStatusReply{}
		if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
			t.Fatal(err)
		}
		for _, row := range status.Networks {
			kept := row.KeptDevices
			if row.StartedOver != (0 < want && row.NetworkId == networkId) {
				t.Errorf("%s: status says that network %s started over: %t", when, row.NetworkId, row.StartedOver)
			}
			switch {
			case row.NetworkId == networkId && len(kept) == want &&
				(want == 0 || kept[0].SidecarId == sidecarIds[networkId] && kept[0].CodeOpens && !kept[0].PassOpens && 0 < kept[0].RetainedAtMillis):
			case row.NetworkId == otherId && len(kept) == 0:
			default:
				t.Errorf("%s: status names the kept devices %+v", when, kept)
			}
		}
	}
	scope := sidecar.DaemonRecoveryScope{Network: networkId.String(), ExpectedMemberId: memberId.String()}
	requireKept("before the start over", 0)
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodKeychainStartOver, &sidecar.DaemonKeychainStartOverParams{DaemonRecoveryScope: scope}, true, nil); err != nil {
		t.Fatal(err)
	}
	requireKept("after the start over", 1)
	if hosted := urHostedNetworkIds(instance.Instance()); len(hosted) != 2 || !slices.Contains(hosted, networkId) || !slices.Contains(hosted, otherId) {
		t.Errorf("the next daemon would host %v", hosted)
	}

	before, reply := instance.Sidecar(networkId), &sidecar.DaemonKeychainTakeBackReply{}
	params := &sidecar.DaemonKeychainTakeBackParams{DaemonRecoveryScope: scope, Words: []byte(words)}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodKeychainTakeBack, params, true, reply); err != nil {
		t.Fatal(err)
	}
	if reply.NetworkId != networkId || reply.SidecarId != sidecarIds[networkId] || reply.State == "" {
		t.Errorf("answered %+v", reply)
	}
	hosted, ok := daemon.daemon.SidecarForNetwork(networkId)
	if !ok || hosted == before || hosted != instance.Sidecar(networkId) || !slices.Equal(stopped, []*sidecar.Sidecar{before}) {
		t.Error("the network's own Sidecar was not taken for another one")
	}
	if err := sidecartest.AwaitSidecarState(ctx, hosted, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	if identity := hosted.Identity(); identity == nil || identity.SidecarId != sidecarIds[networkId] {
		t.Error("another device came back")
	}
	requireKept("at the end", 0)
	if status := instance.Sidecar(otherId).Status(); status.Reason != sidecar.SidecarReasonKeystoreLost {
		t.Errorf("the other network is %s (%s)", status.State, status.Reason)
	}
}
