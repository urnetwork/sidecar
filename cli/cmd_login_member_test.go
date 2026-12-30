// ur login and ur connect on a computer set up for another person of the same network (sidecar's identity_member.go):
// refused with the command that signs that one out, and the enrolled sidecar goes on.
package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestLoginOfAnotherMemberNamesLogout(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	networkId := world.net.DefaultNetworkId()
	first := sidecar.NewId()
	world.api.SetTeamOwner(networkId, sidecar.NewId(), first)
	network := world.start()
	further, err := network.furtherSidecar()
	if err != nil {
		t.Fatal(err)
	}
	if err := awaitCloudBootUnenrolled(world.ctx, further, urTestTimeout); err != nil {
		t.Fatal(err)
	}
	enroll := func() (int64, error) {
		t.Helper()
		key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})
		reply, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key}, "")
		if err != nil {
			return 0, err
		}
		return reply.Generation, nil
	}
	if generation, err := enroll(); err != nil || generation != 1 {
		t.Fatalf("the first person: generation %d, %v", generation, err)
	}
	enrolled, ok := network.daemon.SidecarForNetwork(networkId)
	if !ok {
		t.Fatal("the daemon hosts nothing")
	}
	before := enrolled.Enrollment()
	if before.MemberId != first.String() {
		t.Fatal("the enrollment names another member")
	}
	awaitTestLoginOnline(t, world, enrolled)
	endTestLoginClient(t, world, enrolled)

	world.api.SetTeamOwner(networkId, sidecar.NewId(), sidecar.NewId())
	_, err = enroll()
	if !errors.Is(err, errUrOtherMember) || !strings.Contains(err.Error(), "ur logout") {
		t.Fatalf("another person's key: %v", err)
	}
	if enrolled.Enrollment() != before {
		t.Fatal("the refused key changed the enrollment")
	}

	// the same person again
	world.api.SetTeamOwner(networkId, sidecar.NewId(), first)
	if generation, err := enroll(); err != nil || generation != 2 {
		t.Fatalf("the same person: generation %d, %v", generation, err)
	}
}

// A network that api doesn't take yet is told so in words, and nothing is set up.
func TestConnectSaysThatANetworkIsNotInThePreviewYet(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	network := world.start()
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	world.api.SetPreviewNetworks([]sidecar.Id{sidecar.NewId()})
	key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: world.net.DefaultNetworkId()})
	if _, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key}, ""); !errors.Is(err, errUrNotInPreview) {
		t.Fatalf("a network outside the preview: %v", err)
	}
	if hosted := network.hosted(); len(hosted) != 0 {
		t.Errorf("the daemon hosts %d networks", len(hosted))
	}

	daemon := startTestControlDaemon(t, &testUrRefusingTarget{err: errUrNotInPreview}, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "connect", "--token=ur-authkey-synthetic"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), errUrNotInPreview.Error()) || strings.Contains(stderr.String(), "rpc") {
		t.Errorf("ur connect: exit %d, %q", code, stderr.String())
	}
}

// The first device of a Team that nobody has paid for: both commands name how to buy the plan, nothing is set up, and the
// next try after the payment works. ur connect says what became of its key.
func TestLoginAndConnectSayThatATeamIsNotPaidForYet(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	network := world.start()
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	networkId := world.net.DefaultNetworkId()
	enroll := func() error {
		key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})
		_, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key}, "")
		return err
	}
	world.api.SetTeamUnpaid(networkId, true)
	if err := enroll(); !errors.Is(err, errUrTeamUnpaid) {
		t.Fatalf("an unpaid team: %v", err)
	}
	if hosted := network.hosted(); len(hosted) != 0 {
		t.Errorf("the daemon hosts %d networks", len(hosted))
	}
	world.api.SetTeamUnpaid(networkId, false)
	if err := enroll(); err != nil {
		t.Fatalf("once it's paid: %v", err)
	}

	left := &sidecar.SidecarEnrollLeftError{NetworkId: networkId, ClientId: sidecar.NewId(), Cause: errUrTeamUnpaid}
	for _, refusal := range []error{errUrTeamUnpaid, left} {
		daemon := startTestControlDaemon(t, &testUrRefusingTarget{err: refusal}, nil)
		for command, saysKey := range map[string]bool{"login": false, "connect --token=ur-authkey-synthetic": true} {
			cli, _, stderr := newTestUrCli(daemon.socketPath)
			cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
				return "ur-authkey-synthetic", func() {}, nil
			}
			if code := cli.main(t.Context(), append([]string{"ur"}, strings.Fields(command)...)); code != urExitFailed {
				t.Fatalf("ur %s: exit %d", command, code)
			}
			said := stderr.String()
			if !strings.Contains(said, "ur admin team buy") || !strings.Contains(said, urAdminTeamPageUrl) || strings.Contains(said, "rpc") ||
				strings.Contains(said, "A key for one use is used up now") != saysKey ||
				strings.Contains(said, "remove "+left.ClientId.String()) != (refusal == error(left)) {
				t.Errorf("ur %s said %q", command, said)
			}
		}
	}
}

// The Sidecar of a further network is made as its key arrives, and is Locked until its run loop has passed: the key waits
// for that, and isn't refused as under a locked keychain. Regression test for ur login on a busy computer.
func TestDaemonEnrollsIntoASidecarItJustMade(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	network := world.start()
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: world.net.DefaultNetworkId()})
	if reply, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key}, ""); err != nil || reply.Generation != 1 {
		t.Fatalf("%+v, %v", reply, err)
	}
}

// Refuses every key with err.
type testUrRefusingTarget struct {
	testUrDaemonTarget
	err error
}

func (self *testUrRefusingTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	credential.Erase()
	return nil, self.err
}

// Both commands name ur logout. ur connect says what became of the key it was given, and only of one for a single use;
// ur login made its key itself, so it says nothing of one.
func TestLoginAndConnectSayWhoseComputerThisIs(t *testing.T) {
	daemon := startTestControlDaemon(t, &testUrRefusingTarget{err: errUrOtherMember}, nil)
	for command, saysKey := range map[string]bool{"login": false, "connect --token=ur-authkey-synthetic": true} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			return "ur-authkey-synthetic", func() {}, nil
		}
		if code := cli.main(t.Context(), append([]string{"ur"}, strings.Fields(command)...)); code != urExitFailed {
			t.Fatalf("ur %s: exit %d", command, code)
		}
		said := stderr.String()
		if !strings.Contains(said, "set up for another person") || !strings.Contains(said, "ur logout") ||
			strings.Contains(said, "a key for one use is used up now") != saysKey || strings.Contains(said, "ur-authkey-") {
			t.Errorf("ur %s said %q", command, said)
		}
	}
}

// A device that was removed, by its own log's word or our servers', is told how it comes in again, and any other refusal isn't
// taken for that.
func TestARemovedDeviceIsToldToSignOutFirst(t *testing.T) {
	refusal := func(code string) error {
		return fmt.Errorf("enroll: %w", &sidecar.SidecarApiError{Status: http.StatusUnauthorized, Code: code})
	}
	for _, c := range []struct {
		err     error
		removed bool
	}{
		{err: fmt.Errorf("enroll: %w", sidecar.ErrSidecarRevoked), removed: true},
		{err: refusal(sidecar.SidecarApiCodeSidecarRevoked), removed: true},
		{err: refusal(sidecar.SidecarApiCodeGenerationConflict)},
		{err: context.DeadlineExceeded},
	} {
		if removed := urDeviceRemoved(c.err); removed != c.removed {
			t.Errorf("%v counts as removed: %t", c.err, removed)
		}
	}
	for _, want := range []string{"ur logout", "ur storage export"} {
		if !strings.Contains(errUrDeviceRemoved.Error(), want) {
			t.Errorf("the words don't name %s: %q", want, errUrDeviceRemoved)
		}
	}
}

func awaitTestLoginOnline(t *testing.T, world *testCloudBootWorld, enrolled *sidecar.Sidecar) {
	t.Helper()
	if err := sidecartest.AwaitSidecarState(world.ctx, enrolled, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
}

// Ends the enrolled client by a refused refresh, after which ur login enrolls the next one.
func endTestLoginClient(t *testing.T, world *testCloudBootWorld, enrolled *sidecar.Sidecar) {
	t.Helper()
	clientId := enrolled.Identity().ClientId
	world.api.RefuseRefresh(clientId)
	issuedAt, expireTime, ok := world.api.NewestClientToken(clientId)
	if !ok {
		t.Fatal("the client has no token")
	}
	// the refresh is the one timer in the settings' window of the token's lifetime
	settings, lifetime := sidecar.DefaultSidecarSettings().TokenRefreshSettings, float64(expireTime.Sub(issuedAt))
	windowStart := issuedAt.Add(time.Duration(settings.RefreshWindowStart*lifetime) - time.Second)
	windowEnd := issuedAt.Add(time.Duration(settings.RefreshWindowEnd*lifetime) + time.Second)
	for refreshed := false; !refreshed; {
		pending, added := world.net.Clock().WatchTimers()
		for _, at := range pending {
			if !at.Before(windowStart) && !at.After(windowEnd) {
				world.net.Clock().AdvanceTo(at)
				refreshed = true
				break
			}
		}
		if refreshed {
			break
		}
		select {
		case <-added:
		case <-world.ctx.Done():
			t.Fatalf("no refresh between %s and %s: %v", windowStart, windowEnd, pending)
		}
	}
	if err := sidecartest.AwaitSidecarState(world.ctx, enrolled, sidecar.SidecarStateUnenrolled); err != nil {
		t.Fatal(err)
	}
}
