package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A Community owner's first policy through the stock daemon: ur acl show --file prints what holds without one, ur acl push
// takes that file as it came, and ur acl show --file then prints the policy saved. The binary's implicit document, which was
// all there was to start from, is refused on Community.
func TestDaemonOwnerStartsAPolicyFromTheOneShown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	running, _, _ := bootstrapTestDaemonOwner(t, ctx, net, engines)
	follower := startUrConfigFollower(running, sidecar.NewNoopLogger())
	if follower == nil {
		t.Fatal("no follower started")
	}
	client, err := follower.WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// filed later, the owner's own vault moves the log under the save, which evs refuses until it has read the log so far
	awaitTestUrOwnVault(t, ctx, net, engines, running)
	quota := net.Fakes().Quota
	quota.SetEnforced(true)
	quota.SetLimits(connect.Id(running.Identity().NetworkId), &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{"acl_rules": 50, "acl_requests": 1}})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(running.Identity().NetworkId, running); err != nil {
			t.Fatal(err)
		}
		target := &urDaemonNetwork{daemon: daemon}
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	run := func(want int, args ...string) (string, string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(ctx, append([]string{"ur", "acl"}, args...)); code != want {
			t.Fatalf("ur acl %v: exit %d, %s", args, code, stderr)
		}
		return stdout.String(), stderr.String()
	}
	if _, said := run(urExitFailed, "push", testUrAclPolicyFile(t, string(sidecar.AclImplicitPolicySource()))); !strings.Contains(said, "Pro or Team") {
		t.Fatalf("the implicit document on Community: %s", said)
	}
	start, said := run(urExitOk, "show", "--file")
	if !strings.Contains(said, "no policy of its own yet") || strings.Contains(said, "could not be read") {
		t.Fatalf("before the first save: %s", said)
	}
	run(urExitOk, "push", testUrAclPolicyFile(t, start))
	acl, err := client.State().Acl()
	if err != nil || !acl.HasDocument() {
		t.Fatalf("no document stands after the save: %v", err)
	}
	if err := engines.Sync(ctx, running.Identity().NetworkId); err != nil {
		t.Fatal(err)
	}
	saved, said := run(urExitOk, "show", "--file")
	if saved != start {
		t.Fatalf("the policy saved is not the one shown: %s", saved)
	}
	if !strings.Contains(said, "config version") {
		t.Fatalf("what is said of the saved policy names no version: %q", said)
	}
}
