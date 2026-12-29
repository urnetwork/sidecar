// ur approve on a computer in several networks (approve_networks.go), against a fake daemon: the list is by network, a
// decision goes to the network its item was read from and the question names it, a network that can't be asked hides
// nothing of the others, and a computer in one network names none.

package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon in the networks networkIds, each with what waits in it.
type testUrApproveNetworksTarget struct {
	testUrDaemonTarget
	networkIds []sidecar.Id
	items      map[sidecar.Id][]*sidecar.SidecarApprovalItem
	requests   map[sidecar.Id][]*sidecar.SidecarRequestItem
	// a network whose lists fail
	unread sidecar.Id
	// each act as "<network> <approval_id> <act>"
	acts []string
}

func (self *testUrApproveNetworksTarget) networkStatuses() []urNetworkStatus {
	statuses := []urNetworkStatus{}
	for _, networkId := range self.networkIds {
		statuses = append(statuses, urNetworkStatus{NetworkId: networkId})
	}
	return statuses
}

func (self *testUrApproveNetworksTarget) localListeners() []sidecar.DaemonLocalListenerStatus {
	return nil
}

// The network a call acts on, as urDaemonNetwork.namedSidecar resolves it: a computer in one network is never named one.
func (self *testUrApproveNetworksTarget) network(named string) (sidecar.Id, error) {
	switch {
	case len(self.networkIds) == 1 && named == "":
		return self.networkIds[0], nil
	case len(self.networkIds) == 1:
		return sidecar.Id{}, errors.New("a call names the only network")
	}
	networkId, err := sidecar.ParseId(named)
	if err != nil || !slices.Contains(self.networkIds, networkId) {
		return sidecar.Id{}, errors.New("several networks")
	}
	return networkId, nil
}

func (self *testUrApproveNetworksTarget) read(named string) (sidecar.Id, error) {
	networkId, err := self.network(named)
	if err == nil && networkId == self.unread {
		err = errors.New("a synthetic outage")
	}
	return networkId, err
}

func (self *testUrApproveNetworksTarget) act(named string, approvalId sidecar.Id, held bool, act string) error {
	networkId, err := self.network(named)
	if err != nil {
		return err
	}
	if !held {
		return errors.New("a synthetic unknown approval")
	}
	self.acts = append(self.acts, networkId.String()+" "+approvalId.String()+" "+act)
	return nil
}

func (self *testUrApproveNetworksTarget) pendingApprovals(ctx context.Context, network string) ([]*sidecar.SidecarApprovalItem, error) {
	networkId, err := self.read(network)
	return self.items[networkId], err
}

func (self *testUrApproveNetworksTarget) decideApproval(ctx context.Context, network string, approvalId sidecar.Id, decision string) error {
	networkId, _ := self.network(network)
	held := slices.ContainsFunc(self.items[networkId], func(item *sidecar.SidecarApprovalItem) bool { return item.ApprovalId == approvalId })
	return self.act(network, approvalId, held, decision)
}

func (self *testUrApproveNetworksTarget) approvalRevokePlan(ctx context.Context, network string, approvalId sidecar.Id) (*sidecar.DeviceRevokePlan, error) {
	return nil, &sidecar.DeviceRevokeError{Code: sidecar.DeviceRevokeCodeNotCapable}
}

func (self *testUrApproveNetworksTarget) pendingRequests(ctx context.Context, network string) ([]*sidecar.SidecarRequestItem, error) {
	networkId, err := self.read(network)
	return self.requests[networkId], err
}

func (self *testUrApproveNetworksTarget) holdsRequest(named string, approvalId sidecar.Id) bool {
	networkId, _ := self.network(named)
	return slices.ContainsFunc(self.requests[networkId], func(item *sidecar.SidecarRequestItem) bool { return item.ApprovalId == approvalId })
}

func (self *testUrApproveNetworksTarget) decideRequest(ctx context.Context, network string, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error {
	return self.act(network, approvalId, self.holdsRequest(network, approvalId), decision.Decision)
}

func (self *testUrApproveNetworksTarget) cancelApproval(ctx context.Context, network string, approvalId sidecar.Id) error {
	return self.act(network, approvalId, self.holdsRequest(network, approvalId), "cancel")
}

func (self *testUrApproveNetworksTarget) requestFile(ctx context.Context, network string, approvalId sidecar.Id, index int) (*sidecar.SupportFileShown, error) {
	return nil, errors.New("no request here names a file")
}

func (self *testUrApproveNetworksTarget) requestUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool {
	return false
}

// approvals.unlock, which approves and notes the network it was asked for.
func (self *testUrApproveNetworksTarget) unlockMethod() *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{
		Name: sidecar.DaemonMethodApprovalsUnlock, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonApprovalsUnlockParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.acts = append(self.acts, params.Network+" "+params.ApprovalId.String()+" unlock")
			return &sidecar.DaemonApprovalsUnlockReply{Approved: true}, nil
		},
	}
}

func startTestUrApproveNetworks(t *testing.T, target *testUrApproveNetworksTarget) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		if err := daemon.RegisterMethod(target.unlockMethod()); err != nil {
			t.Fatal(err)
		}
	})
}

// Two networks, an admission waiting in each and this computer's own requests in the second alone.
func newTestUrApproveNetworksTarget(t *testing.T) (target *testUrApproveNetworksTarget, admissionIds []sidecar.Id, presenceId sidecar.Id, unlockId sidecar.Id) {
	t.Helper()
	own, team := sidecar.NewId(), sidecar.NewId()
	admissionIds = []sidecar.Id{sidecar.NewId(), sidecar.NewId()}
	presenceId, unlockId = sidecar.NewId(), sidecar.NewId()
	target = &testUrApproveNetworksTarget{
		networkIds: []sidecar.Id{own, team},
		items:      map[sidecar.Id][]*sidecar.SidecarApprovalItem{},
		requests: map[sidecar.Id][]*sidecar.SidecarRequestItem{team: {
			testUrOwnRequestItem(t, presenceId, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE),
			testUrOwnRequestItem(t, unlockId, sidecar.ApprovalChannelUnlock),
		}},
	}
	for at, networkId := range target.networkIds {
		sidecarId := sidecar.NewId()
		target.items[networkId] = []*sidecar.SidecarApprovalItem{{
			ApprovalId: admissionIds[at], Kind: sidecar.SidecarApprovalAdmission, SidecarId: &sidecarId,
			Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
		}}
	}
	return target, admissionIds, presenceId, unlockId
}

// The list says of each network what waits in it, and one that can't be asked is told of beside the others'.
func TestApproveListsEveryNetwork(t *testing.T) {
	target, admissionIds, presenceId, _ := newTestUrApproveNetworksTarget(t)
	own, team := target.networkIds[0], target.networkIds[1]
	cli, stdout, stderr := newTestUrCli(startTestUrApproveNetworks(t, target).socketPath)
	list := func() (code int, ofOwn string, ofTeam string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		code = cli.main(t.Context(), []string{"ur", "approve"})
		out := stdout.String()
		if !strings.HasPrefix(out, "network "+own.String()+"\n") || !strings.Contains(out, "network "+team.String()+"\n") {
			t.Fatalf("exit %d: %q %q", code, out, stderr)
		}
		ofOwn, ofTeam, _ = strings.Cut(out, "network "+team.String()+"\n")
		return code, ofOwn, ofTeam
	}
	code, ofOwn, ofTeam := list()
	if code != urExitOk || !strings.Contains(ofOwn, admissionIds[0].String()) || strings.Contains(ofOwn, admissionIds[1].String()) ||
		!strings.Contains(ofTeam, admissionIds[1].String()) || !strings.Contains(ofTeam, presenceId.String()) || strings.Contains(ofTeam, "nothing waits") {
		t.Errorf("exit %d: %q and %q", code, ofOwn, ofTeam)
	}

	target.items[own] = nil
	if code, ofOwn, _ := list(); code != urExitOk || !strings.Contains(ofOwn, "nothing waits") {
		t.Errorf("with nothing in one: exit %d: %q", code, ofOwn)
	}

	target.unread = own
	code, ofOwn, ofTeam = list()
	if code != urExitOk || strings.Contains(ofOwn, "nothing waits") || !strings.Contains(ofTeam, presenceId.String()) ||
		!strings.Contains(stderr.String(), own.String()) || !strings.Contains(stderr.String(), "a synthetic outage") {
		t.Errorf("with one unread: exit %d: %q and %q, %q", code, ofOwn, ofTeam, stderr)
	}
}

// Each decision reaches the network that holds what it decides, whose id the question shows, also while the other can't
// be asked.
func TestApproveDecidesInTheItemsNetwork(t *testing.T) {
	for _, unread := range []bool{false, true} {
		target, admissionIds, presenceId, unlockId := newTestUrApproveNetworksTarget(t)
		team := target.networkIds[1].String()
		if unread {
			target.unread = target.networkIds[0]
		}
		cli, stdout, stderr := newTestUrCli(startTestUrApproveNetworks(t, target).socketPath)
		for _, test := range []struct {
			args []string
			act  string
			// whether the question is of an item, which it shows with its network
			shows bool
		}{
			{args: []string{admissionIds[1].String()}, act: admissionIds[1].String() + " approve", shows: true},
			{args: []string{admissionIds[1].String(), "--deny"}, act: admissionIds[1].String() + " deny", shows: true},
			{args: []string{presenceId.String()}, act: presenceId.String() + " approve", shows: true},
			{args: []string{unlockId.String()}, act: unlockId.String() + " unlock", shows: true},
			{args: []string{"cancel", presenceId.String()}, act: presenceId.String() + " cancel"},
		} {
			tty := &testTty{lines: []string{"yes"}}
			cli.openTty = func() (urTty, error) { return tty, nil }
			target.acts = nil
			stdout.Reset()
			stderr.Reset()
			code := cli.main(t.Context(), append([]string{"ur", "approve"}, test.args...))
			if code != urExitOk || !slices.Equal(target.acts, []string{team + " " + test.act}) {
				t.Errorf("%v, unread %v: exit %d, did %v: %q %q", test.args, unread, code, target.acts, stdout, stderr)
			}
			if shown := tty.written.String(); test.shows != strings.Contains(shown, "In network "+team+":") {
				t.Errorf("%v, unread %v: the terminal showed %q", test.args, unread, shown)
			}
		}
		// what a command of ur waits for is asked for on its own terminal
		if place := urApprovePlace(t.Context(), cli, unlockId, nil); place != urApproveOnThisComputer {
			t.Errorf("unread %v: the request is approved %q", unread, place)
		}
	}
}

// A computer in one network names none, in what it sends and in what it prints.
func TestApproveInOneNetworkNamesNone(t *testing.T) {
	target, admissionIds, _, _ := newTestUrApproveNetworksTarget(t)
	target.networkIds = target.networkIds[:1]
	cli, stdout, stderr := newTestUrCli(startTestUrApproveNetworks(t, target).socketPath)
	if code := cli.main(t.Context(), []string{"ur", "approve"}); code != urExitOk || !strings.HasPrefix(stdout.String(), admissionIds[0].String()) {
		t.Errorf("exit %d: %q %q", code, stdout, stderr)
	}
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", admissionIds[0].String()}); code != urExitOk || len(target.acts) != 1 ||
		strings.Contains(tty.written.String(), "In network") {
		t.Errorf("exit %d, did %v, showed %q: %q", code, target.acts, tty.written.String(), stderr)
	}
}

// The daemon's own target: a named network's Sidecar, and none where several are here and the call names none of them.
func TestApproveSidecarIsTheNamedNetworks(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {})
	hosted := map[sidecar.Id]*sidecar.Sidecar{sidecar.NewId(): {}, sidecar.NewId(): {}}
	for networkId, running := range hosted {
		if err := daemon.daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
	}
	target := &urDaemonNetwork{daemon: daemon.daemon}
	named := func(network string) context.Context {
		return context.WithValue(t.Context(), urApproveNetworkKey{}, network)
	}
	for networkId, running := range hosted {
		if got, err := target.approveSidecar(named(networkId.String())); err != nil || got != running {
			t.Errorf("network %s: %p, want %p: %v", networkId, got, running, err)
		}
	}
	for name, ctx := range map[string]context.Context{"no name": t.Context(), "another network": named(sidecar.NewId().String())} {
		if got, err := target.approveSidecar(ctx); err == nil || got != nil {
			t.Errorf("%s: answered a Sidecar", name)
		}
	}
}
