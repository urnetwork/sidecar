// ur pair against an in-process daemon whose pairing methods a test scripts (§5.8's storage.pairings, storage.pair
// and storage.unpair; D-CORE-27; FS-148's CLI case): ls prints the pairings and the candidates from the plain method;
// add asks on the terminal before it offers, prints the pairing number in twelve groups, asks whether the other
// device shows the same and sends the person's answer, match or mismatch, confirmed; rm asks and sends the confirmed
// unpairing; with no terminal nothing confirmed is sent; a refusal comes back as its code. The root's handlers are
// tested in daemon_storage_pair_test.go.

package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// §22.5's pairing number vector, as the root's identity_pairing_number_test.go has it.
const testUrIslandPairNumber = "918110145818857810575826152177919931701515307842972392244563"

// The pairing methods, scripted: each records its call and answers what answer says for it.
type testUrIslandPair struct {
	stateLock sync.Mutex
	calls     []*testUrStorageCall
	answer    func(method string, params *sidecar.DaemonStoragePairParams) *sidecar.DaemonStoragePairReply
}

func (self *testUrIslandPair) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrStorageCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)})
			params := &sidecar.DaemonStoragePairParams{}
			if name == sidecar.DaemonMethodStoragePair && 0 < len(call.Params) {
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
			}
			return self.answer(name, params), nil
		}}
	}
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodStoragePairings, false),
		method(sidecar.DaemonMethodStoragePair, true),
		method(sidecar.DaemonMethodStorageUnpair, true),
	}
}

func (self *testUrIslandPair) callsOf(method string) []*testUrStorageCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []*testUrStorageCall{}
	for _, call := range self.calls {
		if call.method == method {
			calls = append(calls, call)
		}
	}
	return calls
}

func startTestIslandPairDaemon(t *testing.T, pair *testUrIslandPair) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range pair.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// An island with pairing open, one candidate named laptop, and the pairing with it in the state given, "" for none.
func testUrIslandPairings(laptopId sidecar.Id, state string) *sidecar.IslandPairings {
	pairings := &sidecar.IslandPairings{
		Open: true, OpenUntilMs: 1_800_000_000_000, Pairings: []*sidecar.IslandPairing{},
		Candidates: []*sidecar.IslandPairingCandidate{{SidecarId: laptopId, DeviceName: "laptop", ClientId: sidecar.NewId()}},
	}
	if state != "" {
		pairing := &sidecar.IslandPairing{PairingId: sidecar.NewId(), PeerId: laptopId, DeviceName: "laptop", State: state}
		if state == sidecar.IslandPairingConfirming || state == sidecar.IslandPairingOffered {
			pairing.Number = testUrIslandPairNumber
		}
		pairings.Pairings = append(pairings.Pairings, pairing)
		if state == sidecar.IslandPairingPaired {
			pairings.Candidates = []*sidecar.IslandPairingCandidate{}
		}
	}
	return pairings
}

// A daemon that walks one pairing with laptop: offered at the offer, paired at a match, ended at a mismatch.
func testUrIslandPairFlow(laptopId sidecar.Id) *testUrIslandPair {
	return &testUrIslandPair{answer: func(method string, params *sidecar.DaemonStoragePairParams) *sidecar.DaemonStoragePairReply {
		state := ""
		switch {
		case method == sidecar.DaemonMethodStoragePair && params.Confirm == sidecar.DaemonStoragePairMatch:
			state = sidecar.IslandPairingPaired
		case method == sidecar.DaemonMethodStoragePair && params.Confirm == sidecar.DaemonStoragePairMismatch:
			return &sidecar.DaemonStoragePairReply{Refusal: &sidecar.DaemonStorageRefusal{Code: sidecar.StorageRefusalPairMismatch, Message: "cancelled on both devices"}}
		case method == sidecar.DaemonMethodStoragePair && params.Peer != nil:
			state = sidecar.IslandPairingConfirming
		case method == sidecar.DaemonMethodStorageUnpair:
			state = sidecar.IslandPairingEnded
		}
		pairings := testUrIslandPairings(laptopId, state)
		reply := &sidecar.DaemonStoragePairReply{Pairings: pairings}
		if 0 < len(pairings.Pairings) {
			reply.Pairing = pairings.Pairings[0]
		}
		return reply
	}}
}

// The pairing number's twelve groups, as three lines of four, each as ur pair prints it.
func testUrIslandPairNumberLines() []string {
	return []string{"    91811 01458 18857 81057\n", "    58261 52177 91993 17015\n", "    15307 84297 23922 44563\n"}
}

// ur pair ls reads the plain method and prints each pairing with what it waits for, its number while confirming, and
// the devices this one may pair with.
func TestUrPairLsListsPairingsAndCandidates(t *testing.T) {
	laptopId, deskId, phoneId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	pair := &testUrIslandPair{answer: func(method string, params *sidecar.DaemonStoragePairParams) *sidecar.DaemonStoragePairReply {
		pairings := testUrIslandPairings(laptopId, sidecar.IslandPairingConfirming)
		pairings.Pairings = append(pairings.Pairings,
			&sidecar.IslandPairing{PairingId: deskId, PeerId: deskId, DeviceName: "desk", State: sidecar.IslandPairingPaired, Receiver: true},
			&sidecar.IslandPairing{PairingId: phoneId, PeerId: phoneId, State: sidecar.IslandPairingEnded, UnpairedByPeer: true},
		)
		return &sidecar.DaemonStoragePairReply{Pairings: pairings}
	}}
	daemon := startTestIslandPairDaemon(t, pair)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "pair", "ls"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range append(testUrIslandPairNumberLines(),
		"pairing is open on this device until ",
		"laptop ("+laptopId.String()+")\n    compare the number on both devices\n",
		"desk ("+deskId.String()+")\n    paired; the network's mail receiver\n",
		phoneId.String()+"\n    unpaired by the other device, which is refused here",
		"devices this one may pair with:\n    laptop ("+laptopId.String()+")\n",
	) {
		if !strings.Contains(out, want) {
			t.Errorf("ls misses %q in %q", want, out)
		}
	}
	calls := pair.callsOf(sidecar.DaemonMethodStoragePairings)
	if len(calls) != 1 || calls[0].confirmed || len(pair.callsOf(sidecar.DaemonMethodStoragePair)) != 0 {
		t.Fatalf("ls sent %+v", pair.calls)
	}
}

// FS-148's CLI case: ur pair add asks before it offers, prints the number in twelve groups, asks whether the other
// device shows the same, and sends the person's match confirmed.
func TestUrPairAddComparesTheNumberAndConfirms(t *testing.T) {
	laptopId := sidecar.NewId()
	pair := testUrIslandPairFlow(laptopId)
	daemon := startTestIslandPairDaemon(t, pair)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"y", "yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "add", "laptop"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range append(testUrIslandPairNumberLines(), "pairing number with laptop ("+laptopId.String()+"):\n", "paired with laptop") {
		if !strings.Contains(out, want) {
			t.Errorf("add misses %q in %q", want, out)
		}
	}
	asked := tty.written.String()
	if !strings.Contains(asked, "Pair this device with laptop") || !strings.Contains(asked, "Does the other device show exactly this number?") {
		t.Errorf("the terminal was asked %q", asked)
	}
	calls := pair.callsOf(sidecar.DaemonMethodStoragePair)
	if len(calls) != 2 || !calls[0].confirmed || !calls[1].confirmed {
		t.Fatalf("add sent %d pair calls", len(calls))
	}
	if !strings.Contains(string(calls[0].params), `"peer":"`+laptopId.String()+`"`) || strings.Contains(string(calls[0].params), "confirm") {
		t.Errorf("the offer's params: %s", calls[0].params)
	}
	if !strings.Contains(string(calls[1].params), `"peer":"`+laptopId.String()+`"`) || !strings.Contains(string(calls[1].params), `"confirm":"match"`) {
		t.Errorf("the confirm's params: %s", calls[1].params)
	}
	// the device is named by its id, or a prefix of it, too
	for _, name := range []string{laptopId.String(), laptopId.String()[:8]} {
		cli, _, stderr = newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y", "y"}}, nil }
		if code := cli.main(context.Background(), []string{"ur", "pair", "add", name}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", name, code, stderr.String())
		}
	}
}

// A no to the comparison sends mismatch, which cancels the pairing on both; a no to the first question sends nothing.
func TestUrPairAddMismatchCancelsAndNoSendsNothing(t *testing.T) {
	laptopId := sidecar.NewId()
	pair := testUrIslandPairFlow(laptopId)
	daemon := startTestIslandPairDaemon(t, pair)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "add", "laptop"}); code != urExitOk || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("a no: exit %d %q", code, stdout.String())
	}
	if len(pair.callsOf(sidecar.DaemonMethodStoragePair)) != 0 {
		t.Fatal("a no reached storage.pair")
	}
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	// one terminal across both questions: each question opens it again
	mismatchTty := &testTty{lines: []string{"y", "n"}}
	cli.openTty = func() (urTty, error) { return mismatchTty, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "add", "laptop"}); code == urExitOk || !strings.Contains(stderr.String(), sidecar.StorageRefusalPairMismatch) {
		t.Fatalf("a mismatch: exit %d %q", code, stderr.String())
	}
	calls := pair.callsOf(sidecar.DaemonMethodStoragePair)
	if len(calls) != 2 || !calls[1].confirmed || !strings.Contains(string(calls[1].params), `"confirm":"mismatch"`) {
		t.Fatalf("a mismatch sent %d pair calls", len(calls))
	}
	// no answer to the comparison is no confirmation: neither match nor mismatch is sent
	cli, _, _ = newTestUrCli(daemon.socketPath)
	silentTty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return silentTty, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "add", "laptop"}); code == urExitOk {
		t.Fatal("an unanswered comparison passed")
	}
	if calls := pair.callsOf(sidecar.DaemonMethodStoragePair); len(calls) != 3 || strings.Contains(string(calls[2].params), "confirm") {
		t.Fatalf("an unanswered comparison sent %d pair calls", len(calls))
	}
}

// With no terminal ur pair asks nothing and sends nothing confirmed; a device nothing lists is refused before any
// question.
func TestUrPairNeedsATerminalAndAListedDevice(t *testing.T) {
	laptopId := sidecar.NewId()
	pair := testUrIslandPairFlow(laptopId)
	daemon := startTestIslandPairDaemon(t, pair)
	for _, args := range [][]string{{"add"}, {"add", "laptop"}, {"rm", "laptop"}} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(context.Background(), append([]string{"ur", "pair"}, args...)); code == urExitOk || !strings.Contains(stderr.String(), "terminal") {
			t.Fatalf("%v with no terminal: exit %d %q", args, code, stderr.String())
		}
	}
	if len(pair.callsOf(sidecar.DaemonMethodStoragePair)) != 0 || len(pair.callsOf(sidecar.DaemonMethodStorageUnpair)) != 0 {
		t.Fatalf("a call with no terminal reached the daemon: %+v", pair.calls)
	}
	for _, args := range [][]string{{"add", "tablet"}, {"rm", "tablet"}, {"add", laptopId.String()[:4]}} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"y", "y"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), append([]string{"ur", "pair"}, args...)); code == urExitOk || !strings.Contains(stderr.String(), "ur pair ls") {
			t.Fatalf("%v: exit %d %q", args, code, stderr.String())
		}
		if tty.written.Len() != 0 {
			t.Fatalf("%v asked %q", args, tty.written.String())
		}
	}
	if len(pair.callsOf(sidecar.DaemonMethodStoragePair)) != 0 || len(pair.callsOf(sidecar.DaemonMethodStorageUnpair)) != 0 {
		t.Fatalf("an unlisted device reached the daemon: %+v", pair.calls)
	}
}

// Both persons confirmed and this device has not recorded the pairing: ur says that it waits, not that they are paired,
// and, where it was never recorded, that they are not.
func TestUrPairTellsAPairingThatWaitsFromOneThatStands(t *testing.T) {
	laptopId := sidecar.NewId()
	flow := testUrIslandPairFlow(laptopId)
	listed := func() *sidecar.IslandPairing {
		return &sidecar.IslandPairing{PairingId: laptopId, PeerId: laptopId, DeviceName: "laptop", State: sidecar.IslandPairingConfirming, Confirmed: true, PeerConfirmed: true, FilingPending: true}
	}
	ended, byPeer := false, false
	pair := &testUrIslandPair{answer: func(method string, params *sidecar.DaemonStoragePairParams) *sidecar.DaemonStoragePairReply {
		if method == sidecar.DaemonMethodStoragePair && params.Confirm == sidecar.DaemonStoragePairMatch {
			return &sidecar.DaemonStoragePairReply{Pairing: listed(), Pairings: testUrIslandPairings(laptopId, "")}
		}
		reply := flow.answer(method, params)
		if ended {
			pairing := listed()
			pairing.State, pairing.FilingPending, pairing.NotFiled, pairing.NotFiledByPeer = sidecar.IslandPairingEnded, false, true, byPeer
			reply.Pairings.Pairings = []*sidecar.IslandPairing{pairing}
		}
		return reply
	}}
	daemon := startTestIslandPairDaemon(t, pair)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes", "yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "add", "laptop"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "not paired with laptop") || strings.Contains(stdout.String(), "\npaired with") {
		t.Fatalf("a pairing that waits: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	ended = true
	for who, side := range map[string]bool{"this device could not record the pairing": false, "the other device could not record the pairing": true} {
		byPeer = side
		stdout.Reset()
		if code := cli.main(context.Background(), []string{"ur", "pair", "ls"}); code != urExitOk || !strings.Contains(stdout.String(), who) {
			t.Fatalf("one that was never recorded: exit %d: %q %q", code, stdout.String(), stderr.String())
		}
	}
}

// ur pair add with no device opens pairing after a yes and lists who may be paired with.
func TestUrPairAddWithNoDeviceOpensPairing(t *testing.T) {
	laptopId := sidecar.NewId()
	pair := testUrIslandPairFlow(laptopId)
	daemon := startTestIslandPairDaemon(t, pair)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "add"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if out := stdout.String(); !strings.Contains(out, "devices this one may pair with:\n    laptop ("+laptopId.String()+")\n") || !strings.Contains(out, "ur pair add <device>") {
		t.Errorf("add with no device printed %q", out)
	}
	calls := pair.callsOf(sidecar.DaemonMethodStoragePair)
	if len(calls) != 1 || !calls[0].confirmed || strings.Contains(string(calls[0].params), "peer") || strings.Contains(string(calls[0].params), "confirm") {
		t.Fatalf("add with no device sent %+v", calls)
	}
}

// ur pair rm asks, then sends the confirmed unpairing; a no sends nothing.
func TestUrPairRmUnpairsAfterAYes(t *testing.T) {
	laptopId := sidecar.NewId()
	pair := testUrIslandPairFlow(laptopId)
	daemon := startTestIslandPairDaemon(t, pair)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"no"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "rm", "laptop"}); code != urExitOk || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("a no: exit %d %q", code, stdout.String())
	}
	if len(pair.callsOf(sidecar.DaemonMethodStorageUnpair)) != 0 {
		t.Fatal("a no reached storage.unpair")
	}
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "pair", "rm", "laptop"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	calls := pair.callsOf(sidecar.DaemonMethodStorageUnpair)
	if len(calls) != 1 || !calls[0].confirmed || !strings.Contains(string(calls[0].params), `"peer":"`+laptopId.String()+`"`) ||
		!strings.Contains(stdout.String(), "unpaired from laptop") {
		t.Fatalf("rm sent %+v and printed %q", calls, stdout.String())
	}
}

// A refusal comes back as its code and message, from the plain method and the confirmed ones alike.
func TestUrPairShowsRefusals(t *testing.T) {
	laptopId := sidecar.NewId()
	refuse := false
	flow := testUrIslandPairFlow(laptopId)
	pair := &testUrIslandPair{}
	pair.answer = func(method string, params *sidecar.DaemonStoragePairParams) *sidecar.DaemonStoragePairReply {
		if method != sidecar.DaemonMethodStoragePairings || refuse {
			return &sidecar.DaemonStoragePairReply{Refusal: &sidecar.DaemonStorageRefusal{
				Code: sidecar.StorageRefusalRefused, Message: "island pairing is refused here: pairing is between two Community islands",
			}}
		}
		return flow.answer(method, params)
	}
	daemon := startTestIslandPairDaemon(t, pair)
	for _, args := range [][]string{{"add"}, {"add", "laptop"}, {"rm", "laptop"}} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y", "y"}}, nil }
		if code := cli.main(context.Background(), append([]string{"ur", "pair"}, args...)); code == urExitOk ||
			!strings.Contains(stderr.String(), "STORAGE_REFUSED") || !strings.Contains(stderr.String(), "Community islands") {
			t.Fatalf("%v: exit %d %q", args, code, stderr.String())
		}
	}
	refuse = true
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "pair", "ls"}); code == urExitOk || !strings.Contains(stderr.String(), "STORAGE_REFUSED") {
		t.Fatalf("ls on Pro: exit %d %q", code, stderr.String())
	}
}

// The daemon's composition carries the island pairing methods beside the app pairing's, and the setup of a paired
// receiver as the mail store with them: the acts are Confirm methods and the reads plain.
func TestUrPairMethodsAreRegistered(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil)
	if len(urIslandPairMethods(&urDaemonNetwork{})) != 0 || len(urIslandPairMethods(&testUrDaemonTarget{})) != 0 {
		t.Error("a target with no daemon registered island pairing")
	}
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urIslandPairMethods(&urDaemonNetwork{daemon: daemon.daemon}) {
		methods[method.Name] = method
	}
	for name, confirm := range map[string]bool{
		sidecar.DaemonMethodStoragePairings:     false,
		sidecar.DaemonMethodStoragePair:         true,
		sidecar.DaemonMethodStoragePairBegin:    true,
		sidecar.DaemonMethodStoragePairFinish:   true,
		sidecar.DaemonMethodStorageUnpair:       true,
		sidecar.DaemonMethodStorageUnpairBegin:  true,
		sidecar.DaemonMethodStorageUnpairFinish: true,

		sidecar.DaemonMethodMailStoreAllowed:         false,
		sidecar.DaemonMethodMailStoreReceiver:        false,
		sidecar.DaemonMethodMailStoreDesignateBegin:  true,
		sidecar.DaemonMethodMailStoreDesignateFinish: true,
	} {
		method := methods[name]
		if method == nil || method.Confirm != confirm || !method.Network {
			t.Errorf("%s: %+v", name, method)
		}
	}
	if len(methods) != 11 {
		t.Errorf("%d island pairing methods", len(methods))
	}
	// the native host's allow-list carries the plain list (§5.8) and none of the acts
	for name, confirm := range map[string]bool{
		sidecar.DaemonMethodStoragePairings: false, sidecar.DaemonMethodStoragePair: true, sidecar.DaemonMethodStoragePairBegin: true,
		sidecar.DaemonMethodStoragePairFinish: true, sidecar.DaemonMethodStorageUnpair: true,
		sidecar.DaemonMethodStorageUnpairBegin: true, sidecar.DaemonMethodStorageUnpairFinish: true,
	} {
		if relayed := slices.Contains(nativeHostRelayedMethods, name); relayed == confirm {
			t.Errorf("the native host relays %s: %t", name, relayed)
		}
	}
	// the mail store is set up in the person's own app alone, so a browser's page reaches none of it
	for _, name := range nativeHostRelayedMethods {
		if strings.HasPrefix(name, "mail.store.") {
			t.Errorf("the native host relays %s", name)
		}
	}
}
