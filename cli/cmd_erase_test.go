package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A daemon's target with one network, recording each erase.
type testUrEraseTarget struct {
	*testUrDaemonTarget
	// why the network is not erased: what hearing the server gave
	heard error
	// the sign-in each call gave for that question
	byJwts []string
	// the network and the deleted network of each erase
	erased [][2]sidecar.Id
	// the network of each erase of what a login that was cut off left
	leftovers []sidecar.Id
	// what a count of its sessions answers
	work    *sidecar.SidecarUnsavedWork
	workErr error
}

func (self *testUrEraseTarget) erase(ctx context.Context, networkId sidecar.Id, deletedNetworkId sidecar.Id, byJwt string, peerPid int) error {
	if self.byJwts = append(self.byJwts, byJwt); self.heard != nil {
		return self.heard
	}
	self.erased = append(self.erased, [2]sidecar.Id{networkId, deletedNetworkId})
	return nil
}

func (self *testUrEraseTarget) eraseUnenrolled(ctx context.Context, deletedNetworkId sidecar.Id, byJwt string, peerPid int) error {
	self.byJwts = append(self.byJwts, byJwt)
	self.leftovers = append(self.leftovers, deletedNetworkId)
	return nil
}

func (self *testUrEraseTarget) unsavedWork(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarUnsavedWork, error) {
	return self.work, self.workErr
}

// What isn't saved goes too, and the person reads it before they answer. A count that couldn't be made is never silence.
func TestEraseSaysWhatIsntSavedFirst(t *testing.T) {
	target := &testUrEraseTarget{testUrDaemonTarget: &testUrDaemonTarget{}}
	daemon := startTestControlDaemon(t, target, nil)
	networkId := sidecar.NewId()
	if err := daemon.daemon.AddSidecar(networkId, newTestUrHosted(t)(networkId)); err != nil {
		t.Fatal(err)
	}
	const unsaved, unread = "work that isn't saved anywhere else. It goes too.", "couldn't be checked for unsaved work. If"
	for _, vector := range []struct {
		work *sidecar.SidecarUnsavedWork
		err  error
		says []string
	}{
		{&sidecar.SidecarUnsavedWork{}, nil, nil},
		{&sidecar.SidecarUnsavedWork{SessionCount: 1}, nil, []string{"1 session here has " + unsaved}},
		{&sidecar.SidecarUnsavedWork{SessionCount: 3}, nil, []string{"3 sessions here have " + unsaved}},
		{&sidecar.SidecarUnsavedWork{UnreadCount: 1}, nil, []string{"1 session here " + unread}},
		{&sidecar.SidecarUnsavedWork{SessionCount: 2, UnreadCount: 4}, nil, []string{"2 sessions here have " + unsaved, "4 sessions here " + unread}},
		{&sidecar.SidecarUnsavedWork{ChangeCount: 1}, nil, []string{"1 change made here isn't in your storage yet. It goes too."}},
		{&sidecar.SidecarUnsavedWork{SessionCount: 1, ChangeCount: 4}, nil, []string{"1 session here has " + unsaved, "4 changes made here aren't in your storage yet. They go too."}},
		{&sidecar.SidecarUnsavedWork{ChangesUnread: true}, nil, []string{"still wait to be saved couldn't be read. If any do, they go too."}},
		{nil, errors.New("not read"), []string{"sessions here " + unread, "changes made here that aren't in your storage yet"}},
	} {
		target.work, target.workErr = vector.work, vector.err
		cli, stdout, _ := newTestUrCli(daemon.socketPath)
		before := ""
		cli.openTty = func() (urTty, error) {
			before = stdout.String()
			return &testTty{lines: []string{"n"}}, nil
		}
		if code := cli.main(t.Context(), []string{"ur", "erase"}); code != urExitOk || len(target.erased) != 0 {
			t.Fatalf("%+v: exit %d, erased %v", vector.work, code, target.erased)
		}
		if (before == "") != (len(vector.says) == 0) {
			t.Errorf("%+v, %v: %q", vector.work, vector.err, before)
		}
		for _, words := range vector.says {
			if !strings.Contains(before, words) {
				t.Errorf("%+v, %v says %q before the question, without %q", vector.work, vector.err, before, words)
			}
		}
	}
}

// ur erase asks on the terminal first, and nothing is erased where the server didn't say that the account is gone. An app
// that deleted the account names the network the server's answer named and gives its sign-in, and both go on to the core's
// own check.
func TestEraseNeedsAPersonAndADeletedAccount(t *testing.T) {
	target := &testUrEraseTarget{testUrDaemonTarget: &testUrDaemonTarget{}, work: &sidecar.SidecarUnsavedWork{}}
	daemon := startTestControlDaemon(t, target, nil)
	networkId := sidecar.NewId()
	if err := daemon.daemon.AddSidecar(networkId, newTestUrHosted(t)(networkId)); err != nil {
		t.Fatal(err)
	}
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	erase := func(answer string) int {
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
		return cli.main(t.Context(), []string{"ur", "erase"})
	}
	if code := erase("n"); code != urExitOk || len(target.erased) != 0 || len(target.byJwts) != 0 {
		t.Fatalf("a no erased: exit %d, %v", code, target.erased)
	}
	for _, heard := range []error{sidecar.ErrSidecarAccountStands, sidecar.ErrSidecarDeletionUnheard, sidecar.ErrSidecarDeletionNoSignIn} {
		target.heard = heard
		if code := erase("yes"); code != urExitFailed || len(target.erased) != 0 {
			t.Fatalf("erased after %q: exit %d, %v", heard, code, target.erased)
		}
		if said := stderr.String(); !strings.Contains(said, heard.Error()) {
			t.Errorf("the person reads %q, without %q", said, heard)
		}
	}
	target.heard, target.byJwts = nil, nil
	if code := erase("yes"); code != urExitOk || len(target.erased) != 1 || target.erased[0] != [2]sidecar.Id{networkId, networkId} {
		t.Fatalf("a yes: exit %d, %v", code, target.erased)
	}

	// as the app that deleted the account calls it
	deletedId := sidecar.NewId()
	const byJwt = "synthetic-sign-in-canary"
	if err := cli.callDaemon(t.Context(), urMethodErase, &urEraseParams{DeletedNetworkId: &deletedId, ByJwt: byJwt}, false, nil); err == nil || len(target.erased) != 1 {
		t.Fatalf("an unconfirmed call erased: %v, %v", err, target.erased)
	}
	for heard, reason := range map[error]string{
		sidecar.ErrSidecarAccountStands: "account_stands", sidecar.ErrSidecarDeletionUnheard: "deletion_unheard", sidecar.ErrSidecarDeletionNoSignIn: "deletion_no_sign_in",
	} {
		// an app tells them apart by their fixed ids
		target.heard = heard
		err := cli.callDaemon(t.Context(), urMethodErase, &urEraseParams{DeletedNetworkId: &deletedId, ByJwt: byJwt}, true, nil)
		if refusal := (*sidecar.DaemonRpcError)(nil); !errors.As(err, &refusal) || refusal.Data == nil || refusal.Data.Reason != reason || !errors.Is(err, heard) {
			t.Errorf("the app reads %v, want %s", err, reason)
		}
	}
	target.heard, target.byJwts = nil, target.byJwts[:1]
	if err := cli.callDaemon(t.Context(), urMethodErase, &urEraseParams{DeletedNetworkId: &deletedId, ByJwt: byJwt}, true, nil); err != nil {
		t.Fatal(err)
	}
	if len(target.erased) != 2 || target.erased[1] != [2]sidecar.Id{networkId, deletedId} {
		t.Fatalf("the app's call: %v", target.erased)
	}
	for _, confirmed := range []bool{false, true} {
		err := cli.callDaemon(t.Context(), urMethodEraseUnenrolled, &urEraseUnenrolledParams{DeletedNetworkId: deletedId, ByJwt: byJwt}, confirmed, nil)
		if (err == nil) != confirmed || (len(target.leftovers) != 0) != confirmed {
			t.Fatalf("a cut-off login's leftovers, confirmed %t: %v, %v", confirmed, err, target.leftovers)
		}
	}
	if len(target.erased) != 2 || target.leftovers[0] != deletedId {
		t.Fatalf("the leftovers' call: %v, %v", target.erased, target.leftovers)
	}
	if !slices.Equal(target.byJwts, []string{"", byJwt, byJwt}) {
		t.Fatalf("the sign-ins that went on to the check: %q", target.byJwts)
	}
}

// A running daemon's network: another id changes nothing, least of all the one of another network of this computer; its
// own ends it, and a Sidecar waits for the next login.
func TestEraseEndsTheDaemonsNetwork(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	world.invite()
	network := world.start()
	if enrolled, err := world.boot(network, cloudBootGcp); err != nil || !enrolled {
		t.Fatalf("no enrollment: %v", err)
	}
	networkId := world.net.DefaultNetworkId()
	running := network.hosted()[0].Sidecar
	if err := network.erase(world.ctx, networkId, sidecar.NewId(), "", os.Getpid()); !errors.Is(err, sidecar.ErrSidecarEraseOtherNetwork) {
		t.Fatalf("an erase for another network: %v", err)
	}
	other := sidecar.SidecarNetworkRecord{NetworkId: sidecar.NewId(), ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), ConnectInstanceId: sidecar.NewId()}
	if err := network.instance.RecordNetwork(other); err != nil {
		t.Fatal(err)
	}
	// a mark and the record's end are one write, so a network whose record stands has none
	unmarked := func() {
		t.Helper()
		if len(network.hosted()) != 1 || len(network.instance.Networks()) != 2 {
			t.Fatalf("a refused erase left %d networks running and the records %v", len(network.hosted()), network.instance.Networks())
		}
	}
	unmarked()
	call := func(method string, networkId sidecar.Id, params any) error {
		t.Helper()
		methods := append(urEraseMethods(network), urStorageKeptMethods(network)...)
		index := slices.IndexFunc(methods, func(candidate *sidecar.DaemonMethod) bool { return candidate.Name == method })
		encoded, err := json.Marshal(params)
		if index < 0 || err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		_, err = methods[index].Handler(world.ctx, &sidecar.DaemonCall{
			Hello: &sidecar.DaemonHello{PeerPid: int64(os.Getpid())}, NetworkId: networkId, Params: encoded, Confirmed: true,
		})
		return err
	}
	if err := call(urMethodErase, networkId, &urEraseParams{DeletedNetworkId: &other.NetworkId}); !errors.Is(err, sidecar.ErrSidecarEraseOtherNetwork) {
		t.Fatalf("an erase for the computer's other network: %v", err)
	}
	unmarked()
	for _, enrolled := range []sidecar.Id{networkId, other.NetworkId} {
		if err := call(urMethodEraseUnenrolled, sidecar.Id{}, &urEraseUnenrolledParams{DeletedNetworkId: enrolled}); !errors.Is(err, sidecar.ErrSidecarEraseOtherNetwork) {
			t.Fatalf("a network of this computer erased as a cut-off login: %v", err)
		}
	}
	unmarked()
	// the Sidecar that waits for a login has no runs: the hosted networks' decide who asks
	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil || process == nil || !process.Identity.Known() {
		t.Fatalf("this process can't be read: %v", err)
	}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	run := &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "fixture", ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis}
	if err := runs.Create(world.ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := call(urMethodEraseUnenrolled, sidecar.Id{}, &urEraseUnenrolledParams{DeletedNetworkId: sidecar.NewId()}); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("a call from under an agent: %v", err)
	}
	keptDelete := func() error {
		return call(urMethodStorageKeptDelete, sidecar.Id{}, &urStorageKeptDeleteParams{NetworkId: sidecar.NewId()})
	}
	if err := keptDelete(); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("an agent deletes kept storage: %v", err)
	}
	if err := runs.SetProcess(world.ctx, run.RunId, sidecar.ProcessIdentity{}); err != nil {
		t.Fatal(err)
	}
	if err := call(urMethodEraseUnenrolled, sidecar.Id{}, &urEraseUnenrolledParams{DeletedNetworkId: sidecar.NewId()}); err != nil {
		t.Fatalf("a network with nothing here: %v", err)
	}
	if err := keptDelete(); !errors.Is(err, sidecar.ErrSidecarNoKeptStorage) {
		t.Fatalf("a person deletes storage that isn't kept here: %v", err)
	}
	unmarked()
	if err := running.EraseDeletedNetwork(world.ctx, networkId, sidecar.SidecarActMcp, false); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("an agent's erase: %v", err)
	}
	// the app's word, and a sign-in that the server never made, erase nothing of an account that stands
	for _, byJwt := range []string{"", testUrNetworkJwt(networkId)} {
		if err := call(urMethodErase, networkId, &urEraseParams{DeletedNetworkId: &networkId, ByJwt: byJwt}); !errors.Is(err, sidecar.ErrSidecarAccountStands) {
			t.Fatalf("an account that stands: %v", err)
		}
		unmarked()
	}
	world.api.DeleteNetwork(networkId)
	if err := call(urMethodErase, networkId, &urEraseParams{DeletedNetworkId: &networkId}); err != nil {
		t.Fatal(err)
	}
	if records := network.instance.Networks(); len(network.hosted()) != 0 || len(records) != 1 || records[0].NetworkId != other.NetworkId {
		t.Fatalf("hosts %d, records %v", len(network.hosted()), network.instance.Networks())
	}
	if further, err := network.furtherSidecar(); err != nil || further == nil || further.NetworkId() != nil {
		t.Fatalf("no unenrolled Sidecar waits for the next login: %v", err)
	}
}

// A call whose network takes longer to end than the call waits says that the erase is pending, and the erase goes on: the
// network's data is gone without another start of the daemon.
func TestAnEraseGoesOnPastItsCall(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	world.invite()
	network := world.start()
	if enrolled, err := world.boot(network, cloudBootGcp); err != nil || !enrolled {
		t.Fatalf("no enrollment: %v", err)
	}
	networkId := world.net.DefaultNetworkId()
	callCtx, endCall := context.WithCancel(world.ctx)
	defer endCall()
	release := make(chan struct{})
	network.stop = func(*sidecar.Sidecar) {
		endCall()
		<-release
	}
	world.api.DeleteNetwork(networkId)
	err := network.erase(callCtx, networkId, networkId, "", os.Getpid())
	if !errors.Is(err, sidecar.ErrSidecarErasePending) || len(network.hosted()) != 0 {
		t.Fatalf("a call that ended before the network did: %v, hosts %d", err, len(network.hosted()))
	}
	// no record is taken while the mark for erasing stands
	record := sidecar.SidecarNetworkRecord{NetworkId: networkId, ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), ConnectInstanceId: sidecar.NewId()}
	if err := network.instance.RecordNetwork(record); !errors.Is(err, sidecar.ErrSidecarErasePending) {
		t.Fatalf("the erase ended before the network did: %v", err)
	}
	close(release)
	for {
		err := network.instance.RecordNetwork(record)
		if err == nil {
			return
		}
		if !errors.Is(err, sidecar.ErrSidecarErasePending) {
			t.Fatal(err)
		}
		select {
		case <-world.ctx.Done():
			t.Fatal("the erase ended with its call")
		default:
			runtime.Gosched()
		}
	}
}

// A sign-in to networkId that no server signed.
func testUrNetworkJwt(networkId sidecar.Id) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + encode([]byte(`{"network_id":"`+networkId.String()+`"}`)) + "." + encode([]byte("synthetic"))
}
