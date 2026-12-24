package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon answering the join and admission methods as a test scripts them, keeping each confirmed call.
type testUrStorageJoin struct {
	stateLock sync.Mutex
	reply     urStorageJoinReply
	// runs under the lock at each status after the first refresh
	next      func(reply *urStorageJoinReply)
	joins     []urStorageJoinParams
	refreshes int
	preview   sidecar.DeviceAdmissionPreview
	approvals []urDeviceAdmission
	// how the admission a yes signs ends
	admitted error
}

func (self *testUrStorageJoin) start(t *testing.T) *urCli {
	t.Helper()
	copyReply := func() *urStorageJoinReply {
		reply := self.reply
		reply.Candidates = []*urStorageJoinCandidate{}
		for _, candidate := range self.reply.Candidates {
			copied := *candidate
			reply.Candidates = append(reply.Candidates, &copied)
		}
		return &reply
	}
	methods := []*sidecar.DaemonMethod{
		{Name: urMethodStorageJoinStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urStorageJoinParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if params.Refresh {
				self.refreshes += 1
			}
			if !params.Refresh && self.next != nil {
				self.next(&self.reply)
			}
			return copyReply(), nil
		}},
		{Name: urMethodStorageJoin, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urStorageJoinParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.joins = append(self.joins, *params)
			return copyReply(), nil
		}},
		{Name: urMethodDevicePreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &self.preview, nil
		}},
		{Name: urMethodDeviceConfirm, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			args := urDeviceAdmission{}
			if err := decodeUrParams(call, &args); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.approvals = append(self.approvals, args)
			return newUrAdmissionConfirmReply(self.admitted)
		}},
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.settings.StorageExportPollInterval = 0
	return cli
}

// Runs argv with answer on the terminal, "" for no terminal, and gives its exit, screen and output.
func runTestUrStorageJoin(t *testing.T, cli *urCli, answer string, argv ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	cli.stdout, cli.stderr = &stdout, &stderr
	tty := &testTty{lines: []string{answer}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	exit := cli.main(t.Context(), append([]string{"ur"}, argv...))
	return exit, tty.written.String(), stdout.String() + stderr.String()
}

// A new device sees its own id and the number, and its yes sends exactly the store and number shown; ur then waits
// until the store's device has admitted it. Its no declines that store and waits for nothing.
func TestUrStorageJoinComparesThenWaitsForTheAdmission(t *testing.T) {
	number := strings.Repeat("123456", 10)
	for _, answer := range []string{"yes", "n"} {
		holder := sidecar.NewId()
		join := &testUrStorageJoin{reply: urStorageJoinReply{SidecarId: sidecar.NewId(), Stage: "idle"}}
		join.next = func(reply *urStorageJoinReply) {
			switch {
			case len(reply.Candidates) == 0:
				reply.Lists += 1
				reply.Candidates = []*urStorageJoinCandidate{{Holder: holder, SafetyNumber: number}}
			case len(join.joins) != 0 && !reply.Candidates[0].Confirmed:
				reply.Candidates[0].Confirmed = true
			case len(join.joins) != 0:
				reply.Joined = &holder
			}
		}
		exit, screen, output := runTestUrStorageJoin(t, join.start(t), answer, "storage", "join")
		if exit != urExitOk {
			t.Fatalf("%s: exit %d: %s", answer, exit, output)
		}
		if !strings.Contains(screen, sidecar.FormatSafetyNumber(number)) || !strings.Contains(screen, "ur approve device "+join.reply.SidecarId.String()) || !strings.Contains(screen, holder.String()) {
			t.Fatalf("the comparison's screen: %q", screen)
		}
		if len(join.joins) != 1 || join.joins[0].Holder == nil || *join.joins[0].Holder != holder {
			t.Fatalf("%s: calls %+v", answer, join.joins)
		}
		if answer == "yes" {
			if join.joins[0].Number != number || join.joins[0].Decline || !strings.Contains(output, "uses the network's store on "+holder.String()) {
				t.Fatalf("yes: %+v %q", join.joins[0], output)
			}
		} else if !join.joins[0].Decline || join.joins[0].Number != "" || !strings.Contains(output, "declined") {
			t.Fatalf("no: %+v %q", join.joins[0], output)
		}
	}
}

// The network's hosted storage is joined the same way, named as that, and the device is told what it kept itself waits.
func TestUrStorageJoinNamesTheHostedStorage(t *testing.T) {
	founder := sidecar.NewId()
	join := &testUrStorageJoin{reply: urStorageJoinReply{SidecarId: sidecar.NewId(), Candidates: []*urStorageJoinCandidate{
		{Holder: founder, SafetyNumber: strings.Repeat("1", 60), Hosted: true}}}}
	join.next = func(reply *urStorageJoinReply) {
		if len(join.joins) != 0 {
			reply.Joined, reply.Hosted = &founder, true
		}
	}
	exit, screen, output := runTestUrStorageJoin(t, join.start(t), "yes", "storage", "join")
	if exit != urExitOk || !strings.Contains(screen, "the network's hosted storage, which device "+founder.String()) ||
		!strings.Contains(output, "uses the network's hosted storage") || !strings.Contains(output, "ur storage migrate") {
		t.Fatalf("exit %d: %q %q", exit, screen, output)
	}
}

// A device paired with the store's device is asked nothing and sends no word: its admission alone completes the join.
func TestUrStorageJoinPairedDeviceComparesNothing(t *testing.T) {
	holder := sidecar.NewId()
	join := &testUrStorageJoin{reply: urStorageJoinReply{SidecarId: sidecar.NewId(), Candidates: []*urStorageJoinCandidate{
		{Holder: holder, SafetyNumber: strings.Repeat("1", 60), Confirmed: true, Paired: true}}}}
	polls := 0
	join.next = func(reply *urStorageJoinReply) {
		if polls += 1; polls == 2 {
			reply.Joined = &holder
		}
	}
	exit, screen, output := runTestUrStorageJoin(t, join.start(t), "", "storage", "join")
	if exit != urExitOk || screen != "" || len(join.joins) != 0 || !strings.Contains(output, "ur approve device "+join.reply.SidecarId.String()) {
		t.Fatalf("exit %d screen %q output %q calls %+v", exit, screen, output, join.joins)
	}
}

// Two stores are never chosen between for the person, a named one is; and a list that found none says so.
func TestUrStorageJoinNamesTheStoreItMeans(t *testing.T) {
	first, second := sidecar.NewId(), sidecar.NewId()
	candidates := func() []*urStorageJoinCandidate {
		return []*urStorageJoinCandidate{{Holder: first, SafetyNumber: strings.Repeat("1", 60)}, {Holder: second, SafetyNumber: strings.Repeat("2", 60)}}
	}
	join := &testUrStorageJoin{reply: urStorageJoinReply{SidecarId: sidecar.NewId(), Candidates: candidates()}}
	exit, screen, output := runTestUrStorageJoin(t, join.start(t), "yes", "storage", "join")
	if exit != urExitFailed || screen != "" || len(join.joins) != 0 || !strings.Contains(output, first.String()) || !strings.Contains(output, second.String()) {
		t.Fatalf("two stores: exit %d screen %q output %q", exit, screen, output)
	}
	join = &testUrStorageJoin{reply: urStorageJoinReply{SidecarId: sidecar.NewId(), Candidates: candidates()}}
	exit, screen, output = runTestUrStorageJoin(t, join.start(t), "n", "storage", "join", second.String())
	if exit != urExitOk || !strings.Contains(screen, sidecar.FormatSafetyNumber(strings.Repeat("2", 60))) || len(join.joins) != 1 || *join.joins[0].Holder != second {
		t.Fatalf("a named store: exit %d screen %q output %q calls %+v", exit, screen, output, join.joins)
	}
	join = &testUrStorageJoin{next: func(reply *urStorageJoinReply) { reply.Lists += 1 }}
	if exit, _, output := runTestUrStorageJoin(t, join.start(t), "yes", "storage", "join"); exit != urExitFailed || !strings.Contains(output, "no store to join") {
		t.Fatalf("no store: exit %d %q", exit, output)
	}
}

// A store made on another device a moment ago is not in the first lists: ur storage join asks for another each time, and
// says there is none only after its last.
func TestUrStorageJoinListsAgainForAStoreJustMade(t *testing.T) {
	holder := sidecar.NewId()
	for _, listedAt := range []uint64{3, 0} {
		join := &testUrStorageJoin{reply: urStorageJoinReply{SidecarId: sidecar.NewId()}}
		join.next = func(reply *urStorageJoinReply) {
			if reply.Lists < uint64(join.refreshes) {
				reply.Lists += 1
			}
			// listed before its device answers a read
			if reply.Lists == 2 {
				reply.Candidates = []*urStorageJoinCandidate{{Holder: holder, Refused: "the holder could not be dialed"}}
			}
			if listedAt != 0 && listedAt <= reply.Lists {
				reply.Candidates = []*urStorageJoinCandidate{{Holder: holder, SafetyNumber: strings.Repeat("1", 60)}}
			}
		}
		cli := join.start(t)
		cli.settings.StorageJoinListCount = 4
		exit, screen, output := runTestUrStorageJoin(t, cli, "n", "storage", "join")
		if listedAt != 0 {
			if exit != urExitOk || !strings.Contains(screen, holder.String()) || join.refreshes != 3 {
				t.Fatalf("a store listed third: exit %d after %d refreshes, screen %q output %q", exit, join.refreshes, screen, output)
			}
			continue
		}
		if exit != urExitFailed || !strings.Contains(output, "no store to join") || join.refreshes != 4 {
			t.Fatalf("no store: exit %d after %d refreshes, output %q", exit, join.refreshes, output)
		}
	}
}

// A store that is listed and that this device has no connection to read is no reason to list again: ur storage join says
// that only HTTPS gets through, after its first list.
func TestUrStorageJoinSaysThatOnlyHttpsGetsThrough(t *testing.T) {
	join := &testUrStorageJoin{reply: urStorageJoinReply{SidecarId: sidecar.NewId()}}
	join.next = func(reply *urStorageJoinReply) {
		reply.Lists = uint64(join.refreshes)
		reply.Candidates = []*urStorageJoinCandidate{{Holder: sidecar.NewId(), Refused: sidecar.ErrSocketOffline.Error(), Offline: true}}
	}
	cli := join.start(t)
	cli.settings.StorageJoinListCount = 4
	exit, screen, output := runTestUrStorageJoin(t, cli, "", "storage", "join")
	if exit != urExitFailed || screen != "" || !strings.Contains(output, sidecar.ErrSocketOffline.Error()) || !strings.Contains(output, "`ur status`") ||
		strings.Contains(output, "no store to join") || join.refreshes != 1 || len(join.joins) != 0 {
		t.Fatalf("exit %d after %d refreshes and %d joins, screen %q output %q", exit, join.refreshes, len(join.joins), screen, output)
	}
}

// The store's device admits exactly the device and number it showed, and only after a yes on the terminal.
func TestUrApproveDeviceSignsOnlyAfterTerminalYes(t *testing.T) {
	number, target := strings.Repeat("654321", 10), sidecar.NewId()
	join := &testUrStorageJoin{preview: sidecar.DeviceAdmissionPreview{SafetyNumber: number, NetworkId: sidecar.NewId(), MemberId: sidecar.NewId()}}
	cli := join.start(t)
	for _, answer := range []string{"n", "yes"} {
		exit, screen, output := runTestUrStorageJoin(t, cli, answer, "approve", "device", target.String(), "--network=example")
		if exit != urExitOk || !strings.Contains(screen, sidecar.FormatSafetyNumber(number)) || !strings.Contains(screen, target.String()) {
			t.Fatalf("%s: exit %d screen %q output %q", answer, exit, screen, output)
		}
		if answer == "n" && len(join.approvals) != 0 {
			t.Fatal("a no admitted the device")
		}
	}
	if len(join.approvals) != 1 || join.approvals[0].Target != target || join.approvals[0].Network != "example" || join.approvals[0].DeviceAdmissionPreview != join.preview {
		t.Fatalf("approvals: %+v", join.approvals)
	}

	// api's answer to a signed admission was lost: it goes again, so it is neither a failure nor an approval yet
	for _, row := range []struct {
		err    error
		exit   int
		said   string
		unsaid string
	}{
		{err: fmt.Errorf("%w: %w", sidecar.ErrSidecarActPending, errors.New("502")), exit: urExitOk, said: "signed: the network's answer was lost", unsaid: "approved"},
		{exit: urExitOk, said: "Device " + target.String() + " approved.", unsaid: "signed:"},
		{err: errors.New("the device's request ended"), exit: urExitFailed, said: "the device's request ended", unsaid: "approved"},
	} {
		func() {
			join.stateLock.Lock()
			defer join.stateLock.Unlock()
			join.admitted = row.err
		}()
		exit, _, output := runTestUrStorageJoin(t, cli, "yes", "approve", "device", target.String(), "--network=example")
		if exit != row.exit || !strings.Contains(output, row.said) || strings.Contains(output, row.unsaid) {
			t.Errorf("%v: exit %d output %q", row.err, exit, output)
		}
	}
}

// The composed daemon serves the four methods, each signing one behind a confirmation.
func TestUrStorageJoinMethodsAreRegistered(t *testing.T) {
	confirms := map[string]bool{}
	for _, extension := range urDaemonMethodExtensions {
		for _, method := range extension(&urDaemonNetwork{}) {
			confirms[method.Name] = method.Confirm
		}
	}
	for name, confirm := range map[string]bool{urMethodStorageJoinStatus: false, urMethodStorageJoin: true, urMethodDevicePreview: false, urMethodDeviceConfirm: true} {
		if got, ok := confirms[name]; !ok || got != confirm {
			t.Errorf("%s: registered %t, confirm %t", name, ok, got)
		}
	}
	if !strings.Contains(urCommands["storage"].usage, "ur storage join") || !strings.Contains(urCommands["approve"].usage, "ur approve device") {
		t.Error("a command is missing from its usage text")
	}
}
