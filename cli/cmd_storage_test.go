// ur storage against an in-process daemon whose storage methods a test scripts (D-CORE-22; FS-128's, FS-131's and
// FS-141's CLI cases): status prints where the data lives, an island naming this device as holder; cap asks y/N on the
// terminal and sends a confirmed call only after a yes, never without a terminal; cache goes at once; the native host
// relays storage's plain methods and refuses storage.cap before the daemon. export, import and migrate are tested in
// cmd_storage_migrate_test.go, and the root's handlers in daemon_storage_test.go.

package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// One storage call the daemon took.
type testUrStorageCall struct {
	method    string
	confirmed bool
	params    json.RawMessage
}

// The storage methods, scripted: each answers reply and records its call.
type testUrStorage struct {
	stateLock sync.Mutex
	calls     []*testUrStorageCall
	reply     *sidecar.DaemonStorageReply
}

func (self *testUrStorage) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrStorageCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)})
			return self.reply, nil
		}}
	}
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodStorageStatus, false),
		method(sidecar.DaemonMethodStorageCache, false),
		method(sidecar.DaemonMethodStorageCap, true),
	}
}

func (self *testUrStorage) callsOf(method string) []*testUrStorageCall {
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

func startTestStorageDaemon(t *testing.T, storage *testUrStorage) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range storage.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// An island this device holds, as FS-128 has every device read.
func testUrStorageIsland() *sidecar.DaemonStorageReply {
	holderId := sidecar.NewId()
	return &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{
		Mode: "island", Holder: "desk", HolderId: &holderId, HolderThis: true, HolderReachable: true,
		StoreBytes: 3 << 20, DiskBytes: 100 << 30, FreeBytes: 40 << 30,
	}}
}

// ur storage left names the storage in use as what it is, hosted or at home: ur storage status sends a person on hosted
// storage here too, whose device holds no store of its own that could refuse what is left.
func TestUrStorageLeftSpeaksOfTheStorageInUse(t *testing.T) {
	reply := &sidecar.DaemonStorageLeftReply{Items: []*sidecar.DaemonStorageLeftItem{{Kind: "message", Count: 1, MadeMs: 1767225600000}}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodStorageLeft,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) { return reply, nil }}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "left"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	want := "2026-01-01 00:00  message\n" +
		"this device made these for storage it used before, and the storage it uses now does not hold them. They go there should this device use that storage again; ur storage left <folder> writes them out.\n"
	if stdout.String() != want {
		t.Errorf("got %q, want %q", stdout.String(), want)
	}
}

// ST3 (§48.11): a hosted store on credits says what it holds, what is set aside for it and why, and what an unfunded
// reserve stops, under the status lines; a store with no reserve yet says nothing more.
// While the network is suspended it names the day its files are deleted and the way out, to a person who may take it.
func TestUrStorageStatusReadsTheHostedReserve(t *testing.T) {
	const why = "Deleted data is kept up to 30 days before it's gone, so its storage is set aside ahead. It comes back as stored data goes.\n"
	now := time.Date(2027, time.January, 16, 8, 30, 0, 0, time.UTC)
	original := urComputeNow
	urComputeNow = func() time.Time { return now }
	t.Cleanup(func() { urComputeNow = original })
	deadline := now.Add(7 * 24 * time.Hour)
	for _, test := range []struct {
		reserve *sidecar.ComputeStorageReserve
		balance sidecar.ComputeBalance
		want    string
	}{
		{balance: sidecar.ComputeBalance{State: sidecar.ComputeAccountStateSuspended, MayBuy: true, SalesOpen: true, StorageDeleteTime: &deadline},
			want: "mode:       hosted\nHosted files are read-only and due for deletion on 2027-01-23T08:30:00Z.\n" +
				"Add credits or move your files to local islands with ur storage migrate.\n"},
		{balance: sidecar.ComputeBalance{State: sidecar.ComputeAccountStateSuspended, MayBuy: true, StorageDeleteTime: &deadline},
			reserve: &sidecar.ComputeStorageReserve{AmountNanoUsd: 5_917_808_220, HeldBytes: 120_000_000_000, TargetNanoUsd: 5_917_808_220, Funded: true},
			want: why + "Hosted files are read-only and due for deletion on 2027-01-23T08:30:00Z.\n" +
				"Move your files to local islands with ur storage migrate.\n"},
		{balance: sidecar.ComputeBalance{State: sidecar.ComputeAccountStateSuspended, StorageDeleteTime: &deadline}, want: "mode:       hosted\n"},
		{balance: sidecar.ComputeBalance{State: sidecar.ComputeAccountStateActive, MayBuy: true, StorageDeleteTime: &deadline}, want: "mode:       hosted\n"},
		{reserve: nil, want: "mode:       hosted\n"},
		{reserve: &sidecar.ComputeStorageReserve{AmountNanoUsd: 5_917_808_220, HeldBytes: 120_000_000_000, TargetNanoUsd: 5_917_808_220, Funded: true},
			want: "120 GB stored · 5.92 credits set aside for retention\n" + why},
		{reserve: &sidecar.ComputeStorageReserve{AmountNanoUsd: 1_479_452_055, HeldBytes: 60_000_000_000, TargetNanoUsd: 2_958_904_110},
			want: "60 GB stored · 1.48 credits set aside for retention\n" + why + "New uploads are paused until you add compute. Everything stored stays readable.\n"},
	} {
		stand := newTestUrComputeStand()
		test.balance.StorageReserve = test.reserve
		stand.replies[sidecar.DaemonMethodComputeBalance] = []any{&test.balance}
		storage := &testUrStorage{reply: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: "hosted"}}}
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			for _, method := range append(storage.methods(), stand.methods()...) {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
		})
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(t.Context(), []string{"ur", "storage", "status"}); code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		if out := stdout.String(); !strings.HasSuffix(out, test.want) {
			t.Errorf("the hosted status reads %q, want it to end %q", out, test.want)
		}
	}
}

func TestUrStorageParsesSizes(t *testing.T) {
	for text, want := range map[string]int64{
		"1": 1, "512B": 512, "1 KiB": 1024, "5MiB": 5 << 20, "2 gib": 2 << 30, "1TiB": 1 << 40,
		"1KB": 1000, "3 MB": 3_000_000, "2GB": 2_000_000_000, "1tb": 1_000_000_000_000,
	} {
		got, err := urParseStorageSize(text)
		if err != nil || got != want {
			t.Errorf("%q: %d %v", text, got, err)
		}
	}
	for _, text := range []string{"", "0", "-1GB", "1.5GB", "GB", "1 PB", "9999999999 TiB"} {
		if got, err := urParseStorageSize(text); err == nil {
			t.Errorf("%q parsed as %d", text, got)
		}
	}
}

// FS-128: ur storage status reads mode island with this device as holder, under the owner's sentence on where the
// data lives (owner decision 816's answer 16).
func TestUrStorageStatusReadsTheIsland(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "status"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.HasPrefix(out, "Your data lives on your devices.\n"+
		"On this device (desk).\n") ||
		!strings.Contains(out, "mode:       island") || !strings.Contains(out, "holder:     this device (desk)") ||
		!strings.Contains(out, "store:      3 MiB, no cap; disk 100 GiB, 40 GiB free") {
		t.Errorf("status: %q", out)
	}
	if calls := storage.callsOf(sidecar.DaemonMethodStorageStatus); len(calls) != 1 || calls[0].confirmed {
		t.Errorf("status calls %+v", calls)
	}
}

// DESIGN-UI.md ST1 and ST13: ur storage status says what the plan offers to move, as the apps' bar does, on the device
// that holds the store and on an Owner's, and never beside a move that waits.
func TestUrStorageStatusSaysThePlansOffer(t *testing.T) {
	offer := func(change func(*sidecar.DaemonStorageReply)) string {
		reply := &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{
			Mode: "island", Holder: "nas", HolderThis: true, StoreBytes: 41 << 30, CanMoveToHosted: true,
		}}
		change(reply)
		return strings.Join(urStorageOfferLines(reply), "\n")
	}
	here := "offer:      Your hosted storage is ready. Move 41 GiB from this device (nas): ur storage migrate"
	if said := offer(func(*sidecar.DaemonStorageReply) {}); said != here {
		t.Errorf("on the device that holds the store: %q, want %q", said, here)
	}
	if said := offer(func(reply *sidecar.DaemonStorageReply) {
		reply.Storage.Migrations, reply.Storage.Migration = 1, string(sidecar.SidecarMigrationDone)
	}); said != here {
		t.Errorf("beside folders that an earlier move left out: %q, want %q", said, here)
	}
	there := "offer:      Your hosted storage is ready. Move 41 GiB from nas: ur storage migrate"
	if said := offer(func(reply *sidecar.DaemonStorageReply) {
		reply.Storage.Mode, reply.Storage.HolderThis, reply.OwnerDevice = "network", false, true
	}); said != there {
		t.Errorf("on another device of an Owner's: %q, want %q", said, there)
	}
	for what, change := range map[string]func(*sidecar.DaemonStorageReply){
		"the plan offers none":       func(reply *sidecar.DaemonStorageReply) { reply.Storage.CanMoveToHosted = false },
		"nothing is stored":          func(reply *sidecar.DaemonStorageReply) { reply.Storage.StoreBytes = 0 },
		"the holder has no name yet": func(reply *sidecar.DaemonStorageReply) { reply.Storage.Holder = "" },
		"another device, no Owner's": func(reply *sidecar.DaemonStorageReply) { reply.Storage.HolderThis = false },
		"a move waits for the person": func(reply *sidecar.DaemonStorageReply) {
			reply.Storage.Migrations, reply.Storage.Migration = 1, "pending"
		},
		"no state": func(reply *sidecar.DaemonStorageReply) { reply.Storage = nil },
	} {
		if said := offer(change); said != "" {
			t.Errorf("%s: %q", what, said)
		}
	}
	// and the command prints it
	storage := &testUrStorage{reply: testUrStorageIsland()}
	storage.reply.Storage.CanMoveToHosted = true
	daemon := startTestStorageDaemon(t, storage)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "status"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if want := "offer:      Your hosted storage is ready. Move 3 MiB from this device (desk): ur storage migrate\n"; !strings.Contains(stdout.String(), want) {
		t.Errorf("status: %q lacks %q", stdout.String(), want)
	}
}

// FS-141's CLI part: ur storage status prints the state Status holds, field for field: the network store's holder
// by name and its reachability, its bytes and cap, this device's cache and its cap, the queue in the app's words for
// sync, full in its words for full, and the migrations waiting with their bytes; hosted reads Pro's and Team's line.
func TestUrStorageStatusPrintsTheState(t *testing.T) {
	indexerId := sidecar.NewId()
	network := urStorageStatusLines(&sidecar.DaemonStorageState{
		Mode: "network", Holder: "nas", HolderId: &indexerId, HolderReachable: false,
		StoreBytes: 3 << 30, CapBytes: 4 << 30, Full: true, CacheBytes: 512 << 20, CacheCapBytes: 2 << 30,
		Queued: 12, Migrations: 1, Migration: "pending", MigrationBytes: 5 << 20,
	})
	for i, want := range []string{
		"Your data lives on your devices.",
		"On nas, your store indexer.",
		"mode:       network",
		"holder:     nas " + indexerId.String() + ", offline",
		"store:      3 GiB of a 4 GiB cap",
		"full:       Storage full on nas: writes that add data are refused until space is freed or the cap is lifted",
		"cache:      512 MiB of 2 GiB",
		"queued:     12 changes waiting for nas",
		"migrations: 1, the newest pending; 5 MiB of local content waits to move",
	} {
		if len(network) <= i || network[i] != want {
			t.Fatalf("line %d: got %q, want %q", i, network, want)
		}
	}
	if len(network) != 9 {
		t.Errorf("network: %q", network)
	}
	// while this device changes over to that store, which is no lost connection
	for want, state := range map[string]*sidecar.DaemonStorageState{
		"Your storage is moving. Try again in a moment.":                 {},
		"Your storage is moving. The last upload is being finished.":     {FinishingWrites: true},
		"Your storage is still moving. It continues when nas is online.": {SwitchingWaits: true},
	} {
		state.Mode, state.Holder, state.HolderId, state.Switching = "network", "nas", &indexerId, true
		lines := urStorageStatusLines(state)
		offline := strings.HasSuffix(lines[3], ", offline")
		if lines[4] != "moving:     "+want || offline != state.SwitchingWaits {
			t.Errorf("while the storage moves: %q", lines)
		}
	}
	// what waits for a store this device used before is not the network's to take
	left := strings.Join(urStorageStatusLines(&sidecar.DaemonStorageState{Mode: "network", Holder: "nas", Queued: 1, Left: 2}), "\n")
	if !strings.Contains(left, "queued:     1 change waiting for nas") ||
		!strings.Contains(left, "left over:  2 changes made for storage this device used before, which the storage it uses now does not hold: ur storage left shows them") {
		t.Errorf("a network's store beside changes for another: %q", left)
	}
	// queued changes that ended refused: the newest by name, with nothing in it that a terminal would act on
	for want, state := range map[string]*sidecar.DaemonStorageState{
		"refused:    3 changes did not go through, the newest: a.txt in notes was not saved (REPO_DELETED), and this device does not try again: make the change again where it is still needed": {
			Mode: "network", Holder: "nas", Refused: 3, RefusedRepo: "no\x1btes", RefusedPath: "a\x1b.txt", RefusedCode: "REPO_DELETED",
		},
		"refused:    a message for notes may have arrived or not, and this device does not send it again: ask there before you do": {
			Mode: "hosted", Refused: 1, RefusedRepo: "notes", RefusedCode: sidecar.EvsQueueCodeUncertain,
		},
		"refused:    a message was not saved (EVS_QUEUE_CONTENT), and this device does not try again: send it again where it is still needed": {
			Mode: "island", HolderThis: true, Refused: 1, RefusedCode: sidecar.EvsQueueCodeContent,
		},
	} {
		if lines := urStorageStatusLines(state); !slices.Contains(lines, want) {
			t.Errorf("got %q, want the line %q", lines, want)
		}
	}
	// offline is said only of a holder that was asked, so not while the daemon starts
	for want, state := range map[string]*sidecar.DaemonStorageState{
		", offline":       {Mode: "network", Holder: "nas", HolderId: &indexerId},
		", online":        {Mode: "network", Holder: "nas", HolderId: &indexerId, HolderReachable: true},
		", not asked yet": {Mode: "network", Holder: "nas", HolderId: &indexerId, HolderUnasked: true},
	} {
		if lines := urStorageStatusLines(state); !slices.Contains(lines, "holder:     nas "+indexerId.String()+want) {
			t.Errorf("got %q, want the holder%s", lines, want)
		}
	}
	// a device that waits for its approval has no holder that could be away
	for mode, want := range map[string]string{"island": "holder:     a device not known yet", "network": "holder:     a device not known yet"} {
		if lines := urStorageStatusLines(&sidecar.DaemonStorageState{Mode: mode}); !slices.Contains(lines, want) {
			t.Errorf("%s with no holder known: %q", mode, lines)
		}
	}
	// this device as the store indexer, its cache not shown
	this := urStorageStatusLines(&sidecar.DaemonStorageState{Mode: "network", Holder: "nas", HolderThis: true, CacheBytes: 1})
	if this[1] != "On this device (nas), your store indexer." || strings.Contains(strings.Join(this, "\n"), "cache:") {
		t.Errorf("this device's network store: %q", this)
	}
	// a device that goes on with its own storage says so here and in ur status, whatever its network's storage is
	want := "This device keeps its own storage, so your other devices don't show its files. To bring them in: ur storage join"
	for _, apart := range []string{sidecar.StorageApartKeeps, sidecar.StorageApartOutside} {
		for _, mode := range []string{"island", "hosted"} {
			state := &sidecar.DaemonStorageState{Mode: mode, HolderThis: mode == "island", Apart: apart}
			if lines := urStorageStatusLines(state); !slices.Contains(lines, "apart:      "+want) {
				t.Errorf("%s in %s storage: %q", apart, mode, lines)
			}
			if line := urStatusStorageLine(state); !strings.HasSuffix(line, "\n            "+want) {
				t.Errorf("%s in %s storage, in ur status: %q", apart, mode, line)
			}
		}
	}
	// an old holder that was signed out, and a device that read more than the new one, stay with what they have and say what helps
	for apart, wants := range map[string][]string{
		sidecar.StorageApartSignedOut: {"signed out of your network", "still on this device", "ur storage export <dir>"},
		sidecar.StorageApartFurther:   {"goes on at another device", "save elsewhere what only this device has", "ur logout"},
	} {
		lines := strings.Join(urStorageStatusLines(&sidecar.DaemonStorageState{Mode: "network", Holder: "nas", Apart: apart}), "\n")
		for _, want := range wants {
			if !strings.Contains(lines, want) || strings.Contains(lines, "gone") {
				t.Errorf("%s: %q is missing in %q", apart, want, lines)
			}
		}
	}
	left = strings.Join(urStorageStatusLines(&sidecar.DaemonStorageState{
		Mode: "network", Holder: "nas", Apart: sidecar.StorageApartSomeLeft, ApartRepos: "taxes\n\nno\x1btes", ApartMoreCount: 2,
	}), "\n")
	if !strings.Contains(left, "still on this device, in taxes, a repository without a name, notes, 2 more") {
		t.Errorf("what didn't come in: %q", left)
	}
	hosted := urStorageStatusLines(&sidecar.DaemonStorageState{Mode: "hosted"})
	if len(hosted) != 2 || hosted[0] != "Compute plans and Team keep a hosted copy of your storage, encrypted so only your devices can read it." ||
		hosted[1] != "mode:       hosted" {
		t.Errorf("hosted: %q", hosted)
	}
	// before api told the plan
	unknown := urStorageStatusLines(&sidecar.DaemonStorageState{})
	if !slices.Equal(unknown, []string{"Where your data lives is not known yet.", "mode:       not known yet"}) {
		t.Errorf("no plan known: %q", unknown)
	}
	if line := urStatusStorageLine(&sidecar.DaemonStorageState{}); line != "storage:    not known yet" {
		t.Errorf("no plan known, in ur status: %q", line)
	}
	// what a device keeps for a store it used before a plan began is on it alone there too, and so is what it has yet to send
	kept := urStorageStatusLines(&sidecar.DaemonStorageState{Mode: "hosted", Queued: 1, Left: 5, ImportKept: 3, ImportExportMs: 1700000000000})
	if len(kept) != 5 || kept[2] != "queued:     1 change waiting" || !strings.Contains(kept[3], "this device keeps 3 changes of it aside: ur storage left shows them") ||
		kept[4] != "left over:  2 changes made for storage this device used before, which the storage it uses now does not hold: ur storage left shows them" {
		t.Errorf("hosted with changes kept on the device: %q", kept)
	}
	// a plan that began while a device still holds the store: the move that waits is told there too
	upgraded := urStorageStatusLines(&sidecar.DaemonStorageState{Mode: "hosted", Migrations: 1, Migration: "pending", MigrationBytes: 2 * 1024})
	if len(upgraded) != 3 || upgraded[2] != "migrations: 1, the newest pending; 2 KiB of local content waits to move" {
		t.Errorf("hosted with a store still to move: %q", upgraded)
	}
	// that store serves until it has moved, so the person learns that it is not open, on whichever plan
	for _, mode := range []string{"island", "network"} {
		lines := urStorageStatusLines(&sidecar.DaemonStorageState{Mode: mode, Holder: "desk", HolderThis: true, NotOpen: sidecar.StorageNotOpenDiskFull})
		if want := "store:      not open: this device's disk is full. Make room, and it opens by itself"; !slices.Contains(lines, want) {
			t.Errorf("%s: a store in use that is not open: %q lacks %q", mode, lines, want)
		}
	}
	closed := urStorageStatusLines(&sidecar.DaemonStorageState{Mode: "hosted", NotOpen: sidecar.StorageNotOpenDiskFull})
	if want := "store:      the one on this device, in use until it has moved, is not open: this device's disk is full. Make room, and it opens by itself"; !slices.Contains(closed, want) {
		t.Errorf("hosted with its store closed: %q", closed)
	}
	// and what waits for a store used before, and what an import took, which no hosted store takes either
	hosted = urStorageStatusLines(&sidecar.DaemonStorageState{
		Mode: "hosted", Left: 3, ImportKept: 1, ImportExportMs: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC).UnixMilli(),
	})
	if len(hosted) != 4 ||
		hosted[2] != "older:      this storage came back from the export of 2026-03-02, and what was made after it is not in it; this device keeps 1 change of it aside: ur storage left shows them" ||
		hosted[3] != "left over:  2 changes made for storage this device used before, which the storage it uses now does not hold: ur storage left shows them" {
		t.Errorf("hosted with changes for a store used before: %q", hosted)
	}
}

// FS-131 through ur storage cap: a no sends nothing, a yes sends one confirmed call with the size, none lifts the cap.
func TestUrStorageCapAsksOnTheTerminal(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)

	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "storage", "cap", "5GiB"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(tty.written.String(), "Cap this store at 5 GiB?") || !strings.Contains(tty.written.String(), "[y/N]") ||
		!strings.Contains(stdout.String(), "nothing changed") || len(storage.callsOf(sidecar.DaemonMethodStorageCap)) != 0 {
		t.Fatalf("a no: tty %q, stdout %q", tty.written.String(), stdout.String())
	}

	cli, stdout, _ = newTestUrCli(daemon.socketPath)
	tty = &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "storage", "cap", "5GiB"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	calls := storage.callsOf(sidecar.DaemonMethodStorageCap)
	if len(calls) != 1 || !calls[0].confirmed {
		t.Fatalf("a yes: %+v", calls)
	}
	params := &sidecar.DaemonStorageCapParams{}
	if err := json.Unmarshal(calls[0].params, params); err != nil || params.Cap != "bytes" || params.ByteCount != 5<<30 {
		t.Fatalf("params %s", calls[0].params)
	}
	if !strings.Contains(stdout.String(), "capped at 5 GiB") {
		t.Errorf("stdout %q", stdout.String())
	}

	cli, stdout, _ = newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "storage", "cap", "none"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	calls = storage.callsOf(sidecar.DaemonMethodStorageCap)
	if len(calls) != 2 || !calls[1].confirmed || !strings.Contains(string(calls[1].params), `"cap":"none"`) || !strings.Contains(stdout.String(), "cap lifted") {
		t.Fatalf("none: %+v %q", calls, stdout.String())
	}
}

// With no terminal ur storage cap asks nothing, sends nothing and fails; a refusal comes back as its code.
func TestUrStorageCapNeedsATerminalAndShowsRefusals(t *testing.T) {
	storage := &testUrStorage{reply: &sidecar.DaemonStorageReply{Refusal: &sidecar.DaemonStorageRefusal{
		Code: sidecar.StorageRefusalNotDriver, Message: "only the device that holds the store sets its cap",
	}}}
	daemon := startTestStorageDaemon(t, storage)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "cap", "1GB"}); code == urExitOk {
		t.Fatal("cap ran with no terminal")
	}
	if len(storage.callsOf(sidecar.DaemonMethodStorageCap)) != 0 || !strings.Contains(stderr.String(), "terminal") {
		t.Fatalf("no terminal: %q", stderr.String())
	}
	cli, _, stderr = newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "storage", "cap", "1GB"}); code == urExitOk ||
		!strings.Contains(stderr.String(), "STORAGE_NOT_DRIVER") {
		t.Fatalf("refusal: exit %d, %q", code, stderr.String())
	}
}

// ur storage cache goes at once, unconfirmed and with no terminal.
func TestUrStorageCacheGoesAtOnce(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)
	for args, want := range map[string]string{
		"1GiB":    `"cache":"bytes","byte_count":1073741824`,
		"none":    `"cache":"none"`,
		"default": `"cache":"default"`,
	} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(context.Background(), []string{"ur", "storage", "cache", args}); code != urExitOk {
			t.Fatalf("%s: exit %d %s", args, code, stderr.String())
		}
		calls := storage.callsOf(sidecar.DaemonMethodStorageCache)
		last := calls[len(calls)-1]
		if last.confirmed || !strings.Contains(string(last.params), want) {
			t.Errorf("%s: %+v %s", args, last, last.params)
		}
	}
}

// FS-141's CLI part: the extension's native host relays storage.status, whose state its bar shows, and refuses
// storage.cap, the person's act, before the daemon.
func TestNativeHostRelaysStorageStatusAndRefusesThePersonsAct(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)
	stdout, _, code := runTestNativeHost(t, daemon.socketPath, nil, []string{"chrome-extension://" + testNativeHostChromeId + "/"},
		`{"jsonrpc":"2.0","id":1,"method":"storage.status"}`,
		`{"jsonrpc":"2.0","id":2,"method":"storage.cap","params":{"cap":"none"}}`,
	)
	if code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	replies := testNativeHostReplies(t, stdout)
	if len(replies) != 2 {
		t.Fatalf("%d replies", len(replies))
	}
	result, _ := replies[0]["result"].(map[string]any)
	state, _ := result["storage"].(map[string]any)
	if state["mode"] != "island" || state["holder_this"] != true {
		t.Errorf("status relayed %v", replies[0])
	}
	for _, method := range []string{sidecar.DaemonMethodStorageCap} {
		if code, message := testNativeHostError(replies[1]); code != -32601 || !strings.Contains(message, "does not relay") {
			t.Errorf("%s answered %d %q", method, code, message)
		}
		if len(storage.callsOf(method)) != 0 {
			t.Errorf("%s reached the daemon", method)
		}
	}
}

// One waiting change reads as one, in ur storage status and in ur status (HOME-3).
func TestStorageOneChangeWaitingReadsAsOne(t *testing.T) {
	for count, want := range map[int]string{1: "1 change waiting", 2: "2 changes waiting", 12: "12 changes waiting"} {
		if text := urStorageWaitingText(count); text != want {
			t.Errorf("%d reads %q, want %q", count, text, want)
		}
	}
}

// ur storage status names the window of the hosted copies on every store a lapsed network writes to, and a failed payment
// only where the daemon says one began it (ST14).
func TestUrStorageStatusNamesAFailedPayment(t *testing.T) {
	end := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	for reason, want := range map[string]string{
		sidecar.StorageGraceReasonPaymentFailed: "grace:      lapse, the payment didn't go through, the hosted copies deleted at 2027-04-01T00:00:00Z\n",
		"":                                      "grace:      lapse, the hosted copies deleted at 2027-04-01T00:00:00Z\n",
	} {
		for _, mode := range []string{"hosted", "island", "network"} {
			storage := &testUrStorage{reply: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{
				Mode: mode, GraceKind: sidecar.StorageGraceKindLapse, GraceReason: reason, GraceEndMs: end.UnixMilli(),
			}}}
			daemon := startTestStorageDaemon(t, storage)
			cli, stdout, _ := newTestUrCli(daemon.socketPath)
			if code := cli.main(t.Context(), []string{"ur", "storage", "status"}); code != urExitOk || !strings.Contains(stdout.String(), want) {
				t.Errorf("%s, the reason %q: exit %d, %q, want %q", mode, reason, code, stdout.String(), want)
			}
		}
	}
}
