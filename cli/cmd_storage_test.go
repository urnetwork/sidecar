// ur storage against an in-process daemon whose storage methods a test scripts (D-CORE-22; FS-128's, FS-131's and
// FS-141's CLI cases): status prints where the data lives, an island naming this device as holder; cap asks y/N on the
// terminal and sends a confirmed call only after a yes, never without a terminal; cache goes at once; export, import
// and migrate say they are not built and send nothing; the native host relays storage's plain methods and refuses
// storage.cap before the daemon. The root's handlers are tested in daemon_storage_test.go.

package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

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
			self.calls = append(self.calls, &testUrStorageCall{method: name, confirmed: call.Confirmed, params: call.Params})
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

// FS-128: ur storage status reads mode island with this device as holder.
func TestUrStorageStatusReadsTheIsland(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "status"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.HasPrefix(out, "Your data lives on this device (desk), an island of its own") ||
		!strings.Contains(out, "mode:       island") || !strings.Contains(out, "holder:     this device (desk)") ||
		!strings.Contains(out, "store:      3 MiB, no cap; disk 100 GiB, 40 GiB free") {
		t.Errorf("status: %q", out)
	}
	if calls := storage.callsOf(sidecar.DaemonMethodStorageStatus); len(calls) != 1 || calls[0].confirmed {
		t.Errorf("status calls %+v", calls)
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

// export, import and migrate are storage-daemon-migrate's: each says so and sends nothing.
func TestUrStorageMigrationsAreNotBuilt(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)
	for _, args := range [][]string{{"export", "/x"}, {"import", "/x"}, {"migrate"}} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(context.Background(), append([]string{"ur", "storage"}, args...)); code == urExitOk ||
			!strings.Contains(stderr.String(), "not built yet") {
			t.Errorf("%v: exit %d, %q", args, code, stderr.String())
		}
	}
	storage.stateLock.Lock()
	defer storage.stateLock.Unlock()
	if len(storage.calls) != 0 {
		t.Errorf("calls %+v", storage.calls)
	}
}

// FS-141's CLI part: the extension's native host relays storage.status, whose state its bar shows, and refuses
// storage.cap, the person's act, before the daemon.
func TestNativeHostRelaysStorageStatusAndRefusesCap(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)
	stdout, _, code := runTestNativeHost(t, daemon.socketPath, nil, []string{"chrome-extension://" + testNativeHostChromeId + "/"},
		`{"jsonrpc":"2.0","id":1,"method":"storage.status"}`,
		`{"jsonrpc":"2.0","id":2,"method":"storage.cap","params":{"cap":"none"},"ur_confirmed":true}`,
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
	if code, message := testNativeHostError(replies[1]); code != -32601 || !strings.Contains(message, "does not relay") {
		t.Errorf("storage.cap answered %d %q", code, message)
	}
	if len(storage.callsOf(sidecar.DaemonMethodStorageCap)) != 0 {
		t.Error("storage.cap reached the daemon")
	}
}
