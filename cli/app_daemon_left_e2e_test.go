//go:build linux

// What earlier sign-ins left goes through the app's own ur, over real daemons (app_daemon_left.go).

package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur's hello to this computer's daemon, whatever its release.
func (self *testUrComputer) call(method string, confirmed bool, result any) error {
	self.t.Helper()
	client, err := sidecar.DialDaemon(self.t.Context(), filepath.Join(self.root, "run", "ur", "default.sock"),
		&sidecar.DaemonHello{Version: testAppOldVersion, Mode: sidecar.DaemonModeControl})
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Call(self.t.Context(), method, nil, confirmed, result)
}

// The daemon that the app started says what is left, and by the person's yes it ends and takes all of it with it: the next
// one starts at once and has nothing. One that anybody else started says so and keeps everything.
func TestAppDaemonErasesWhatIsLeft(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	state := filepath.Join(computer.root, "home", ".local", "state", "ur", "default")
	networkId := sidecar.NewId().String()
	object := filepath.Join(state, "store", networkId, "seg", "object")
	document := `{"version":1,"instance_id":"` + sidecar.NewId().String() + `","urls":{},"networks":[],"left_stores":[{"network_id":"` + networkId +
		`","kept":true,"left_at_millis":1}]}`
	if err := errors.Join(os.MkdirAll(filepath.Dir(object), 0o700), os.WriteFile(object, make([]byte, 11), 0o600),
		os.WriteFile(filepath.Join(state, "sidecar.json"), []byte(document), 0o600)); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	other := computer.serve(ctx, path, testAppOldVersion)
	left := &urLeftReply{}
	if err := computer.call(urMethodLeft, false, left); err != nil || left.AppStarted || !left.Some || left.ByteCount != 11 || left.LastUsedAtMillis == 0 {
		t.Fatalf("a daemon somebody runs: %+v, %v", left, err)
	}
	if err := computer.call(urMethodLeftErase, true, nil); err == nil || !strings.Contains(err.Error(), "ur logout") {
		t.Fatalf("a daemon somebody runs was asked to erase: %v", err)
	}
	if err := other.command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if log, err := other.wait(); err != nil {
		t.Fatalf("its end: %v, %s", err, log)
	}
	if _, err := os.Stat(object); err != nil {
		t.Fatal(err)
	}

	running := urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion}
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, running)
	left = &urLeftReply{}
	if err := computer.call(urMethodLeft, false, left); err != nil || !left.AppStarted || !left.Some {
		t.Fatalf("the app's own: %+v, %v", left, err)
	}
	if err := computer.call(urMethodLeftErase, false, nil); err == nil {
		t.Fatal("it erased without the person's yes")
	}
	if err := computer.call(urMethodLeftErase, true, nil); err != nil {
		t.Fatal(err)
	}
	computer.awaitProcessCount(0)
	if _, err := os.Stat(object); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the storage after the erase: %v", err)
	}
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, running)
	left = &urLeftReply{}
	if err := computer.call(urMethodLeft, false, left); err != nil || *left != (urLeftReply{AppStarted: true}) {
		t.Fatalf("the next one: %+v, %v", left, err)
	}
}
