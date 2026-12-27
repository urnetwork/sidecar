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
func (self *testUrComputer) call(method string, params any, confirmed bool, result any) error {
	self.t.Helper()
	client, err := sidecar.DialDaemon(self.t.Context(), filepath.Join(self.root, "run", "ur", "default.sock"),
		&sidecar.DaemonHello{Version: testAppOldVersion, Mode: sidecar.DaemonModeControl})
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Call(self.t.Context(), method, params, confirmed, result)
}

// The daemon that the app started says what is left, and by the person's yes it ends and takes with it what they left chosen: the
// next one starts at once and has the rest. One that anybody else started says so and keeps everything.
func TestAppDaemonErasesWhatIsLeft(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	state := filepath.Join(computer.root, "home", ".local", "state", "ur", "default")
	networkId, otherId := sidecar.NewId().String(), sidecar.NewId().String()
	object, other := filepath.Join(state, "store", networkId, "seg", "object"), filepath.Join(state, "store", otherId, "seg", "object")
	document := `{"version":1,"instance_id":"` + sidecar.NewId().String() + `","urls":{},"networks":[],"left_stores":[{"network_id":"` + networkId +
		`","kept":true,"left_at_millis":1,"network_name":"harbor"},{"network_id":"` + otherId + `","kept":true,"left_at_millis":1}]}`
	if err := errors.Join(os.MkdirAll(filepath.Dir(object), 0o700), os.WriteFile(object, make([]byte, 11), 0o600),
		os.MkdirAll(filepath.Dir(other), 0o700), os.WriteFile(other, make([]byte, 7), 0o600),
		os.WriteFile(filepath.Join(state, "sidecar.json"), []byte(document), 0o600)); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	somebodys := computer.serve(ctx, path, testAppOldVersion)
	left := &urLeftReply{}
	if err := computer.call(urMethodLeft, nil, false, left); err != nil || left.AppStarted || !left.Some || left.ByteCount != 18 || left.LastUsedAtMillis == 0 {
		t.Fatalf("a daemon somebody runs: %+v, %v", left, err)
	}
	if err := computer.call(urMethodLeftErase, &urLeftEraseArgs{NetworkIds: []string{networkId}}, true, nil); err == nil || !strings.Contains(err.Error(), "ur logout") {
		t.Fatalf("a daemon somebody runs was asked to erase: %v", err)
	}
	if err := somebodys.command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if log, err := somebodys.wait(); err != nil {
		t.Fatalf("its end: %v, %s", err, log)
	}
	if _, err := os.Stat(object); err != nil {
		t.Fatal(err)
	}

	running := urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion}
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, running)
	left = &urLeftReply{}
	if err := computer.call(urMethodLeft, nil, false, left); err != nil || !left.AppStarted || !left.Some || len(left.Networks) != 2 ||
		left.Networks[0].NetworkId != networkId || left.Networks[0].NetworkName != "harbor" || left.Networks[0].Enrolled || left.Networks[1].NetworkId != otherId {
		t.Fatalf("the app's own: %+v, %v", left, err)
	}
	chosen := &urLeftEraseArgs{NetworkIds: []string{networkId}}
	if err := computer.call(urMethodLeftErase, chosen, false, nil); err == nil {
		t.Fatal("it erased without the person's yes")
	}
	if err := computer.call(urMethodLeftErase, nil, true, nil); err == nil {
		t.Fatal("it took a yes that names no network")
	}
	if err := computer.call(urMethodLeftErase, chosen, true, nil); err != nil {
		t.Fatal(err)
	}
	computer.awaitProcessCount(0)
	if _, err := os.Stat(object); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the storage after the erase: %v", err)
	}
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, running)
	left = &urLeftReply{}
	if err := computer.call(urMethodLeft, nil, false, left); err != nil || !left.AppStarted || len(left.Networks) != 1 || left.Networks[0].NetworkId != otherId || left.ByteCount != 7 {
		t.Fatalf("the next one: %+v, %v", left, err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("the network that was left out: %v", err)
	}
}
