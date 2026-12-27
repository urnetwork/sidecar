package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A daemon with its support log under directory, and the stop the daemon would run at its end.
func startTestUrSupportDaemon(t *testing.T, directory string) (*testUrDaemon, func(reason sidecar.SupportLogStopReason)) {
	t.Helper()
	settings := sidecar.DefaultSidecarSettings()
	var stop func(reason sidecar.SupportLogStopReason)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		var err error
		stop, err = startUrSupportLog(daemon, directory, settings, false, true, sidecar.NewNoopLogger())
		if err != nil {
			t.Fatal(err)
		}
	})
	if settings.SupportLog == nil {
		t.Fatal("the daemon's settings carry no support log")
	}
	return started, stop
}

func TestUrSupportLogsPrintsTheBundleOnTheTerminalAlone(t *testing.T) {
	directory := shortTestDirectory(t)
	started, stop := startTestUrSupportDaemon(t, directory)
	defer stop(sidecar.SupportLogStopReasonClosed)
	cli, stdout, _ := newTestUrCli(started.socketPath)
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "support", "logs"}); code != urExitOk {
		t.Fatalf("ur support logs exited %d", code)
	}
	written := tty.written.String()
	if !strings.Contains(written, "daemon.started") || !strings.Contains(written, "support_log.opened") || !strings.Contains(written, "auto_spawned=true") {
		t.Fatalf("the terminal shows:\n%s", written)
	}
	if stdout.Len() != 0 {
		t.Fatalf("the bundle reached stdout: %s", stdout.String())
	}

	tty.written.Reset()
	if code := cli.main(context.Background(), []string{"ur", "support", "logs", "--json"}); code != urExitOk {
		t.Fatalf("ur support logs --json exited %d", code)
	}
	if !strings.Contains(tty.written.String(), `"format": "urnetwork-support-log-bundle-v1"`) || stdout.Len() != 0 {
		t.Fatalf("the terminal shows:\n%s", tty.written.String())
	}
}

func TestUrSupportLogsNeedsATerminal(t *testing.T) {
	directory := shortTestDirectory(t)
	started, stop := startTestUrSupportDaemon(t, directory)
	defer stop(sidecar.SupportLogStopReasonClosed)
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "support", "logs"}); code != urExitFailed {
		t.Fatalf("ur support logs with no terminal exited %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "terminal") {
		t.Fatalf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

func TestUrSupportLogsRefusesASentBundleItDoesNotKeep(t *testing.T) {
	directory := shortTestDirectory(t)
	started, stop := startTestUrSupportDaemon(t, directory)
	defer stop(sidecar.SupportLogStopReasonClosed)
	cli, _, stderr := newTestUrCli(started.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{}, nil }
	if code := cli.main(context.Background(), []string{"ur", "support", "logs", "--sent=100171"}); code != urExitFailed {
		t.Fatalf("ur support logs --sent exited %d", code)
	}
	if !strings.Contains(stderr.String(), "100171") {
		t.Fatalf("stderr %q", stderr.String())
	}
}

// Selects the network's retained bundle even when another hosted network holds the same reference.
func TestUrSupportLogsReadsSentBundleFromSelectedNetwork(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	settings := sidecar.DefaultSupportSettings()
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{
		Directory: t.TempDir(), Settings: settings, Clock: world.Clock(), Deferred: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	const commonRef = "01010101010101010101010101010101"
	const firstOnlyRef = "02020202020202020202020202020202"
	first, second := sidecar.Id{0x42}, sidecar.Id{0x43}
	// Host the actual enrolled Sidecars without serving a daemon socket.
	daemon := newTestUrHostingDaemon(t)
	var secondSidecar *sidecar.Sidecar
	for _, held := range []struct {
		network sidecar.Id
		version string
		refs    []string
	}{
		{network: first, version: "99.88.10", refs: []string{commonRef, firstOnlyRef}},
		{network: second, version: "99.88.20", refs: []string{commonRef}},
	} {
		deviceSettings := testUrSupportScopeSettings(sidecar.DefaultSidecarSettings())
		deviceSettings.UserRoot = "support.example"
		device, err := world.AddSidecarIn(held.version, held.network, deviceSettings)
		if err != nil {
			t.Fatal(err)
		}
		if err := daemon.AddSidecar(held.network, device.Sidecar()); err != nil {
			t.Fatal(err)
		}
		if held.network == second {
			secondSidecar = device.Sidecar()
		}
		bundle, err := log.Bundle(&sidecar.SupportLogBundleArgs{Host: &sidecar.SupportLogBundleHost{Version: held.version}})
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range held.refs {
			keepTestUrSupportSentBundle(t, device.Sidecar(), ref, world.Clock().Now().UnixMilli(), bundle)
		}
	}

	methods := urSupportMethods(daemon, log, settings, world.Clock())
	index := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == "support.logs" })
	if index < 0 || methods[index].Network || methods[index].Confirm {
		t.Fatal("expected the unconfirmed support.logs handler with a network-free preview")
	}
	read := func(params urSupportLogsParams) (*urSupportLogsReply, error) {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := methods[index].Handler(ctx, &sidecar.DaemonCall{
			Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}, Params: encoded,
		})
		if err != nil {
			return nil, err
		}
		reply, ok := answer.(*urSupportLogsReply)
		if !ok || reply == nil || reply.Document == nil || reply.Document.Header == nil {
			t.Fatalf("support.logs answered an incomplete bundle: %+v", answer)
		}
		return reply, nil
	}
	for _, test := range []struct {
		params  urSupportLogsParams
		version string
	}{
		{params: urSupportLogsParams{Network: first.String(), Sent: commonRef}, version: "99.88.10"},
		{params: urSupportLogsParams{Network: second.String(), Sent: commonRef}, version: "99.88.20"},
		{params: urSupportLogsParams{Sent: firstOnlyRef}, version: "99.88.10"},
	} {
		reply, err := read(test.params)
		if err != nil {
			t.Fatalf("support.logs(%+v): %v", test.params, err)
		}
		if reply.Manifest != nil || reply.Document.Header.Version != test.version {
			t.Fatalf("support.logs(%+v) bundle version %q, want %q", test.params, reply.Document.Header.Version, test.version)
		}
	}
	if reply, err := read(urSupportLogsParams{Network: second.String(), Sent: firstOnlyRef}); reply != nil || err == nil || !strings.Contains(err.Error(), "no bundle sent") {
		t.Fatalf("the selected network lacks this bundle: got %+v, %v", reply, err)
	}
	preview, err := read(urSupportLogsParams{Network: second.String()})
	if err != nil || preview.Manifest == nil || preview.Document.Format != sidecar.SupportLogBundleFormat {
		t.Fatalf("the daemon preview answered %+v, %v", preview, err)
	}
	// A stale registration can point at a Sidecar whose current enrollment serves a different network.
	daemon.RemoveSidecar(first)
	daemon.RemoveSidecar(second)
	if err := daemon.AddSidecar(first, secondSidecar); err != nil {
		t.Fatal(err)
	}
	if reply, err := read(urSupportLogsParams{Network: first.String(), Sent: commonRef}); reply != nil || !errors.Is(err, sidecar.ErrSupportUnavailable) {
		t.Fatalf("a stale network registration returned %+v, %v", reply, err)
	}
}

// Seeds a prior send in the enrolled Sidecar's normal sealed Support store.
func keepTestUrSupportSentBundle(t *testing.T, running *sidecar.Sidecar, ref string, createdMillis int64, bundle *sidecar.SupportLogBundle) {
	t.Helper()
	store, err := running.LocalStore().Directory("support", "support")
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(&sidecar.SupportBody{
		V: 1, Product: sidecar.SupportProductUrnetwork, ClientRef: ref, Tier: sidecar.SupportTierHuman,
		Text: "Synthetic support fixture.", Sender: &sidecar.SupportBodySender{Person: true},
		Bundle: &sidecar.SupportBodyAttachment{Sha256: hex.EncodeToString(bundle.Manifest.Sha256), Bytes: bundle.Manifest.ByteCount},
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(map[string]any{
		"client_ref": ref, "body": body, "entry": "100171", "seq": 1, "tier": sidecar.SupportTierHuman,
		"state": "posted", "logs": true, "manifest": bundle.Manifest, "created_ms": createdMillis,
	})
	if err != nil {
		t.Fatal(err)
	}
	write := func(suffix string, data []byte) {
		t.Helper()
		writer, err := store.Create("outbox/" + ref + suffix)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	write(".0", bundle.Bytes)
	write(".json", record)
}

// A caller the daemon cannot name is taken as under a harness, so no bundle reaches it.
func TestUrSupportUnderHarnessTakesAnUnnamedCallerAsUnderOne(t *testing.T) {
	directory := shortTestDirectory(t)
	started, stop := startTestUrSupportDaemon(t, directory)
	defer stop(sidecar.SupportLogStopReasonClosed)
	if !urSupportUnderHarness(context.Background(), started.daemon, &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{}}) {
		t.Fatal("a caller with no pid passed")
	}
	if urSupportUnderHarness(context.Background(), started.daemon, &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{PeerPid: int64(os.Getpid())}}) {
		t.Fatal("a caller with no hosted network's harness among its ancestors was refused")
	}
}

func TestUrSupportLogRecordsTheDaemonsStopAndCloses(t *testing.T) {
	directory := shortTestDirectory(t)
	_, stop := startTestUrSupportDaemon(t, directory)
	stop(sidecar.SupportLogStopReasonSignal)
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{Directory: sidecar.SupportLogDirectory(directory), Settings: sidecar.DefaultSupportSettings()})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	bundle, err := log.Bundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	stopped := 0
	for _, event := range bundle.Document.Events {
		if event.Component == "daemon" && event.Code == "stopped" {
			stopped += 1
			if event.Fields["stop_reason"] != "signal" {
				t.Fatalf("daemon.stopped reads %v", event.Fields)
			}
		}
	}
	if stopped != 1 {
		t.Fatalf("%d daemon.stopped events", stopped)
	}
	if _, err := os.Stat(filepath.Join(sidecar.SupportLogDirectory(directory), "key")); err != nil {
		t.Fatal(err)
	}
}

func TestUrSupportStopReasonReadsHowRunReturned(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		ctx      context.Context
		err      error
		idledOut bool
		want     sidecar.SupportLogStopReason
	}{
		{ctx: context.Background(), err: errors.New("listen failed"), want: sidecar.SupportLogStopReasonFailed},
		{ctx: cancelled, want: sidecar.SupportLogStopReasonSignal},
		{ctx: context.Background(), idledOut: true, want: sidecar.SupportLogStopReasonIdle},
		{ctx: context.Background(), want: sidecar.SupportLogStopReasonClosed},
	}
	for i, c := range cases {
		if got := urSupportStopReason(c.ctx, c.err, c.idledOut); got != c.want {
			t.Errorf("case %d: %d, want %d", i, got, c.want)
		}
	}
}

func TestUrSupportEphemeralDaemonKeepsNoRing(t *testing.T) {
	directory := shortTestDirectory(t)
	settings := sidecar.DefaultSidecarSettings()
	startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		stop, err := startUrSupportLog(daemon, directory, settings, true, false, sidecar.NewNoopLogger())
		if err != nil {
			t.Fatal(err)
		}
		stop(sidecar.SupportLogStopReasonClosed)
	})
	if settings.SupportLog != nil {
		t.Fatal("an ephemeral daemon set a support log")
	}
	if _, err := os.Stat(sidecar.SupportLogDirectory(directory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an ephemeral daemon made %s", sidecar.SupportLogDirectory(directory))
	}
}

// ur support export with no id needs no conversation: it writes the support log's next bundle to a new file, with no
// network hosted, never over a file that is there, and an item no hosted network holds writes nothing.
func TestUrSupportExportWritesTheNextBundleToANewFile(t *testing.T) {
	directory := shortTestDirectory(t)
	started, stop := startTestUrSupportDaemon(t, directory)
	defer stop(sidecar.SupportLogStopReasonClosed)
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	out := filepath.Join(t.TempDir(), "support.zip")
	if code := cli.main(context.Background(), []string{"ur", "support", "export", "--out=" + out}); code != urExitOk {
		t.Fatalf("ur support export exited %d: %s", code, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	members := map[string][]byte{}
	for _, file := range reader.File {
		opened, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		members[file.Name], err = io.ReadAll(opened)
		opened.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(members) != 2 || members["README.txt"] == nil {
		t.Fatalf("the archive holds %d members", len(members))
	}
	document, err := sidecar.SupportLogBundleOpen(members["support-log-bundle.json.gz"], sidecar.DefaultSupportSettings().BundleMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	starts := 0
	for _, event := range document.Events {
		if event.Component == "daemon" && event.Code == "started" {
			starts += 1
		}
	}
	if starts != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), out) {
		t.Fatalf("%d daemon.started; stdout %q, stderr %q", starts, stdout.String(), stderr.String())
	}
	// never over a file that is there
	if code := cli.main(context.Background(), []string{"ur", "support", "export", "--out=" + out}); code != urExitFailed {
		t.Fatalf("an export over a file exited %d", code)
	}
	if kept, err := os.ReadFile(out); err != nil || !bytes.Equal(kept, data) {
		t.Fatal("an export over a file changed it")
	}
	// an item no hosted network holds: nothing written
	other := filepath.Join(t.TempDir(), "item.zip")
	if code := cli.main(context.Background(), []string{"ur", "support", "export", "100171", "--out=" + other}); code != urExitFailed {
		t.Fatalf("an item's export with no network exited %d", code)
	}
	if _, err := os.Stat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused export left %s", other)
	}
}
