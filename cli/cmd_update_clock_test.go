// Release checks use an existing api reply from a running sidecar. The release hosts and the local daemon
// have real clients, while the api answers in process and the two clocks move independently.
package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Enrolling on the synthetic api produces an ordinary dated reply without any release-specific request.
func testUpdateClockDaemon(t *testing.T) *testUrDaemon {
	t.Helper()
	settings := sidecartest.DefaultNetSettings()
	settings.ClockStart = testUpdateStart
	net := sidecartest.NewNet(t.Context(), settings)
	t.Cleanup(net.Close)
	device, err := net.AddSidecar("desk", nil)
	if err != nil {
		t.Fatal(err)
	}
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(device.NetworkId(), device.Sidecar()); err != nil {
			t.Fatal(err)
		}
		target := &urDaemonNetwork{daemon: daemon}
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
}

// Keep the real clock reader when substituting the release paths, signing keys and local wall clock.
func TestUpdateUsesHostedApiClock(t *testing.T) {
	daemon := testUpdateClockDaemon(t)
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	signed := testUpdateStart.Add(-time.Hour)
	world.promote(testUpdateNew, 1, testUpdateStart.Add(-61*24*time.Hour), false)
	cli, out, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.Update = world.settings
	world.host.apiTime = cli.updateHost.apiTime
	cli.updateHost = world.host
	cli.stateDirectory = func(string) (string, error) { return world.state, nil }
	t.Setenv("HOME", world.root)
	ctx := t.Context()
	run := func(code int, args ...string) string {
		t.Helper()
		out.Reset()
		stderr.Reset()
		if got := cli.main(ctx, append([]string{"ur", "--instance=test"}, args...)); got != code {
			t.Fatalf("%v exited %d, want %d: %s %s", args, got, code, out, stderr)
		}
		return out.String()
	}
	doctor := &urDoctor{cli: cli, updater: cli.updater(), settings: defaultUrDoctorSettings()}
	doctor.settings.systemUpdatePath = world.settings.SystemConfigPath
	check := func(direction string, expired bool) {
		t.Helper()
		expiryCount := 0
		if expired {
			expiryCount = 1
		}
		assertReport := func(command string, report string) {
			t.Helper()
			if strings.Count(report, "This computer's clock is") != 1 || !strings.Contains(report, direction) || strings.Count(report, "expired on") != expiryCount {
				t.Errorf("%s with clock %s: %s", command, direction, report)
			}
		}
		assertReport("preview", run(urExitOk, "update", "--dry-run"))
		before := len(world.urio.recorded())
		assertReport("status", run(urExitOk, "status"))
		out.Reset()
		checks := []urDoctorCheck{{name: "Updates", read: doctor.updates}, {name: "Clock", read: doctor.clock}}
		if err := doctor.report(ctx, checks, true, false); err == nil || !strings.Contains(out.String(), "system time settings") || strings.Contains(out.String(), "statement expired") != expired {
			t.Errorf("doctor with clock %s: %v, %s", direction, err, out)
		}
		if before != len(world.urio.recorded()) || len(world.github.recorded()) != 0 {
			t.Fatal("a diagnostic or preview fetched an extra release file")
		}
	}

	// A slow clock cannot hide a withheld release. Expiry still lets the floor advance.
	world.clock = testUpdateStart.Add(-30 * 24 * time.Hour)
	check("behind", true)
	if state := world.readState(); state.Floor != testUpdateNew {
		t.Fatalf("expiry blocked a newer release: %+v", state)
	}
	// A fast clock cannot fake expiry. A verified signing in the future is itself evidence of skew.
	world.promote(testUpdateNext, 1, signed, false)
	world.clock = testUpdateStart.Add(90 * 24 * time.Hour)
	check("ahead", false)
	world.clock = testUpdateStart.Add(-30 * 24 * time.Hour)
	check("earlier than", false)
	world.promote(testUpdateNew, 1, signed, false)
	run(urExitFailed, "update", "--check")
	if !strings.Contains(stderr.String(), "older release statement") || world.readState().Floor != testUpdateNext {
		t.Fatalf("replay changed the release floor: %s", stderr)
	}
}

// A clock earlier than a verified signing needs attention even when no daemon answers.
func TestUpdateClockWithoutDaemon(t *testing.T) {
	cli, _, _ := newTestUrCli("unused")
	cli.instance = "test"
	cli.updateHost.version = testUpdateOld
	cli.updateHost.now = func() time.Time { return testUpdateStart }
	directory := t.TempDir()
	cli.updateHost.stateDirectory = func(*urCli) (string, error) { return directory, nil }
	cli.spawnDaemon = func([]string) error {
		t.Fatal("the clock reader tried to start a daemon")
		return nil
	}
	dials := 0
	cli.dialDaemon = func(ctx context.Context, path string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		dials++
		if _, bounded := ctx.Deadline(); !bounded || hello.Mode != sidecar.DaemonModeControl || hello.Version != sidecar.Version {
			t.Error("clock read without a bound or a versioned control hello")
		}
		return nil, errors.New("no daemon")
	}
	updater := cli.updater()
	if err := updater.writeState(&urUpdateState{Signed: testUpdateStart.Add(time.Second), Expires: testUpdateStart.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if lines := updater.statusLines(t.Context()); len(lines) != 1 || !strings.Contains(lines[0], "earlier than") {
		t.Errorf("status missed a signing in the future: %q", lines)
	}
	doctor := &urDoctor{cli: cli, updater: updater, settings: defaultUrDoctorSettings()}
	doctor.settings.systemUpdatePath = filepath.Join(directory, "update-settings.json")
	if findings := doctor.updates(t.Context()); len(findings) != 1 || !findings[0].failure || !strings.Contains(findings[0].message, "system time settings") {
		t.Errorf("missing clock guidance: %+v", findings)
	}
	if findings := doctor.clock(t.Context()); len(findings) != 1 || !findings[0].note || !strings.Contains(findings[0].message, "No recent API time") || dials == 0 {
		t.Errorf("no daemon: %+v after %d dials", findings, dials)
	}
}
