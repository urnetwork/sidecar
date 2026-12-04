//go:build !ios_extension && !sidecar_http && !js

// The phone's app role ends the live client at its component boundary and returns to the same open enrollment.

package sidecar

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

// A host that supplies its app-role policy before the lifecycle starts.
type foregroundTestHost struct {
	*testSidecarHost
	policy SidecarForegroundSettings
}

// The test host's app role policy.
func (self *foregroundTestHost) SidecarForegroundSettings() SidecarForegroundSettings {
	return self.policy
}

// An enrolled sidecar on a fake platform and a clock advanced only by the test.
func openForegroundTestSidecar(t *testing.T, policy SidecarForegroundSettings, components ...SidecarComponent) (*Sidecar, *SidecarInstance, *testSidecarPlatform, *testConfigClock) {
	t.Helper()
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	platform.connected.Set(true)
	clock := newTestConfigClock()
	settings := testSidecarSettings(platform)
	settings.Clock = clock
	host := &foregroundTestHost{testSidecarHost: &testSidecarHost{store: instance.Store(&enrollment.networkId)}, policy: policy}
	local, err := NewSidecar(t.Context(), host, components, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := local.CloseAndWait(ctx); err != nil {
			t.Errorf("closing the test app role: %v", err)
		}
	})
	return local, instance, platform, clock
}

// The generation has released its client and token once the monitor reaches zero.
func awaitForegroundGenerationStopped(t *testing.T, local *Sidecar) {
	t.Helper()
	for {
		generation, changed := local.runningGenerationNumber.Get()
		if generation == 0 {
			return
		}
		testAwait(t, changed, "the foreground generation to stop")
	}
}

// A foreground pause lets the complete envelope finish, drops the next item, and resumes without unlock or re-pair.
func TestSidecarForegroundPauseDrainsItemAndResumesUnlocked(t *testing.T) {
	component := newTestComponent("foreground-test")
	local, instance, platform, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true}, component)
	first := platform.awaitOpened(t, 1)
	env := component.awaitAttached(t, 1)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	entered, release := make(chan struct{}), make(chan struct{})
	ended := make(chan error, 1)
	if !env.Enqueue(1, func(ctx context.Context) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
		ended <- ctx.Err()
	}) {
		t.Fatal("the first item was refused")
	}
	testAwait(t, entered, "the first item to start")
	next := make(chan struct{})
	if !env.Enqueue(1, func(context.Context) { close(next) }) {
		t.Fatal("the next item did not queue before the pause")
	}
	local.SetForeground(false)
	if !local.ForegroundPaused() || env.Ctx.Err() != nil {
		t.Fatal("closing admission canceled the admitted item's context")
	}
	if env.Enqueue(1, func(context.Context) {}) {
		t.Fatal("the paused generation accepted another envelope")
	}
	close(release)
	if err := testAwait(t, ended, "the first item to finish"); err != nil {
		t.Fatalf("the admitted item was canceled: %v", err)
	}
	testAwait(t, first.closed, "the old client to close")
	awaitForegroundGenerationStopped(t, local)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
	select {
	case <-next:
		t.Fatal("a queued item started after the foreground ended")
	default:
	}
	if state, _ := instance.State(); state != SidecarInstanceOpen || instance.holdCount.Load() != 1 {
		t.Fatalf("the paused instance is not held open: %v", state)
	}
	local.SetForeground(true)
	second := platform.awaitOpened(t, 2)
	resumed := component.awaitAttached(t, 2)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	if local.ForegroundPaused() || first.args.ClientId != second.args.ClientId || resumed.Identity.Generation != 1 || instance.holdCount.Load() != 0 {
		t.Fatal("returning did not resume the same client and release the pause hold")
	}
}

// A cold background open runs only during the OS grant. Each supported kind has the same budget fence.
func TestSidecarForegroundWindowsExpire(t *testing.T) {
	for _, kind := range []string{SidecarWindowBackgroundSync, SidecarWindowWake, SidecarWindowFill, SidecarWindowPicker} {
		t.Run(kind, func(t *testing.T) {
			local, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true})
			awaitSidecarStatus(t, local, atStatus(SidecarStateUnenrolled, 1))
			if !local.ForegroundPaused() || len(platform.openedClients()) != 0 {
				t.Fatal("the cold background open started a generation before a grant")
			}
			done, release, err := local.OpenForegroundWindow(kind, 200)
			if err != nil || done == nil || release == nil {
				t.Fatalf("opening the OS grant: %v", err)
			}
			defer release()
			first := platform.awaitOpened(t, 1)
			clock.Advance(199 * time.Millisecond)
			select {
			case <-done:
				t.Fatal("the grant ended before its budget")
			default:
			}
			if local.ForegroundPaused() {
				t.Fatal("the app role paused within a live grant")
			}
			clock.Advance(time.Millisecond)
			testAwait(t, done, "the grant's budget")
			testAwait(t, first.closed, "the grant's client to close")
			awaitForegroundGenerationStopped(t, local)
			if !local.ForegroundPaused() {
				t.Fatal("the app role stayed up past the last grant")
			}
		})
	}
}

// A picker beginning in grace keeps the live client through the grace deadline and ends early on return.
func TestSidecarForegroundPickerWithinGrace(t *testing.T) {
	policy := SidecarForegroundSettings{ForegroundOnly: true, PauseGrace: time.Second}
	local, _, platform, clock := openForegroundTestSidecar(t, policy)
	first := platform.awaitOpened(t, 1)
	local.SetForeground(false)
	clock.Advance(500 * time.Millisecond)
	if local.ForegroundPaused() {
		t.Fatal("the picker grace did not keep the role up")
	}
	picker, closePicker, err := local.OpenForegroundWindow(SidecarWindowPicker, 2_000)
	if err != nil {
		t.Fatal(err)
	}
	defer closePicker()
	clock.Advance(500 * time.Millisecond)
	if local.ForegroundPaused() {
		t.Fatal("the grace deadline ended a live picker window")
	}
	local.SetForeground(true)
	testAwait(t, picker, "the picker to end when the app returns")
	select {
	case <-first.closed:
		t.Fatal("the picker forced a client restart")
	default:
	}
	local.SetForeground(false)
	clock.Advance(500 * time.Millisecond)
	local.SetForeground(false)
	clock.Advance(500 * time.Millisecond)
	testAwait(t, first.closed, "the original grace deadline to stop the client")
}

// Ending one grant leaves the other intact, and a continuous desktop ignores visibility and valid grants.
func TestSidecarForegroundGrantsAreIndependentAndDesktopIgnoresThem(t *testing.T) {
	local, _, platform, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true})
	first, closeFirst, err := local.OpenForegroundWindow(SidecarWindowWake, 500)
	if err != nil {
		t.Fatal(err)
	}
	second, closeSecond, err := local.OpenForegroundWindow(SidecarWindowFill, 300)
	if err != nil {
		t.Fatal(err)
	}
	client := platform.awaitOpened(t, 1)
	closeFirst()
	testAwait(t, first, "the first grant to release")
	if local.ForegroundPaused() {
		t.Fatal("releasing one grant ended another")
	}
	closeSecond()
	testAwait(t, second, "the second grant to release")
	testAwait(t, client.closed, "the role to stop after the last release")

	desktop, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{InitiallyPaused: true, PauseGrace: time.Second})
	client = platform.awaitOpened(t, 1)
	desktop.SetForeground(false)
	done, release, err := desktop.OpenForegroundWindow(SidecarWindowWake, 100)
	if err != nil || done != nil || release != nil {
		t.Fatalf("a continuous desktop did not answer a valid grant immediately: %v", err)
	}
	clock.Advance(2 * time.Second)
	if desktop.ForegroundPaused() || client.client == nil {
		t.Fatal("the desktop paused for a phone lifecycle report")
	}
	select {
	case <-client.closed:
		t.Fatal("desktop's generation ended")
	default:
	}
	for _, budget := range []int64{-1, 0, math.MaxInt64} {
		if _, _, err := desktop.OpenForegroundWindow(SidecarWindowWake, budget); !errors.Is(err, ErrSidecarWindowBudget) {
			t.Fatalf("window budget %d: %v", budget, err)
		}
	}
	if _, _, err := desktop.OpenForegroundWindow("unknown", 100); !errors.Is(err, ErrSidecarWindowKind) {
		t.Fatalf("unknown grant kind: %v", err)
	}
}
