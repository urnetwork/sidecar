//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The notice that a first pass is ready (harness_first_pass_notice.go).

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

// DUE-4. The result is in the vault before any device is summoned, one refusal leaves the others their summons, and
// nothing is sent for a result that did not publish or before the device has a client.
func TestHarnessFirstPassNotice(t *testing.T) {
	phone, tablet := NewId(), NewId()
	steps := make(chan string, 8)
	var publishErr error
	notice := &harnessFirstPassNotice{devices: func() []Id { return []Id{phone, tablet} }, timeout: ScaledForTest(30 * time.Second),
		log: NewNoopLogger(), clock: newTestEnvelopeClock(), wakeInterval: time.Hour,
		publish: func(context.Context) error {
			steps <- "publish"
			return publishErr
		}}
	notice.send()

	generation, end := context.WithCancel(t.Context())
	defer end()
	notice.attach(generation, func(_ context.Context, sidecarId Id) error {
		steps <- sidecarId.String()
		if sidecarId == phone {
			return errors.New("summoned within the hour")
		}
		return nil
	})
	next := func(count int) []string {
		var got []string
		for range count {
			select {
			case step := <-steps:
				got = append(got, step)
			case <-t.Context().Done():
				t.Fatal(t.Context().Err())
			}
		}
		return got
	}
	notice.send()
	if got := next(3); !slices.Equal(got, []string{"publish", phone.String(), tablet.String()}) {
		t.Fatalf("the notice went %v", got)
	}

	publishErr = errors.New("the vault is not reachable")
	notice.send()
	if got := next(1); got[0] != "publish" {
		t.Fatalf("the unpublished result went %v", got)
	}
	end()
	notice.send()
	if len(steps) != 0 {
		t.Fatalf("after its client ended the notice went on: %s", <-steps)
	}
}

// DUE-4. The device's own Harness sends the notice: its summons of the first pass publishes the result.
func TestSidecarHarnessSendsItsFirstPassNotice(t *testing.T) {
	core, _ := newTestRemoteHarnessRoster(t)
	component, err := newSidecarHarness(core)
	if err != nil {
		t.Fatal(err)
	}
	defer component.close()
	published := make(chan struct{}, 1)
	notice := component.component.notice
	notice.publish = func(context.Context) error {
		published <- struct{}{}
		return errors.New("the vault is not reachable")
	}
	notice.attach(t.Context(), func(context.Context, Id) error { return nil })
	if component.harness.firstPassWake == nil {
		t.Fatal("the device's Harness has no way to summon a phone")
	}
	component.harness.firstPassWake()
	select {
	case <-published:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
}

// DUE-4. Api wakes a device at most once an hour, whoever asks, so a notice refused for that hour is asked for once more
// as it ends: at the time api named or, where it named none, an hour on, by whichever client generation runs then. A
// device is owed one, whatever the number of runs, and none once a later run's notice woke it. Any other refusal owes
// nothing.
func TestHarnessFirstPassNoticeAsksAgainAsTheHourEnds(t *testing.T) {
	phone, tablet, watch, laptop := NewId(), NewId(), NewId(), NewId()
	devices := []Id{phone, tablet, watch, laptop}
	names := map[Id]string{phone: "phone", tablet: "tablet", watch: "watch", laptop: "laptop"}
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	start := clock.Now()
	steps := make(chan string, 16)
	var stateLock sync.Mutex
	answers := map[Id]error{
		phone:  &SidecarApiError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfterMs: 20 * 60 * 1000},
		tablet: &SidecarApiError{Status: http.StatusTooManyRequests},
		watch:  &SidecarApiError{Status: http.StatusServiceUnavailable, RetryAfterMs: 1000},
	}
	notice := &harnessFirstPassNotice{devices: func() []Id { return devices }, timeout: ScaledForTest(30 * time.Second),
		log: NewNoopLogger(), clock: clock, wakeInterval: time.Hour, publish: func(context.Context) error { return nil }}
	client := func(generation string) func(ctx context.Context, sidecarId Id) error {
		return func(_ context.Context, sidecarId Id) error {
			stateLock.Lock()
			defer stateLock.Unlock()
			steps <- generation + " " + names[sidecarId]
			return answers[sidecarId]
		}
	}
	next := func(want ...string) {
		t.Helper()
		for _, step := range want {
			if got := testAwait(t, steps, step); got != step {
				t.Fatalf("%s was asked for, not %s", got, step)
			}
		}
	}
	owes := func(want map[Id]time.Time) {
		t.Helper()
		notice.stateLock.Lock()
		defer notice.stateLock.Unlock()
		if len(notice.owed) != len(want) {
			t.Fatalf("%d devices are owed a summons, not %d", len(notice.owed), len(want))
		}
		for sidecarId, at := range want {
			if owed := notice.owed[sidecarId]; owed == nil || !owed.at.Equal(at) {
				t.Fatalf("the %s is owed %+v, not a summons at %s", names[sidecarId], owed, at)
			}
		}
	}

	first, endFirst := context.WithCancel(t.Context())
	defer endFirst()
	notice.attach(first, client("first"))
	notice.send()
	// the laptop's turn comes once the others' answers are taken
	next("first phone", "first tablet", "first watch", "first laptop")
	owed := map[Id]time.Time{phone: start.Add(20 * time.Minute), tablet: start.Add(time.Hour)}
	owes(owed)
	clock.Advance(10 * time.Minute)
	notice.send()
	next("first phone", "first tablet", "first watch", "first laptop")
	owes(owed)

	// refused again as its hour ended, the phone was woken by someone since, with the result already in the vault
	clock.Advance(10 * time.Minute)
	next("first phone")
	delete(owed, phone)
	owes(owed)

	// the tablet's hour ends between two generations, so the next one asks
	endFirst()
	clock.Advance(40 * time.Minute)
	owes(owed)
	notice.attach(t.Context(), client("second"))
	clock.Advance(0)
	next("second tablet")
	owes(nil)

	notice.send()
	next("second phone", "second tablet", "second watch", "second laptop")
	func() {
		stateLock.Lock()
		defer stateLock.Unlock()
		answers[phone] = nil
	}()
	notice.send()
	next("second phone", "second tablet", "second watch", "second laptop")
	owes(map[Id]time.Time{tablet: clock.Now().Add(time.Hour)})
	clock.Advance(time.Hour)
	next("second tablet")
	owes(nil)
	if len(steps) != 0 {
		t.Fatalf("the notice went on: %s", <-steps)
	}
}
