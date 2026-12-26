//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The relay between a launch in `ur daemon` and the process the person signed in to: one command to the process that
// stands for its enclave, one key back, and nothing for a launch nobody stands by.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// What the daemon's side of the relay got.
type testEnclaveKeyRun struct {
	answer []byte
	err    error
}

// A relay on a clock the test moves.
func newTestEnclaveKeyRelay() (*EnclaveKeyRelay, *testEnvelopeClock) {
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	return NewEnclaveKeyRelay(clock, nil), clock
}

// Runs command on relay's daemon side.
func startTestEnclaveKeyRun(ctx context.Context, relay *EnclaveKeyRelay, command *AdminCommand) chan testEnclaveKeyRun {
	done := make(chan testEnclaveKeyRun, 1)
	go func() {
		answer, err := relay.RunAdminCommand(ctx, command)
		done <- testEnclaveKeyRun{answer: answer, err: err}
	}()
	return done
}

// Stands for enclaveId, and returns once it does.
func standTestEnclaveKey(t *testing.T, ctx context.Context, relay *EnclaveKeyRelay, enclaveId Id) chan *AdminCommand {
	t.Helper()
	commands := make(chan *AdminCommand, 1)
	go func() {
		command, _ := relay.Stand(ctx, enclaveId)
		commands <- command
	}()
	if err := relay.AwaitStand(t.Context(), enclaveId); err != nil {
		t.Fatal(err)
	}
	return commands
}

// The standing process is handed exactly the command it can predict, and its key is the answer api would have given.
func TestEnclaveKeyRelayHandsOneCommandToWhoStands(t *testing.T) {
	relay, _ := newTestEnclaveKeyRelay()
	ctx, enclaveId := t.Context(), testConfigId("relay enclave")
	command, err := EnclaveIndexerKeyCommand(enclaveId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relay.RunAdminCommand(ctx, command); !errors.Is(err, ErrEnclaveKeyUnanswered) {
		t.Fatalf("a command nobody stands by for: %v", err)
	}
	commands := standTestEnclaveKey(t, ctx, relay, enclaveId)
	if _, err := relay.Stand(ctx, enclaveId); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatalf("a second process for one enclave: %v", err)
	}
	if err := relay.Answer(enclaveId, testAuthKeyBearer()); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatalf("a key before the command: %v", err)
	}
	other, err := EnclaveIndexerKeyCommand(testConfigId("another enclave"), nil)
	if err != nil {
		t.Fatal(err)
	}
	untagged, err := enclaveAuthKeyCommand(DefaultEnclaveSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, refused := range map[string]struct {
		command *AdminCommand
		want    error
	}{
		"another enclave's key": {command: other, want: ErrEnclaveKeyUnanswered},
		"a person's own key":    {command: untagged, want: ErrSidecarGateDenied},
		"another command":       {command: &AdminCommand{Method: "GET", Path: "/network/members"}, want: ErrSidecarGateDenied},
	} {
		if _, err := relay.RunAdminCommand(ctx, refused.command); !errors.Is(err, refused.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	done := startTestEnclaveKeyRun(ctx, relay, command)
	handed := <-commands
	if handed == nil || handed.Method != command.Method || handed.Path != command.Path || string(handed.Body) != string(command.Body) {
		t.Fatalf("the process was handed %+v", handed)
	}
	if err := relay.Answer(enclaveId, testAuthKeyBearer()); err != nil {
		t.Fatal(err)
	}
	if err := relay.Answer(enclaveId, testAuthKeyBearer()); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Errorf("a second key: %v", err)
	}
	run, result := <-done, &enclaveAuthKeyResult{}
	if run.err != nil || json.Unmarshal(run.answer, result) != nil || result.AuthKey != testAuthKeyBearer() || result.Error != nil {
		t.Fatalf("the relayed answer: %v", run.err)
	}
	if _, err := relay.RunAdminCommand(ctx, command); !errors.Is(err, ErrEnclaveKeyUnanswered) {
		t.Errorf("one standing process made two keys: %v", err)
	}
}

// A process that makes no key, one that never answers and one that left each end the command, and none stands for the
// next. A launch waits for a process no longer than its bound.
func TestEnclaveKeyRelayWaitsOnlyItsBounds(t *testing.T) {
	relay, clock := newTestEnclaveKeyRelay()
	ctx, enclaveId := t.Context(), testConfigId("unanswered enclave")
	command, err := EnclaveIndexerKeyCommand(enclaveId, nil)
	if err != nil {
		t.Fatal(err)
	}
	commands := standTestEnclaveKey(t, ctx, relay, enclaveId)
	done := startTestEnclaveKeyRun(ctx, relay, command)
	<-commands
	if err := relay.Answer(enclaveId, ""); err != nil {
		t.Fatal(err)
	}
	if run := <-done; !errors.Is(run.err, ErrEnclaveKeyUnanswered) || run.answer != nil {
		t.Errorf("a refusal: %v", run.err)
	}

	commands = standTestEnclaveKey(t, ctx, relay, enclaveId)
	due := clock.Now().Add(relay.settings.AnswerTimeout)
	waits := clock.waitCount.Value()
	done = startTestEnclaveKeyRun(ctx, relay, command)
	<-commands
	clock.awaitWaitDue(waits, due)
	clock.Advance(relay.settings.AnswerTimeout)
	if run := <-done; !errors.Is(run.err, ErrEnclaveKeyUnanswered) || run.answer != nil {
		t.Errorf("a silent process: %v", run.err)
	}
	if err := relay.Answer(enclaveId, testAuthKeyBearer()); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Errorf("a key past its bound: %v", err)
	}

	standing, leave := context.WithCancel(ctx)
	commands = standTestEnclaveKey(t, standing, relay, enclaveId)
	leave()
	if handed := <-commands; handed != nil {
		t.Errorf("a process that left was handed %+v", handed)
	}
	due = clock.Now().Add(relay.settings.StandTimeout)
	waits = clock.waitCount.Value()
	awaited := make(chan error, 1)
	go func() {
		awaited <- relay.AwaitStand(ctx, enclaveId)
	}()
	clock.awaitWaitDue(waits, due)
	clock.Advance(relay.settings.StandTimeout + time.Second)
	if err := <-awaited; !errors.Is(err, ErrEnclaveKeyUnanswered) {
		t.Errorf("a launch nobody stands by: %v", err)
	}
}

// A relay made with no clock waits by the machine's own: the daemon makes it so, and a wait asks the clock before it
// looks for who stands.
func TestEnclaveKeyRelayWithNoClockWaitsByTheMachines(t *testing.T) {
	relay := NewEnclaveKeyRelay(nil, nil)
	enclaveId := testConfigId("relay enclave")
	command, err := EnclaveIndexerKeyCommand(enclaveId, nil)
	if err != nil {
		t.Fatal(err)
	}
	commands := standTestEnclaveKey(t, t.Context(), relay, enclaveId)
	done := startTestEnclaveKeyRun(t.Context(), relay, command)
	if handed := <-commands; handed == nil {
		t.Fatal("the process that stands got no command")
	}
	key := testAuthKeyBearer()
	if err := relay.Answer(enclaveId, key); err != nil {
		t.Fatal(err)
	}
	if run := <-done; run.err != nil || len(run.answer) == 0 {
		t.Fatalf("the launch got %q, %v", run.answer, run.err)
	}
}
