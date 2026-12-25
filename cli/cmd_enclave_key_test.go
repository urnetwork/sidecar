// The indexer's key made by ur itself: one consent for one command before the launch, one run of it, and the daemon
// given the key alone. A launch nobody stands by for starts nothing.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The consents a test's ur asked for, and what api answers the command.
type testUrEnclaveKeys struct {
	refused  error
	answer   string
	commands []*sidecar.AdminCommand
	devices  []bool
	runs     int
	erased   int
}

// Replaces the browser's consent for the test.
func stubUrEnclaveKeyConsent(t *testing.T) *testUrEnclaveKeys {
	t.Helper()
	keys := &testUrEnclaveKeys{answer: `{"auth_key":"a synthetic key"}`}
	previous := urEnclaveKeyConsent
	t.Cleanup(func() { urEnclaveKeyConsent = previous })
	urEnclaveKeyConsent = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, network *urAdminNetwork, device bool) (*urEnclaveKeyGrant, error) {
		keys.commands, keys.devices = append(keys.commands, command), append(keys.devices, device)
		if keys.refused != nil {
			return nil, keys.refused
		}
		return &urEnclaveKeyGrant{
			run: func(context.Context) ([]byte, error) {
				keys.runs += 1
				return []byte(keys.answer), nil
			},
			erase: func() { keys.erased += 1 },
		}, nil
	}
	return keys
}

// Asks for an indexer on the synthetic terminal and answers the exit code and the two outputs.
func runTestUrEnclaveIndexer(t *testing.T, daemon *testUrDaemon, extra ...string) (int, string, string) {
	t.Helper()
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := append([]string{"ur", "enclave", "create", "mail", "--provider=cathedral", "--shape=cpu-1", "--role=indexer", "--network=work"}, extra...)
	return cli.main(t.Context(), args), stdout.String(), stderr.String()
}

func TestUrEnclaveIndexerKeyIsMadeByUr(t *testing.T) {
	keys := stubUrEnclaveKeyConsent(t)
	target := &testUrEnclaveLaunch{needsKey: true}
	daemon := target.daemon(t)
	code, stdout, stderr := runTestUrEnclaveIndexer(t, daemon, "--device")
	if launch, _ := target.result(); code != urExitOk || launch == nil {
		t.Fatal(code, launch, stderr)
	}
	command, err := sidecar.EnclaveIndexerKeyCommand(target.id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys.commands) != 1 || keys.commands[0].Path != command.Path || string(keys.commands[0].Body) != string(command.Body) || !keys.devices[0] {
		t.Fatalf("the consent was asked for %+v", keys.commands)
	}
	if key := target.indexerKey(); key != "a synthetic key" || keys.runs != 1 || keys.erased != 1 {
		t.Fatalf("the daemon got %q after %d runs, and %d grants were erased", key, keys.runs, keys.erased)
	}
	if strings.Contains(stdout, "a synthetic key") || strings.Contains(stderr, "a synthetic key") {
		t.Fatal("ur printed the key")
	}
}

// A consent nobody gave launches nothing. A key api refuses ends the launch with api's reason, not a wait.
func TestUrEnclaveIndexerKeyRefusals(t *testing.T) {
	keys := stubUrEnclaveKeyConsent(t)
	target := &testUrEnclaveLaunch{needsKey: true}
	daemon := target.daemon(t)
	keys.refused = errors.New("the consent was refused")
	if code, _, stderr := runTestUrEnclaveIndexer(t, daemon); code == urExitOk || !strings.Contains(stderr, "the consent was refused") {
		t.Fatal(code, stderr)
	}
	keys.refused, keys.answer = nil, `{"error":{"message":"Only an Owner or Admin makes a tagged key."}}`
	if code, _, stderr := runTestUrEnclaveIndexer(t, daemon); code == urExitOk || !strings.Contains(stderr, "Only an Owner or Admin makes a tagged key.") {
		t.Fatal(code, stderr)
	}
	if launch, _ := target.result(); launch != nil || target.indexerKey() != "" || keys.runs != 1 || keys.erased != 1 {
		t.Fatalf("launched %+v with key %q after %d runs", launch, target.indexerKey(), keys.runs)
	}
}

// The daemon's own rule, whatever a caller does: an indexer nobody stands by for is refused before its launcher runs,
// and neither key method runs without the person's confirmation.
func TestUrEnclaveIndexerNeedsSomebodyStandingBy(t *testing.T) {
	target := &testUrEnclaveLaunch{needsKey: true, keySettings: &sidecar.EnclaveKeyRelaySettings{StandTimeout: time.Millisecond, AnswerTimeout: time.Minute}}
	daemon := target.daemon(t)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	params := &urEnclaveLaunchParams{Network: "work", Spec: sidecar.EnclaveLaunchSpec{Name: "mail", Role: "indexer", Shape: "cpu-1", Provider: sidecar.EnclaveProviderCathedral}}
	review, err := target.Plan(t.Context(), params.Spec)
	if err != nil {
		t.Fatal(err)
	}
	params.Review = review
	if err := cli.awaitDaemon(t.Context(), urEnclaveLaunchMethod, params, true, &urEnclaveResolveReply{}); err == nil || !strings.Contains(err.Error(), sidecar.ErrEnclaveKeyUnanswered.Error()) {
		t.Errorf("nobody stood by: %v", err)
	}
	if launch, _ := target.result(); launch != nil {
		t.Error("the launcher ran")
	}
	key := &urEnclaveKeyParams{Network: "work", EnclaveId: target.id.String()}
	for _, method := range []string{urEnclaveKeyWantedMethod, urEnclaveKeyMethod} {
		if err := cli.callDaemon(t.Context(), method, key, false, &json.RawMessage{}); err == nil {
			t.Errorf("%s ran unconfirmed", method)
		}
	}
	key.Key = "a synthetic key"
	if err := cli.callDaemon(t.Context(), urEnclaveKeyMethod, key, true, &json.RawMessage{}); err == nil {
		t.Error("the daemon took a key it had not asked for")
	}
}
