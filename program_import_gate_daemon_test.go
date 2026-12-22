//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A confirmed control call cannot bypass the harness exclusion.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A harness has no access even to detection or the list of installed packs.
func TestProgramImportDaemonHarnessRefused(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	methods := programPackDaemonMethods(func(context.Context, *DaemonCall) bool { return true }, func(*DaemonCall, string) (*ProgramSettings, error) {
		t.Fatal("unexpected access to member")
		return nil, nil
	})
	for _, method := range methods {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{DaemonModeControl, DaemonModeMcp, DaemonModeHook} {
			response := dispatchTest(daemon, mode, `{"jsonrpc":"2.0","id":1,"method":"`+method.Name+`","params":{"input":"fixtures/folding"},"ur_confirmed":true}`)
			if response.Error == nil || mode == DaemonModeControl && !strings.Contains(response.Error.Message, "person_act") {
				t.Fatal(method.Name, mode, response)
			}
		}
	}
}

// A duplicated or differently cased key must not route a decision to a
// different enrollment, even though the last value is well formed.
func TestProgramPackControlFields(t *testing.T) {
	s, f := testImportLive(t, nil)
	r := testImportAction(t, s, "stop")
	n := 0
	methods := programPackDaemonMethods(func(context.Context, *DaemonCall) bool { return false }, func(_ *DaemonCall, network string) (*ProgramSettings, error) {
		n++
		if network != "example" {
			t.Fatal("network changed")
		}
		return s, nil
	})
	for _, m := range methods {
		if m.Name != DaemonMethodPackControl {
			continue
		}
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true}
		body := "\"network\":\"example\",\"action\":\"stop\",\"input\":\"" + r.Input + "\",\"review\":\"" + r.Review.String() + "\"}"
		for _, prefix := range []string{"{\"network\":\"old\",", "{\"action\":\"retry\",", "{\"input\":\"other\",", "{\"REVIEW\":\"" + r.Review.String() + "\","} {
			call.Params = []byte(prefix + body)
			if _, err := m.Handler(t.Context(), call); err == nil || n != 0 || f.applied != 0 {
				t.Fatal("ambiguous control reached owner", err)
			}
		}
		call.Params = []byte("{" + body)
		if _, err := m.Handler(t.Context(), call); err != nil || n != 1 || f.applied != 1 {
			t.Fatal("single reviewed action refused", err)
		}
		return
	}
	t.Fatal("missing import control")
}

// The runner's host, whose disclosure check stands for the hours a person's approval on another device may take.
type importSlowPersonFixture struct {
	*importRunnerFixture
	clock *presenceActTestClock
}

func (self *importSlowPersonFixture) RequireDisclosure(ctx context.Context, id string) error {
	self.clock.advance(3 * time.Hour)
	return self.importRunnerFixture.RequireDisclosure(ctx, id)
}

// A Get waits for its approval and its setup past the daemon's request bound, and ends ready (§43.17; IMP-19).
func TestProgramImportGetOutlastsTheRequestBound(t *testing.T) {
	clock := newPresenceActTestClock()
	host := &importSlowPersonFixture{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}, clock: clock}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	review, err := settings.DetectPack(t.Context(), &ProgramPackRequest{Input: "fixtures/folding"})
	if err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(&ProgramPackRequest{Reference: review.Reference, Offer: review.Offer})
	if err != nil {
		t.Fatal(err)
	}
	expired := 0
	bound := newDaemonRequestBound(clock, 30*time.Second, func() { expired += 1 })
	defer bound.end()
	methods := programPackDaemonMethods(func(context.Context, *DaemonCall) bool { return false }, func(*DaemonCall, string) (*ProgramSettings, error) { return settings, nil })
	index := slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == DaemonMethodPackGet })
	answer, err := methods[index].Handler(withDaemonRequestBound(t.Context(), bound), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true, Params: params})
	if err != nil || expired != 0 {
		t.Fatalf("the request's bound ran out %d times during the Get: %v", expired, err)
	}
	if state, ok := answer.(*ProgramImportProgress); !ok || state.Phase != "ready" {
		t.Fatalf("got %+v", answer)
	}
}

// A new import gives its turn to another while its person decides, and has it back before anything is set up. Every
// other change is refused while a turn is held, and an import that stops waiting holds none.
func TestProgramImportTurn(t *testing.T) {
	ctx := t.Context()
	var mutation programImportMutation
	first, second := &programImportTurn{mutation: &mutation}, &programImportTurn{mutation: &mutation}
	if err := first.take(ctx); err != nil {
		t.Fatal(err)
	}
	if mutation.TryLock() {
		t.Fatal("a removal took a held turn")
	}
	if err := first.during(ctx, func() error {
		if err := second.take(ctx); err != nil {
			return err
		}
		second.release()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !first.held || mutation.TryLock() {
		t.Fatal("the first import went on without its turn")
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if err := second.take(ended); !errors.Is(err, context.Canceled) || second.held {
		t.Fatalf("a wait that ended has the turn: %v", err)
	}
	refused := errors.New("the person said no")
	if err := first.during(ctx, func() error { return refused }); !errors.Is(err, refused) || first.held {
		t.Fatalf("a refused import kept its turn: %v", err)
	}
	first.release()
	if !mutation.TryLock() {
		t.Fatal("the turn is still held")
	}
}
