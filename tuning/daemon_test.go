//go:build !js && !ios && !android && !sdk_mobile_bind

package tuning

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench/paired"
)

// A Support conversation that keeps what it was sent.
type testSupport struct {
	sent []*sidecar.SupportSendArgs
	// refuses until the person says that it is no secret
	warns bool
}

func (self *testSupport) Send(ctx context.Context, args *sidecar.SupportSendArgs) (*sidecar.SupportSendResult, error) {
	if self.warns && !args.SecretConfirmed {
		return nil, errors.New("a secret")
	}
	self.sent = append(self.sent, args)
	return &sidecar.SupportSendResult{Outcome: sidecar.SupportOutcomeQueued}, nil
}

func (self *testSupport) SendAnswer(surface sidecar.SupportSurface, result *sidecar.SupportSendResult, err error) (*sidecar.SupportSendAnswer, error) {
	if err != nil {
		return &sidecar.SupportSendAnswer{Refusal: string(sidecar.SupportRefusalSecretWarned)}, nil
	}
	return &sidecar.SupportSendAnswer{Result: result}, nil
}

// A daemon's tuning over a scripted tuner, called as the socket calls it.
type testService struct {
	t       *testing.T
	service *Service
	support *testSupport
	target  *sidecar.Sidecar
	world   *testWorld
	// a harness process is above the caller
	underHarness bool
}

func newTestService(t *testing.T) *testService {
	world := newTestWorld(t, testMediumIsBetter)
	self := &testService{t: t, support: &testSupport{}, target: &sidecar.Sidecar{}, service: NewService(&ServiceArgs{}), world: world}
	self.service.support = func(*sidecar.Sidecar) (support, error) { return self.support, nil }
	self.service.tuners[self.target] = world.tuner
	return self
}

// Calls method as a person at this computer does, and reads its answer into answer.
func (self *testService) call(name string, params *Params, answer any, change func(call *sidecar.DaemonCall)) error {
	self.t.Helper()
	data, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	call := &sidecar.DaemonCall{Sidecar: self.target, Params: data, Confirmed: true, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: 1}}
	if change != nil {
		change(call)
	}
	for _, method := range self.service.Methods(func(context.Context, *sidecar.DaemonCall) bool { return self.underHarness }) {
		if method.Name != name {
			continue
		}
		if !method.Network {
			self.t.Fatalf("%s doesn't name its network", name)
		}
		result, err := method.Handler(self.t.Context(), call)
		if err != nil || answer == nil {
			return err
		}
		if data, err = json.Marshal(result); err != nil {
			self.t.Fatal(err)
		}
		return json.Unmarshal(data, answer)
	}
	self.t.Fatalf("no method %s", name)
	return nil
}

// TUNE-15 and TUNE-16. A tuning goes from the estimate to the sent file over the daemon's methods. What goes is what was
// shown, byte for byte, as the person's own message.
func TestServiceSendsWhatWasShown(t *testing.T) {
	service := newTestService(t)
	estimate := &EstimateView{}
	if err := service.call(MethodEstimate, &Params{Model: testModel}, estimate, nil); err != nil || estimate.Estimate.LikelyRuns != 288 {
		t.Fatalf("%+v, %v", estimate, err)
	}
	if err := service.call(MethodStart, &Params{Model: testModel}, nil, nil); !errors.Is(err, ErrLimitNeeded) {
		t.Fatalf("a start without a limit: %v", err)
	}
	started := &View{}
	if err := service.call(MethodStart, &Params{Model: testModel, Limit: &estimate.Estimate.Limit}, started, nil); err != nil {
		t.Fatal(err)
	}
	service.world.tuner.args.WatchWait = 1 << 40
	params := &Params{Id: started.Id.String()}
	status := &StatusView{}
	for {
		if err := service.call(MethodStatus, params, status, nil); err != nil || len(status.Tunings) != 1 {
			t.Fatalf("%+v, %v", status, err)
		}
		if status.Tunings[0].State != StateRunning {
			break
		}
		after := status.Revision
		params.After = &after
		status = &StatusView{}
	}
	done := status.Tunings[0]
	if done.State != StateDone || done.Result.Verdict != paired.Better || !strings.HasPrefix(status.Summaries[started.Id.String()], "Better") {
		t.Fatalf("%+v", status)
	}
	id := started.Id.String()
	file := &FileView{}
	if err := service.call(MethodFile, &Params{Id: id}, file, nil); err != nil {
		t.Fatal(err)
	}
	if err := service.call(MethodSend, &Params{Id: id, Sha256: strings.Repeat("0", 64)}, nil, nil); !errors.Is(err, errShownFile) || len(service.support.sent) != 0 {
		t.Fatalf("another file than was shown: %v", err)
	}
	service.support.warns = true
	answer := &sidecar.SupportSendAnswer{}
	if err := service.call(MethodSend, &Params{Id: id, Sha256: file.Sha256}, answer, nil); err != nil || answer.Refusal != string(sidecar.SupportRefusalSecretWarned) {
		t.Fatalf("%+v, %v", answer, err)
	}
	if err := service.call(MethodStatus, &Params{Id: id}, status, nil); err != nil || status.Tunings[0].SentDay != "" {
		t.Fatalf("a refused message counts as sent: %v", err)
	}
	if err := service.call(MethodSend, &Params{Id: id, Sha256: file.Sha256, Text: "From my laptop.", SecretConfirmed: true}, answer, nil); err != nil {
		t.Fatal(err)
	}
	if len(service.support.sent) != 1 {
		t.Fatalf("%d messages", len(service.support.sent))
	}
	sent := service.support.sent[0]
	if sent.Surface != sidecar.SupportSurfacePerson || sent.Text != "From my laptop." || len(sent.Files) != 1 || string(sent.Files[0].Data) != file.Text || sent.Files[0].Name != file.Name ||
		sent.Logs || sent.Sender != nil {
		t.Fatalf("%+v", sent)
	}
	status = &StatusView{}
	if err := service.call(MethodStatus, &Params{Id: id}, status, nil); err != nil || status.Tunings[0].SentDay == "" {
		t.Fatalf("not kept as sent: %v", err)
	}
	if err := service.call(MethodForget, &Params{Id: id}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := service.call(MethodStatus, &Params{Id: id}, nil, nil); !errors.Is(err, ErrUnknown) {
		t.Fatalf("still there: %v", err)
	}
}

// TUNE-15. Whatever spends, changes, sends or removes needs the person's yes, which the daemon takes from no agent:
// TestAnAgentsShellTunesNothing has the refusal. Reading is open.
func TestServiceTakesOnlyAPersonsActs(t *testing.T) {
	service := newTestService(t)
	acts := map[string]bool{MethodStart: true, MethodStop: true, MethodGo: true, MethodUse: true, MethodBack: true, MethodSend: true, MethodForget: true,
		MethodModels: false, MethodEstimate: false, MethodStatus: false, MethodFile: false}
	methods := service.service.Methods(nil)
	for _, method := range methods {
		if act, known := acts[method.Name]; !known || method.Confirm != act {
			t.Errorf("%s: Confirm is %t", method.Name, method.Confirm)
		}
	}
	if len(methods) != len(acts) {
		t.Errorf("%d methods for %d", len(methods), len(acts))
	}
	service.underHarness = true
	if err := service.call(MethodStatus, &Params{}, nil, func(call *sidecar.DaemonCall) { call.Confirmed = false }); err != nil {
		t.Fatalf("reading: %v", err)
	}
	if err := service.call(MethodEstimate, &Params{}, nil, func(call *sidecar.DaemonCall) { call.Params = json.RawMessage(`{"model": "x", "run": true}`) }); !errors.Is(err, errParams) {
		t.Fatalf("a param of no meaning: %v", err)
	}
}

// TUNE-15. An agent may read a result's file, and not the name in it that may be the person's own word: not beside the
// file, and not by asking for the file with the name.
func TestServiceKeepsTheOwnNameFromAnAgent(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	world.models.entry = testKeyEntry("workkey", "acme-llama", testPrice(1, .1, 1.25, 5))
	service := &testService{t: t, target: &sidecar.Sidecar{}, service: NewService(&ServiceArgs{})}
	service.service.tuners[service.target] = world.tuner
	started, err := world.tuner.Start(t.Context(), "workkey-acme-llama", Limit{NanoUsd: testAmpleNanoUsd})
	if err != nil {
		t.Fatal(err)
	}
	world.stands(started.Id)
	id := started.Id.String()
	shown := &FileView{}
	if err := service.call(MethodFile, &Params{Id: id, WithName: true}, shown, nil); err != nil || shown.OwnName != "acme-llama" || !strings.Contains(shown.Text, "acme-llama") {
		t.Fatalf("the person sees %+v, %v", shown, err)
	}
	for why, change := range map[string]func(call *sidecar.DaemonCall){
		"under a harness": func(call *sidecar.DaemonCall) { service.underHarness = true },
		"an mcp call":     func(call *sidecar.DaemonCall) { call.Hello.Mode = sidecar.DaemonModeMcp },
		"nobody known":    func(call *sidecar.DaemonCall) { call.Hello.PeerPid = 0 },
	} {
		service.underHarness = false
		shown := &FileView{}
		if err := service.call(MethodFile, &Params{Id: id}, shown, change); err != nil || shown.Text == "" {
			t.Fatalf("%s: %v", why, err)
		}
		if said, err := json.Marshal(shown); err != nil || strings.Contains(string(said), "acme") {
			t.Errorf("%s: an agent reads %s, %v", why, said, err)
		}
		if err := service.call(MethodFile, &Params{Id: id, WithName: true}, nil, change); !errors.Is(err, errPersonOnly) {
			t.Errorf("%s with the name: %v", why, err)
		}
	}
}

// TUNE-7. A Sidecar that closes takes its tuning with it, which says that it was ended, and no other's. Nothing of it is
// left in a daemon that goes on without that network.
func TestServiceReleasesASidecar(t *testing.T) {
	hold := func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		outcome.hold = true
		return outcome
	}
	world, other := newTestWorld(t, hold), newTestWorld(t, hold)
	world.models.held, other.models.held = make(chan struct{}, 100), make(chan struct{}, 100)
	closing, staying := &sidecar.Sidecar{}, &sidecar.Sidecar{}
	service := NewService(&ServiceArgs{})
	service.tuners[closing], service.tuners[staying] = world.tuner, other.tuner
	ids := map[*testWorld]sidecar.Id{}
	for _, each := range []*testWorld{world, other} {
		view, err := each.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 100_000_000_000})
		if err != nil {
			t.Fatal(err)
		}
		<-each.models.held
		ids[each] = view.Id
	}
	service.Release(closing)
	service.Release(closing)
	if view, err := world.tuner.Show(ids[world]); err != nil || view.State != StatePaused || view.Pause != PauseRestarted {
		t.Fatalf("%+v, %v", view, err)
	}
	if view, err := other.tuner.Show(ids[other]); err != nil || view.State != StateRunning {
		t.Fatalf("%+v, %v", view, err)
	}
	if len(service.tuners) != 1 || service.tuners[staying] != other.tuner {
		t.Fatalf("%d tuners are left", len(service.tuners))
	}
	service.Cancel()
	service.Close()
	if view, err := other.tuner.Show(ids[other]); err != nil || view.Pause != PauseRestarted {
		t.Fatalf("%+v, %v", view, err)
	}
}
