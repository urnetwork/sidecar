//go:build !js && !ios && !android && !sdk_mobile_bind

package tuning

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Asks service as the person's other device does, and reads the answer into answer. The refusal's id, "" for none.
func (self *testService) ask(method string, params any, answer any) string {
	self.t.Helper()
	data, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	reply, err := self.service.Remote(self.t.Context(), self.target, &sidecar.HarnessTuneCall{Method: method, Params: data})
	if err != nil {
		self.t.Fatalf("%s: %v", method, err)
	}
	if (reply.Refusal == "") == (len(reply.Answer) == 0) {
		self.t.Fatalf("%s: %+v", method, reply)
	}
	if reply.Refusal == "" && answer != nil {
		if err := json.Unmarshal(reply.Answer, answer); err != nil {
			self.t.Fatal(err)
		}
	}
	return reply.Refusal
}

// The person's other device starts a tuning here once, for no more than they were shown there and than this computer
// expects at most, and hears how it stands and what it found.
func TestAnotherDeviceTunesHere(t *testing.T) {
	service := newTestService(t)
	fits := error(nil)
	service.service.fits = func(*sidecar.Sidecar, context.Context, string, *sidecar.HarnessTunedRow) error { return fits }
	shown := &EstimateView{}
	if refusal := service.ask(MethodEstimate, &Params{Model: testModel}, shown); refusal != "" || shown.Subject.Price == nil || shown.Estimate.MostNanoUsd <= shown.Estimate.LikelyNanoUsd {
		t.Fatalf("%s, %+v", refusal, shown)
	}
	id := sidecar.NewId().String()
	most := &Limit{NanoUsd: shown.Estimate.MostNanoUsd, Runs: shown.Estimate.MostRuns}
	limit := &Limit{NanoUsd: 100 * most.NanoUsd}
	for want, params := range map[string]*Params{
		"unknown":  {Model: testModel, Limit: limit, Shown: most},
		"limit":    {Id: id, Model: testModel, Limit: limit},
		"estimate": {Id: id, Model: testModel, Limit: limit, Shown: &Limit{NanoUsd: most.NanoUsd - 1, Runs: most.Runs}},
	} {
		if refusal := service.ask(MethodStart, params, nil); refusal != want {
			t.Fatalf("%q in place of %q", refusal, want)
		}
	}
	if refusal := service.ask(MethodStart, &Params{Id: id, Model: testModel, Shown: most}, nil); refusal != "limit" {
		t.Fatalf("a start without a limit: %q", refusal)
	}
	status := &StatusView{}
	if refusal := service.ask(MethodStatus, &Params{}, status); refusal != "" || len(status.Tunings) != 0 {
		t.Fatalf("a refused start began: %+v", status)
	}
	started := &View{}
	if refusal := service.ask(MethodStart, &Params{Id: id, Model: testModel, Limit: limit, Shown: most}, started); refusal != "" || started.Id.String() != id {
		t.Fatalf("%s, %+v", refusal, started)
	}
	if most := max(shown.Estimate.MostNanoUsd, shown.Estimate.Limit.NanoUsd); started.Limit.NanoUsd != most {
		t.Fatalf("a limit of %d where %d is the most", started.Limit.NanoUsd, most)
	}
	tuner := service.service.tuners[service.target]
	for state := StateRunning; state == StateRunning; {
		_, changed := tuner.Changes()
		view, err := tuner.Show(started.Id)
		if err != nil {
			t.Fatal(err)
		}
		if state = view.State; state == StateRunning {
			<-changed
		}
	}
	// what was lost on the way is asked again with the same id, and starts no second one
	if refusal := service.ask(MethodStart, &Params{Id: id, Model: testModel, Limit: limit, Shown: most}, nil); refusal != "state" {
		t.Fatalf("a second start: %q", refusal)
	}
	if refusal := service.ask(MethodStatus, &Params{}, status); refusal != "" || len(status.Tunings) != 1 || status.Tunings[0].State != StateDone || status.Summaries[id] == "" {
		t.Fatalf("%s, %+v", refusal, status)
	}
	same := &StatusView{}
	if refusal := service.ask(MethodStatus, &Params{After: &status.Revision}, same); refusal != "" || same.Revision != status.Revision || len(same.Tunings) != 0 {
		t.Fatalf("%s, %+v", refusal, same)
	}
	found := &RowView{}
	if refusal := service.ask(MethodRow, &Params{Id: id}, found); refusal != "" || found.Model != testModel || found.Row.TuningId != id || found.Row.Settings.Effort != sidecar.InferEffortMedium {
		t.Fatalf("%s, %+v", refusal, found)
	}
	fits = sidecar.ErrHarnessTunedInvalid
	if refusal := service.ask(MethodRow, &Params{Id: id}, nil); refusal != "invalid" {
		t.Fatalf("settings that no longer fit: %q", refusal)
	}
	for _, method := range []string{MethodGo, MethodStop} {
		if refusal := service.ask(method, &Params{Id: id, Shown: most}, nil); refusal != "state" {
			t.Fatalf("%s of one that is done: %q", method, refusal)
		}
	}
	// what stays on this computer, and what no tuning takes
	for _, method := range []string{MethodSend, MethodForget, MethodFile, MethodBack, MethodUse, "tune.other"} {
		if reply, err := service.service.Remote(t.Context(), service.target, &sidecar.HarnessTuneCall{Method: method, Params: json.RawMessage(`{"id":"` + id + `"}`)}); err == nil {
			t.Fatalf("%s: %+v", method, reply)
		}
	}
	if reply, err := service.service.Remote(t.Context(), service.target, &sidecar.HarnessTuneCall{Method: MethodStatus, Params: json.RawMessage(`{"key":1}`)}); err == nil {
		t.Fatalf("%+v", reply)
	}
	if view, err := tuner.Show(started.Id); err != nil || view.State != StateDone {
		t.Fatalf("%+v, %v", view, err)
	}
}

// Going on from another device keeps the limit the person gave, or takes a higher one up to what is left at most.
func TestAnotherDeviceGoesOnHere(t *testing.T) {
	service := newTestService(t)
	tuner := service.service.tuners[service.target]
	started, err := tuner.Start(t.Context(), testModel, Limit{NanoUsd: 100 * testCent})
	if err != nil {
		t.Fatal(err)
	}
	paused := func() *View {
		for {
			_, changed := tuner.Changes()
			view, err := tuner.Show(started.Id)
			if err != nil {
				t.Fatal(err)
			}
			if view.State != StateRunning {
				return view
			}
			<-changed
		}
	}
	view := paused()
	if view.Pause != PauseLimit || view.Left == nil {
		t.Fatalf("%+v", view)
	}
	id := started.Id.String()
	shown := &Limit{NanoUsd: view.Left.MostNanoUsd, Runs: view.Left.MostRuns}
	if refusal := service.ask(MethodGo, &Params{Id: id, Limit: &Limit{NanoUsd: 1 << 60}, Shown: &Limit{NanoUsd: shown.NanoUsd / 2, Runs: shown.Runs}}, nil); refusal != "estimate" {
		t.Fatalf("it would cost more than was shown: %q", refusal)
	}
	if refusal := service.ask(MethodGo, &Params{Id: id, Limit: &Limit{NanoUsd: 1 << 60}}, nil); refusal != "limit" {
		t.Fatalf("nothing was shown: %q", refusal)
	}
	before := view
	if refusal := service.ask(MethodGo, &Params{Id: id, Limit: &Limit{NanoUsd: 1 << 60}, Shown: shown}, nil); refusal != "" {
		t.Fatal(refusal)
	}
	if view = paused(); view.State != StateDone || view.Limit.NanoUsd != before.SpentNanoUsd+max(before.Left.MostNanoUsd, before.Left.Limit.NanoUsd) || view.Limit.NanoUsd < view.SpentNanoUsd {
		t.Fatalf("%+v", view)
	}
}

// A price the person entered for a key stays on the computer that holds the key.
func TestAnEnteredPriceStaysHere(t *testing.T) {
	service := newTestService(t)
	tuner := service.service.tuners[service.target]
	models := tuner.args.Models.(*testModels)
	models.entry = testKeyEntry("anthropickey", "glm-5.2", testPrice(1, .1, 1, 5))
	shown := &EstimateView{}
	if refusal := service.ask(MethodEstimate, &Params{Model: testKeyModel}, shown); refusal != "" || shown.Subject.Price != nil || shown.Estimate.MostNanoUsd == 0 {
		t.Fatalf("%s, %+v", refusal, shown.Subject)
	}
	started := &View{}
	params := &Params{Id: sidecar.NewId().String(), Model: testKeyModel, Limit: &Limit{NanoUsd: 1_000_000_000}, Shown: &Limit{NanoUsd: shown.Estimate.MostNanoUsd, Runs: shown.Estimate.MostRuns}}
	if refusal := service.ask(MethodStart, params, started); refusal != "" || started.Subject.Price != nil {
		t.Fatalf("%s, %+v", refusal, started.Subject)
	}
	stopped := &View{}
	if refusal := service.ask(MethodStop, &Params{Id: params.Id}, stopped); refusal != "" && refusal != "state" || stopped.Subject != nil && stopped.Subject.Price != nil {
		t.Fatalf("%s, %+v", refusal, stopped)
	}
	status := &StatusView{}
	if refusal := service.ask(MethodStatus, &Params{}, status); refusal != "" || len(status.Tunings) != 1 || status.Tunings[0].Subject.Price != nil {
		t.Fatalf("%s, %+v", refusal, status)
	}
	if view, err := tuner.Show(started.Id); err != nil || view.Subject.Price == nil {
		t.Fatalf("the tuning here lost its price: %+v, %v", view, err)
	}
}

// Every id crosses as the error it stands for, and one from after this build as a tuning that stands otherwise.
func TestRefusalsCross(t *testing.T) {
	for id, want := range refusals {
		if err := RefusalError(id); !errors.Is(err, want) {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if err := RefusalError("from_later"); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
}
