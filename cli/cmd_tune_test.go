// ur tune over a daemon standing in for the tuning methods: what each form asks, what the person reads before a yes, and
// that a no calls nothing.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench/paired"
	"github.com/urnetwork/sidecar/tuning"
)

// What the commands asked of the daemon.
type testUrTuneCalls struct {
	stateLock sync.Mutex
	names     []string
	params    []*tuning.Params
}

// The calls since the last take.
func (self *testUrTuneCalls) take() ([]string, []*tuning.Params) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names, params := self.names, self.params
	self.names, self.params = nil, nil
	return names, params
}

// A daemon that answers each tuning method with what answers holds for it.
func testUrTuneDaemon(t *testing.T, answers map[string]func(params *tuning.Params) any) (*urCli, *testTty, *testUrTuneCalls) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ur-tune-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	calls := &testUrTuneCalls{}
	daemon := startTestUrDaemon(t, dir, func(daemon *sidecar.Daemon) {
		for name, answer := range answers {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: !slices.Contains([]string{tuning.MethodModels, tuning.MethodEstimate, tuning.MethodStatus, tuning.MethodFile}, name),
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					params := &tuning.Params{}
					if err := decodeUrParams(call, params); err != nil {
						return nil, err
					}
					calls.stateLock.Lock()
					calls.names, calls.params = append(calls.names, name), append(calls.params, params)
					calls.stateLock.Unlock()
					return answer(params), nil
				}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	return cli, tty, calls
}

// What a command wrote on stdout since the last time.
func testUrTuneOut(cli *urCli) string {
	out := cli.stdout.(interface {
		String() string
		Reset()
	})
	defer out.Reset()
	return out.String()
}

// TUNE-16. The owner's whole tuning in a terminal: the estimate, the start, the result, the file and its sending, each
// asked for on the terminal, and each with a JSON form of its own type.
func TestUrTune(t *testing.T) {
	id := sidecar.NewId()
	view := &tuning.View{Runs: 288, Tries: 290, SpentNanoUsd: 14_600_000_000, Record: tuning.Record{Id: id, State: tuning.StateDone, Limit: tuning.Limit{NanoUsd: 25_000_000_000},
		Subject: &tuning.Subject{Model: "engy-glm-5.2", Strength: sidecar.HarnessStrengthStrong, Counting: tuning.CountCharged},
		Result:  &tuning.Result{Verdict: paired.Better, Tuned: &tuning.Side{Arm: tuning.Arm{Effort: sidecar.InferEffortMedium}}}}}
	file := &tuning.FileView{Name: "tuning-engy-glm-5.2-2026-12-24.json", Text: `{"schema": "ur-tuning-1"}`, Sha256: "ab", Summary: "Better: medium"}
	estimate := &tuning.EstimateView{Subject: view.Subject, Estimate: &tuning.Estimate{LikelyRuns: 288, MostRuns: 504, LikelyNanoUsd: 15_100_000_000, MostNanoUsd: 26_400_000_000,
		LikelySeconds: 6480, MostSeconds: 11340, Limit: tuning.Limit{NanoUsd: 23_000_000_000}}}
	warned := true
	cli, tty, calls := testUrTuneDaemon(t, map[string]func(params *tuning.Params) any{
		tuning.MethodModels: func(*tuning.Params) any {
			return []*tuning.ModelView{{Model: "engy-glm-5.2", Pays: "balance"}, {Model: "local-small", Pays: "computer", Why: "it calls no tools"}}
		},
		tuning.MethodEstimate: func(*tuning.Params) any { return estimate },
		tuning.MethodStart:    func(*tuning.Params) any { return view },
		tuning.MethodStop:     func(*tuning.Params) any { return view },
		tuning.MethodGo:       func(*tuning.Params) any { return view },
		tuning.MethodUse:      func(*tuning.Params) any { return nil },
		tuning.MethodBack:     func(*tuning.Params) any { return nil },
		tuning.MethodForget:   func(*tuning.Params) any { return nil },
		tuning.MethodStatus: func(*tuning.Params) any {
			return &tuning.StatusView{Revision: 3, Tunings: []*tuning.View{view}, Summaries: map[string]string{id.String(): "Better: medium"}}
		},
		tuning.MethodFile: func(params *tuning.Params) any {
			shown := *file
			if params.WithName {
				shown.Text = `{"schema": "ur-tuning-1", "model": "` + file.OwnName + `"}`
			}
			return &shown
		},
		tuning.MethodSend: func(params *tuning.Params) any {
			if warned && !params.SecretConfirmed {
				return &sidecar.SupportSendAnswer{Refusal: string(sidecar.SupportRefusalSecretWarned), Detail: "a password"}
			}
			return &sidecar.SupportSendAnswer{Result: &sidecar.SupportSendResult{Outcome: sidecar.SupportOutcomeQueued, ClientRef: strings.Repeat("ab", 16)}}
		},
	})
	run := func(want int, answers []string, args ...string) string {
		t.Helper()
		tty.stateLock.Lock()
		tty.lines = answers
		tty.written.Reset()
		tty.stateLock.Unlock()
		if code := cli.main(t.Context(), append([]string{"ur", "tune"}, args...)); code != want {
			t.Fatalf("%q exited %d: %s", args, code, cli.stderr)
		}
		return testUrTuneOut(cli)
	}
	asked := func(want ...string) []*tuning.Params {
		t.Helper()
		names, params := calls.take()
		if !slices.Equal(names, want) {
			t.Fatalf("called %q, not %q", names, want)
		}
		return params
	}

	if out := run(urExitOk, nil, "models"); !strings.Contains(out, "engy-glm-5.2  your compute balance") || !strings.Contains(out, "local-small  can't be tuned: it calls no tools") {
		t.Fatalf("models: %q", out)
	}
	asked(tuning.MethodModels)
	if out := run(urExitOk, nil, "engy-glm-5.2", "--estimate"); !strings.Contains(out, "About $15.10, at most $26.40.") || !strings.Contains(out, "About 2 hours, at most 3 hours.") {
		t.Fatalf("the estimate: %q", out)
	}
	asked(tuning.MethodEstimate)
	if out := run(urExitOk, []string{"n"}, "engy-glm-5.2"); out != "Nothing started.\n" {
		t.Fatalf("a no to the start: %q", out)
	}
	asked(tuning.MethodEstimate)
	if shown := tty.written.String(); !strings.Contains(shown, "About $15.10") || !strings.Contains(shown, "spend at most $23.00?") {
		t.Fatalf("asked without the cost: %q", shown)
	}
	run(urExitOk, []string{"y"}, "engy-glm-5.2", "--limit=25")
	if params := asked(tuning.MethodEstimate, tuning.MethodStart); params[1].Limit == nil || *params[1].Limit != (tuning.Limit{NanoUsd: 25_000_000_000}) || params[1].Model != "engy-glm-5.2" {
		t.Fatalf("%+v", params[1])
	}
	run(urExitOk, []string{"y"}, "engy-glm-5.2")
	if params := asked(tuning.MethodEstimate, tuning.MethodStart); *params[1].Limit != (tuning.Limit{NanoUsd: 23_000_000_000}) {
		t.Fatalf("the suggested limit: %+v", params[1])
	}
	for _, limit := range []string{"--limit=0", "--limit=-3", "--limit=NaN", "--limit=1e9", "--runs=0", "--runs=x"} {
		run(urExitFailed, nil, "engy-glm-5.2", limit)
	}
	asked()

	if out := run(urExitOk, nil, "status", id.String(), "--watch"); !strings.Contains(out, "Better: medium") || !strings.Contains(out, "288 runs, used $14.60 of $25.00.") {
		t.Fatalf("the status: %q", out)
	}
	status := &tuning.StatusView{}
	if out := run(urExitOk, nil, "status", "--json"); jsonUnmarshalStrict([]byte(out), status) != nil || status.Tunings[0].Id != id {
		t.Fatalf("the status as JSON: %q", out)
	}
	asked(tuning.MethodStatus, tuning.MethodStatus)
	run(urExitOk, nil, "stop", id.String())
	if out := run(urExitOk, []string{"n"}, "go", id.String()); out != "Nothing started.\n" {
		t.Fatalf("a no to going on: %q", out)
	}
	run(urExitOk, []string{"y"}, "go", id.String(), "--runs=10")
	if params := asked(tuning.MethodStop, tuning.MethodGo); params[1].Id != id.String() || params[1].Limit.Runs != 10 {
		t.Fatalf("%+v", params[1])
	}
	if out := run(urExitOk, []string{"n"}, "use", id.String()); out != "Nothing changed.\n" {
		t.Fatalf("a no to the settings: %q", out)
	}
	run(urExitOk, []string{"y"}, "use", id.String())
	asked(tuning.MethodStatus, tuning.MethodStatus, tuning.MethodUse)
	if shown := tty.written.String(); !strings.Contains(shown, "medium") {
		t.Fatalf("asked without the settings: %q", shown)
	}
	if out := run(urExitOk, []string{"n"}, "back", "engy-glm-5.2"); out != "Nothing changed.\n" {
		t.Fatalf("a no to the release's settings: %q", out)
	}
	run(urExitOk, []string{"y"}, "back", "engy-glm-5.2")
	if params := asked(tuning.MethodBack); params[0].Model != "engy-glm-5.2" {
		t.Fatalf("%+v", params[0])
	}

	run(urExitOk, []string{"n"}, "send", id.String())
	asked(tuning.MethodFile)
	if shown := tty.written.String(); !strings.Contains(shown, file.Text) || !strings.Contains(shown, file.Name) {
		t.Fatalf("asked without the file: %q", shown)
	}
	run(urExitOk, []string{"y", "n"}, "send", id.String())
	asked(tuning.MethodFile, tuning.MethodSend)
	run(urExitOk, []string{"y", "y"}, "send", id.String(), "--text=From my laptop.")
	if params := asked(tuning.MethodFile, tuning.MethodSend, tuning.MethodSend); !params[2].SecretConfirmed || params[2].Sha256 != "ab" || params[2].Text != "From my laptop." {
		t.Fatalf("%+v", params[2])
	}
	warned = false
	answer := &sidecar.SupportSendAnswer{}
	if out := run(urExitOk, []string{"y"}, "send", id.String(), "--json"); json.Unmarshal([]byte(out), answer) != nil || answer.Result == nil {
		t.Fatalf("sent as JSON: %q", out)
	}
	asked(tuning.MethodFile, tuning.MethodSend)
	// every step that answers something prints it as JSON of its own type, whole, and nothing else
	models := []*tuning.ModelView{{Model: "engy-glm-5.2", Pays: "balance"}, {Model: "local-small", Pays: "computer", Why: "it calls no tools"}}
	listed := &tuning.StatusView{Revision: 3, Tunings: []*tuning.View{view}, Summaries: map[string]string{id.String(): "Better: medium"}}
	for _, step := range []struct {
		args    []string
		answers []string
		read    any
		want    any
	}{
		{args: []string{"models"}, read: &[]*tuning.ModelView{}, want: models},
		{args: []string{"engy-glm-5.2", "--estimate"}, read: &tuning.EstimateView{}, want: estimate},
		{args: []string{"engy-glm-5.2"}, answers: []string{"y"}, read: &tuning.View{}, want: view},
		{args: []string{"stop", id.String()}, read: &tuning.View{}, want: view},
		{args: []string{"go", id.String()}, answers: []string{"y"}, read: &tuning.View{}, want: view},
		{args: []string{"status"}, read: &tuning.StatusView{}, want: listed},
		{args: []string{"show", id.String()}, read: &tuning.StatusView{}, want: listed},
		{args: []string{"send", id.String()}, answers: []string{"y"}, read: &sidecar.SupportSendAnswer{}, want: &sidecar.SupportSendAnswer{Result: &sidecar.SupportSendResult{Outcome: sidecar.SupportOutcomeQueued,
			ClientRef: "abababab-abab-abab-abab-abababababab"}}},
	} {
		out := run(urExitOk, step.answers, append(step.args, "--json")...)
		if err := jsonUnmarshalStrict([]byte(out), step.read); err != nil {
			t.Fatalf("%q as JSON: %v: %q", step.args, err, out)
		}
		read, readErr := json.Marshal(step.read)
		want, wantErr := json.Marshal(step.want)
		if readErr != nil || wantErr != nil || !bytes.Equal(read, want) {
			t.Errorf("%q as JSON says %s, not %s: %v, %v", step.args, read, want, readErr, wantErr)
		}
	}
	calls.take()
	path := filepath.Join(t.TempDir(), "result.json")
	run(urExitOk, nil, "send", id.String(), "--out="+path)
	if data, err := os.ReadFile(path); err != nil || string(data) != file.Text {
		t.Fatalf("written %q, %v", data, err)
	}
	asked(tuning.MethodFile)
	// a name that isn't in our list is asked for by itself, and stays out without a yes
	file.OwnName = "acme-llama"
	run(urExitOk, []string{"n", "y"}, "send", id.String())
	if params := asked(tuning.MethodFile, tuning.MethodSend); params[1].WithName {
		t.Fatalf("%+v", params[1])
	}
	if shown := tty.written.String(); !strings.Contains(shown, "This name goes with the result: acme-llama") || !strings.Contains(shown, file.Text) {
		t.Fatalf("asked without the name: %q", shown)
	}
	run(urExitOk, []string{"y", "y"}, "send", id.String())
	if params := asked(tuning.MethodFile, tuning.MethodFile, tuning.MethodSend); !params[1].WithName || !params[2].WithName {
		t.Fatalf("%+v", params[2])
	}
	if shown := tty.written.String(); !strings.Contains(shown, `"model": "acme-llama"`) {
		t.Fatalf("sent another file than was shown: %q", shown)
	}
	if out := run(urExitOk, []string{"n"}, "forget", id.String()); out != "Nothing removed.\n" {
		t.Fatalf("a no to the removal: %q", out)
	}
	if out := run(urExitOk, []string{"y"}, "forget", id.String()); out != "Removed.\n" {
		t.Fatalf("the removal: %q", out)
	}
	asked(tuning.MethodForget)
}

// A person's own settings are named beside the release's wherever a model's settings are listed, with the way back, and
// so is why they don't count.
func TestUrTunedLine(t *testing.T) {
	row := &sidecar.HarnessTunedView{Model: "engy-glm-5.2", HarnessTunedRow: &sidecar.HarnessTunedRow{MeasuredOn: "2026-12-24",
		Settings: sidecar.HarnessTunedSettings{Effort: sidecar.InferEffortMedium, Guards: sidecar.HarnessSwitchOff, ParseGates: sidecar.HarnessSwitchOn}}}
	listing := &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{{Name: "engy-glm-5.2-high", Signed: true, Tuned: row}}}
	if lines := urModelsListingLines(listing); !slices.Contains(lines, "    yours, tuned 2026-12-24: effort: medium, stop when it repeats itself: off, refuse edits that break a file: on. Go back: ur tune back engy-glm-5.2") {
		t.Fatalf("%q", lines)
	}
	row.Stale = sidecar.HarnessTunedStaleRelease
	if line := urTunedLine(row); !strings.HasPrefix(line, "yours no longer fit, so the release's settings are used.") {
		t.Fatalf("%q", line)
	}
	row.Stale = sidecar.HarnessTunedStaleDevice
	if line := urTunedLine(row); !strings.Contains(line, "last changed on a device that can no longer change them") {
		t.Fatalf("%q", line)
	}
	row.Stale = sidecar.HarnessTunedStaleOther
	if line := urTunedLine(row); !strings.Contains(line, "last changed by something other than your devices") {
		t.Fatalf("%q", line)
	}
}

// TUNE-14. What ur says once where the person's own settings ended: for which model, that the release's are used, and how to
// tune again where a tuning would help.
func TestUrTunedEndText(t *testing.T) {
	if text := urTunedEndText(nil); text != "" {
		t.Errorf("none ended: %q", text)
	}
	for stale, want := range map[sidecar.HarnessTunedStale]string{
		sidecar.HarnessTunedStaleModel:   "Your settings for engy-glm-5.2 no longer fit this version. The release's settings are used again. Tune again: ur tune engy-glm-5.2",
		sidecar.HarnessTunedStaleRelease: "Your settings for engy-glm-5.2 no longer fit this version. The release's settings are used again. Tune again: ur tune engy-glm-5.2",
		sidecar.HarnessTunedStaleHarness: "Your settings for engy-glm-5.2 no longer fit this version. The release's settings are used again. Tune again: ur tune engy-glm-5.2",
		sidecar.HarnessTunedStaleDevice:  "Your settings for engy-glm-5.2 were last changed on a device that can no longer change them. The release's settings are used.",
		sidecar.HarnessTunedStaleOther:   "Your settings for engy-glm-5.2 were last changed by something other than your devices. The release's settings are used.",
	} {
		if text := urTunedEndText(&sidecar.HarnessTunedEnd{Model: "engy-glm-5.2", Stale: stale}); text != want {
			t.Errorf("%s: %q", stale, text)
		}
	}
}

// TUNE-14. A person's line view asks the daemon whether their own settings ended, and shows it once. One with no person at it,
// or with JSON for a program, doesn't ask, so the news waits for one that shows it.
func TestUrHarnessTellsThatTunedSettingsEnded(t *testing.T) {
	for _, test := range []struct {
		name   string
		args   []string
		person bool
		prompt bool
		tells  bool
	}{
		{name: "a person", args: []string{"ur", "harness"}, person: true, tells: true},
		{name: "a person with JSON", args: []string{"ur", "harness", "--json"}, person: true},
		{name: "a person's one prompt", args: []string{"ur", "harness", "what is due"}, person: true, prompt: true, tells: true},
		{name: "a person's one prompt with JSON", args: []string{"ur", "harness", "--json", "what is due"}, person: true, prompt: true},
		{name: "no terminal", args: []string{"ur", "harness"}, prompt: true},
	} {
		t.Log(test.name)
		func() {
			fake := newTestUrHarnessDaemon()
			daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
			cli, stdout, stderr := newTestUrCli(daemon.socketPath)
			if test.tells {
				fake.agent.TunedEnd = &sidecar.HarnessTunedEnd{Model: "engy-glm-5.2", Stale: sidecar.HarnessTunedStaleRelease}
			}
			tty := &testUrHarnessTty{lines: make(chan string, 1)}
			tty.lines <- "/quit"
			cli.openTty = func() (urTty, error) { return tty, nil }
			if !test.person {
				cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
				cli.stdin = strings.NewReader("What is due?\n")
			}
			if test.prompt {
				cli.typedHere = func(words ...string) (typed bool, foreground bool) { return test.person, test.person }
				cli.stdinIsTerminal = func() bool { return test.person }
				cli.stderrIsTerminal = func() bool { return test.person }
				fake.queue(1, false, `{"type":"agent_settled","agent":"`+fake.agent.Agent+`","seq":1,"aborted":false,"stopReason":"ended"}`)
			}
			if code := cli.main(t.Context(), test.args); code != urExitOk {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			agents := fake.callsOf(sidecar.HarnessDaemonMethodAgent)
			params := &sidecar.HarnessAgentParams{}
			if len(agents) != 1 || json.Unmarshal(agents[0].params, params) != nil || params.TellTunedEnd != test.tells {
				t.Fatalf("asked with %+v", agents)
			}
			want := 0
			if test.tells {
				want = 1
			}
			if count := strings.Count(stdout.String()+stderr.String(), "Your settings for engy-glm-5.2 no longer fit this version."); count != want {
				t.Fatalf("said %d times: %q %q", count, stdout, stderr)
			}
		}()
	}
}
