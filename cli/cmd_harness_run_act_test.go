// ur harness jobs and queued, and a view's /jobs, /stop, /queued and /back, against a daemon that holds two jobs and three messages.
package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

type testUrRunActDaemon struct {
	*testUrHarnessDaemon
	work  *sidecar.HarnessRunWork
	taken map[string]bool
}

func newTestUrRunActDaemon() *testUrRunActDaemon {
	return &testUrRunActDaemon{
		testUrHarnessDaemon: newTestUrHarnessDaemon(),
		work: &sidecar.HarnessRunWork{
			Jobs: []*sidecar.HarnessJobRow{{Job: "j1", Tool: "bash", Status: "running", ElapsedMillis: 61_000}, {Job: "j2", Tool: "fetch", Status: "queued"}},
			Queued: []*sidecar.HarnessQueuedMessage{
				{Id: "m1", How: sidecar.HarnessQueuedSteer, Text: "check\n the \x1blogs", Mine: true},
				{Id: "m2", How: sidecar.HarnessQueuedFollowUp, Text: "then rest", Mine: true},
				{Id: "m3", How: sidecar.HarnessQueuedFollowUp, Text: "from another"},
			},
		},
		taken: map[string]bool{},
	}
}

func (self *testUrRunActDaemon) registerAll(daemon *sidecar.Daemon) {
	self.register(daemon)
	for name, answer := range map[string]func(params *sidecar.HarnessRunActParams) any{
		sidecar.HarnessDaemonMethodJobs: func(params *sidecar.HarnessRunActParams) any { return self.work },
		sidecar.HarnessDaemonMethodJobStop: func(params *sidecar.HarnessRunActParams) any {
			return &sidecar.HarnessRunActReply{State: sidecar.HarnessRunActStopping}
		},
		sidecar.HarnessDaemonMethodTakeBack: func(params *sidecar.HarnessRunActParams) any {
			if self.taken[params.Id] {
				return &sidecar.HarnessRunActReply{State: sidecar.HarnessRunActTaken}
			}
			return &sidecar.HarnessRunActReply{State: sidecar.HarnessRunActReturned, Text: "the text of " + params.Id}
		},
	} {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.record(name, call)
			params := &sidecar.HarnessRunActParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			return answer(params), nil
		}}); err != nil {
			panic(err)
		}
	}
}

func (self *testUrRunActDaemon) idsOf(t *testing.T, method string) string {
	t.Helper()
	ids := []string{}
	for _, call := range self.callsOf(method) {
		params := &sidecar.HarnessRunActParams{}
		if err := json.Unmarshal(call.params, params); err != nil || !call.confirmed {
			t.Fatalf("%s: %+v, %v", method, call, err)
		}
		ids = append(ids, params.Id)
	}
	return strings.Join(ids, " ")
}

// The commands list, stop one job and give one message back, and refuse what is not the person's before anything is asked.
func TestUrHarnessJobsAndQueued(t *testing.T) {
	fake := newTestUrRunActDaemon()
	fake.taken["m1"] = true
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.registerAll)
	for _, test := range []struct {
		args   string
		code   int
		says   []string
		fails  string
		stops  string
		takes  string
		absent string
	}{
		{args: "jobs helper", says: []string{"j1  bash  running  1m1s", "j2  fetch  queued"}},
		{args: "jobs helper stop j2", says: []string{"stopping this job. The run goes on"}, stops: "j2"},
		{args: "queued helper", says: []string{"1  m1  yours  for its next step: check the ", "2  m2  yours  for when it is done: then rest", "3  m3  stays"}, absent: "\x1b"},
		{args: "queued helper back m2", says: []string{"the text of m2"}, takes: "m2"},
		{args: "queued helper back 2", says: []string{"the text of m2"}, takes: "m2 m2"},
		{args: "queued helper back m1", code: urExitFailed, fails: urHarnessTakenWords, takes: "m2 m2 m1"},
		{args: "queued helper back m3", code: urExitFailed, fails: "only words that you wrote yourself", takes: "m2 m2 m1"},
		{args: "queued helper back 9", code: urExitFailed, fails: "no such message is waiting", takes: "m2 m2 m1"},
	} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		code := cli.main(t.Context(), append([]string{"ur", "harness"}, strings.Fields(test.args)...))
		if code != test.code || !strings.Contains(stderr.String(), test.fails) || test.absent != "" && strings.Contains(stdout.String(), test.absent) {
			t.Fatalf("%s: exit %d, %q, %q", test.args, code, stdout.String(), stderr.String())
		}
		for _, says := range test.says {
			if !strings.Contains(stdout.String(), says) {
				t.Errorf("%s lacks %q: %q", test.args, says, stdout.String())
			}
		}
		if test.takes != "" && fake.idsOf(t, sidecar.HarnessDaemonMethodTakeBack) != test.takes || test.stops != "" && fake.idsOf(t, sidecar.HarnessDaemonMethodJobStop) != test.stops {
			t.Errorf("%s stopped %q and took %q back", test.args, fake.idsOf(t, sidecar.HarnessDaemonMethodJobStop), fake.idsOf(t, sidecar.HarnessDaemonMethodTakeBack))
		}
	}
	id := sidecar.NewId()
	queued := []*sidecar.HarnessQueuedMessage{{Id: id.String(), Mine: true}}
	for _, word := range []string{id.String(), sidecar.ToolIdDigits(id.String()), strings.ToUpper(id.String())} {
		if message, err := urHarnessQueuedOf(queued, word); err != nil || message != queued[0] {
			t.Errorf("%s names %v, %v", word, message, err)
		}
	}
}

// In the console a message that came back is the draft, the newest of the person's where none is named, and input that is not the person's
// does neither.
func TestUrHarnessLiveTakesAMessageBack(t *testing.T) {
	fake := newTestUrRunActDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.registerAll)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	view := &urHarnessView{cli: cli, agent: fake.agent, person: true}
	screen := &urHarnessLiveScreen{view: view}
	if err := screen.submit(t.Context(), "/back"); err != nil || screen.returned != "the text of m2" {
		t.Fatalf("it came back as %q, %v", screen.returned, err)
	}
	if err := screen.submit(t.Context(), "/stop j1"); err != nil || screen.returned != "" || fake.idsOf(t, sidecar.HarnessDaemonMethodJobStop) != "j1" {
		t.Fatalf("a stop left %q, %v", screen.returned, err)
	}
	if err := screen.submit(t.Context(), "/stop"); err == nil {
		t.Fatal("a stop of no job was sent")
	}
	if err := screen.submit(t.Context(), "/queued"); err != nil || !strings.Contains(stderr.String(), "then rest") {
		t.Fatalf("the list says %q, %v", stderr.String(), err)
	}
	view.person = false
	if err := screen.submit(t.Context(), "/back 1"); err == nil || fake.idsOf(t, sidecar.HarnessDaemonMethodTakeBack) != "m2" {
		t.Fatalf("other input took a message back: %v", err)
	}
	if prompts := fake.callsOf(sidecar.HarnessDaemonMethodPrompt); len(prompts) != 0 {
		t.Fatalf("a command was sent to the model: %+v", prompts)
	}
}
