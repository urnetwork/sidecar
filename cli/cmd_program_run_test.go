package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon serving ur program's methods over one saved program, its runs started by the real ProgramRun's checks up to
// the Harness, which this test answers with a run of its own: what each program.run asked, and the run it answered.
type testUrProgramRunDaemon struct {
	program *sidecar.Program
	result  *sidecar.ProgramRunResult

	stateLock sync.Mutex
	asked     []sidecar.ProgramRunArgs
}

// The Harness a run reaches once every input and the manifest pass, which the daemon answers itself.
var errTestUrProgramRunHarness = errors.New("the test's Harness")

// Registers program.show and program.run on daemon, under no harness.
func (self *testUrProgramRunDaemon) register(t *testing.T) func(daemon *sidecar.Daemon) {
	return func(daemon *sidecar.Daemon) {
		version := &sidecar.ProgramVersion{Program: self.program, EntryId: sidecar.NewId(), Source: sidecar.RecordSourceApprover}
		run, err := sidecar.NewProgramRun(&sidecar.ProgramRunSources{
			Program: func(ctx context.Context, id sidecar.Id) (*sidecar.ProgramVersion, error) {
				if id != self.program.Id {
					return nil, sidecar.ErrProgramNotFound
				}
				return version, nil
			},
			Harness: func() (*sidecar.Harness, error) { return nil, errTestUrProgramRunHarness },
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, method := range sidecar.NewDaemonProgramMethods(&sidecar.DaemonProgramArgs{
			List: func(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.ProgramList, error) {
				return sidecar.NewProgramList(&sidecar.ProgramListSources{
					Definitions: func(ctx context.Context) ([]*sidecar.ProgramVersion, error) {
						return []*sidecar.ProgramVersion{version}, nil
					},
					Tagged: func() bool { return false },
				}, nil)
			},
			Run: func(ctx context.Context, call *sidecar.DaemonCall, network string, args *sidecar.ProgramRunArgs) (*sidecar.ProgramRunResult, error) {
				self.stateLock.Lock()
				self.asked = append(self.asked, *args)
				self.stateLock.Unlock()
				result, err := run.Start(ctx, args)
				if errors.Is(err, errTestUrProgramRunHarness) {
					return self.result, nil
				}
				return result, err
			},
			HarnessAncestor: func(ctx context.Context, call *sidecar.DaemonCall) bool { return false },
		}) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// What program.run was asked, in order.
func (self *testUrProgramRunDaemon) calls() []sidecar.ProgramRunArgs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.ProgramRunArgs{}, self.asked...)
}

// ur program run sends each input the program asks for: given with --input, a file input's text read from its path,
// and one not given asked on the terminal with the program's prompt; prints the run as it started, tainted where the
// program is not trusted; and fails, starting nothing, on an input it cannot take, a missing one with no terminal to
// ask, and what the daemon's checks refuse, naming the input.
func TestUrProgramRunInputs(t *testing.T) {
	program := &sidecar.Program{
		Id: sidecar.NewId(), Kind: sidecar.ProgramKindImported, Name: "Weekly report", Entry: "lead", Source: "synthetic",
		Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{Name: "lead", Model: "example-model",
			Profile: sidecar.HarnessProfileLocal, Instructions: "Write the weekly report."}, Role: "Writer"}},
		Inputs: []sidecar.ProgramInput{
			{Name: "goal", Kind: sidecar.ProgramInputText, Prompt: "What should it cover?"},
			{Name: "week", Kind: sidecar.ProgramInputDate, Prompt: "Which week‮?"},
			{Name: "notes", Kind: sidecar.ProgramInputFile, Prompt: "Attach the notes."},
		},
	}
	fake := &testUrProgramRunDaemon{program: program, result: &sidecar.ProgramRunResult{
		Program: program.Id, Agent: sidecar.NewId(), Name: "lead", Run: sidecar.NewId(), Model: "example-model", Tainted: true,
	}}
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, fake.register(t))
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	notes := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notes, []byte("north: 12\nsouth: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tty := &testTty{lines: []string{"2026-12-14"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	id := program.Id.String()
	if code := cli.main(t.Context(), []string{"ur", "program", "run", id, "--deadline=2030-05-02T14:00:00-05:00", "--input=goal=Sales = north", "--input=notes=" + notes}); code != urExitOk {
		t.Fatalf("run exit %d, stderr %q", code, stderr.String())
	}
	calls := fake.calls()
	if len(calls) != 1 || calls[0].Program != program.Id || calls[0].Enclave != "" || !calls[0].Confirmed ||
		!calls[0].Deadline.Equal(time.Date(2030, 5, 2, 19, 0, 0, 0, time.UTC)) ||
		len(calls[0].Inputs) != 3 || calls[0].Inputs["goal"] != "Sales = north" || calls[0].Inputs["week"] != "2026-12-14" ||
		calls[0].Inputs["notes"] != "north: 12\nsouth: 9\n" {
		t.Fatalf("program.run asked %+v", calls)
	}
	if written := tty.written.String(); !strings.Contains(written, "Which week? (week, YYYY-MM-DD): ") || strings.ContainsRune(written, '‮') {
		t.Fatalf("the terminal was asked %q", written)
	}
	want := "Started program " + id + ": agent lead on example-model, run " + fake.result.Run.String() + ".\n" +
		"The program is not trusted, so its run started tainted: every outward action asks you first.\n" +
		"Follow it with ur harness --agent=lead\n"
	if stdout.String() != want {
		t.Fatalf("run printed %q", stdout.String())
	}

	stdout.Reset()
	fake.result.Tainted = false
	if code := cli.main(t.Context(), []string{"ur", "program", "run", id, "--input=goal=Sales", "--input=week=2026-12-07",
		"--input=notes=" + notes, "--json"}); code != urExitOk {
		t.Fatalf("run --json exit %d, stderr %q", code, stderr.String())
	}
	result := &sidecar.ProgramRunResult{}
	if err := json.Unmarshal(stdout.Bytes(), result); err != nil || *result != *fake.result {
		t.Fatalf("run --json printed %s, %v", stdout.String(), err)
	}

	// what fails starts nothing; the daemon's checks name the input
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	for _, c := range []struct {
		args    []string
		message string
		daemon  bool
	}{
		{args: []string{"--deadline=2030-05-02T14:00:00-05:00", "--enclave=build-box"}, message: "--deadline cannot be sent to an enclave"},
		{args: []string{"--input=goal=Sales", "--input=notes=" + notes}, message: "input week is missing (Which week?)"},
		{args: []string{"--input=goal", "--input=week=2026-12-07", "--input=notes=" + notes}, message: "--input takes <name>=<value>"},
		{args: []string{"--input=goal=a", "--input=goal=b", "--input=week=2026-12-07", "--input=notes=" + notes}, message: "given twice"},
		{args: []string{"--input=goal=Sales", "--input=week=2026-12-07", "--input=notes=" + notes + ".absent"}, message: "input notes"},
		{args: []string{"--input=goal=Sales", "--input=week=next week", "--input=notes=" + notes}, message: "input_refused: input week",
			daemon: true},
		{args: []string{"--input=goal=Sales", "--input=week=2026-12-07", "--input=notes=" + notes, "--input=audience=board"},
			message: "input_refused: input audience", daemon: true},
	} {
		stdout.Reset()
		stderr.Reset()
		before := len(fake.calls())
		args := append([]string{"ur", "program", "run", id}, c.args...)
		code := cli.main(t.Context(), args)
		if code == urExitOk || stdout.Len() != 0 || !strings.Contains(stderr.String(), c.message) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", c.args, code, stdout.String(), stderr.String())
		}
		if asked := len(fake.calls()) - before; asked != 0 && !c.daemon || asked != 1 && c.daemon {
			t.Errorf("%v reached program.run %d times", c.args, asked)
		}
	}

	// A remote run reads the same inputs. This daemon has no verified enclave host.
	stdout.Reset()
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "run", id, "--enclave=build-box", "--input=goal=sales", "--input=week=2026-12-14", "--input=notes=" + notes}); code == urExitOk ||
		!strings.Contains(stderr.String(), "not_built") {
		t.Fatalf("run --enclave exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if calls := fake.calls(); calls[len(calls)-1].Enclave != "build-box" || len(calls[len(calls)-1].Inputs) != 3 ||
		calls[len(calls)-1].Inputs["notes"] != "north: 12\nsouth: 9\n" {
		t.Fatalf("program.run asked %+v for a run in an enclave", calls[len(calls)-1])
	}
}
