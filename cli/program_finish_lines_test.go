package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur tells a finished program after any command at a terminal and in ur status, by its name, once: the notice is settled
// only after it was said. A script, an agent and a reason without words settle nothing.
func TestUrTellsWhichProgramsFinished(t *testing.T) {
	networkId, digest, odd := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	waiting := []*sidecar.ProgramFinishNotice{}
	listed := 0
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return map[string]any{"instance": "test", "key_store": "keychain", "networks": []map[string]any{{"network_id": networkId, "state": "open"}}}, nil
			}},
			{Name: sidecar.DaemonMethodApprovalsStanding, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.DaemonStandingApprovalsReply{Reading: &sidecar.StandingApprovalsReading{}}, nil
			}},
			{Name: sidecar.DaemonMethodProgramList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				listed += 1
				return &sidecar.ProgramListView{All: []*sidecar.ProgramListRow{{Id: digest, Name: "Digest\x1b[2J"}}}, nil
			}},
			{Name: sidecar.DaemonMethodProgramFinishes, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramFinishesParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				if params.Network != networkId.String() {
					return nil, errors.New("another network")
				}
				for _, said := range params.Acknowledge {
					waiting = slices.DeleteFunc(waiting, func(notice *sidecar.ProgramFinishNotice) bool { return *notice == *said })
				}
				return &sidecar.DaemonProgramFinishesReply{Finishes: slices.Clone(waiting)}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	terminal, under := true, false
	cli.stdoutIsTerminal = func() bool { return terminal }
	host := newUrUpdateHost()
	host.underHarness = func(ctx context.Context, cli *urCli, settings *urUpdateSettings) (bool, error) { return under, nil }
	cli.updateHost = host
	run := func() string {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(t.Context(), []string{"ur", "approvals", "lasting"}); code != urExitOk {
			t.Fatalf("exit %d: %q", code, stderr)
		}
		return stderr.String()
	}
	if said := run(); said != "" || listed != 0 {
		t.Errorf("nothing finished: %q, %d lists", said, listed)
	}
	waiting = []*sidecar.ProgramFinishNotice{
		{ProgramId: digest, RunId: sidecar.NewId(), Reason: sidecar.ProgramFinishReasonGoalDone},
		{ProgramId: odd, RunId: sidecar.NewId(), Reason: sidecar.ProgramFinishReasonFailed},
		{ProgramId: odd, RunId: sidecar.NewId(), Reason: "of a later version"},
	}
	terminal = false
	if said := run(); said != "" || len(waiting) != 3 {
		t.Errorf("a script: %q, %d wait", said, len(waiting))
	}
	terminal, under = true, true
	if said := run(); said != "" || len(waiting) != 3 {
		t.Errorf("an agent: %q, %d wait", said, len(waiting))
	}
	under = false
	if said, want := run(), "ur: program Digest[2J finished: its goal is done\nur: program "+odd.String()+" failed\n"; said != want || len(waiting) != 1 {
		t.Errorf("a person: %q, not %q, %d wait", said, want, len(waiting))
	}
	if said := run(); said != "" {
		t.Errorf("told twice: %q", said)
	}
	waiting = append(waiting, &sidecar.ProgramFinishNotice{ProgramId: digest, RunId: sidecar.NewId(), Reason: sidecar.ProgramFinishReasonStopped})
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "status"}); code != urExitOk || strings.Count(stdout.String(), "programs:   program Digest[2J stopped\n") != 1 || len(waiting) != 1 {
		t.Errorf("ur status: exit %d, %d wait\n%s", code, len(waiting), stdout)
	}
}
