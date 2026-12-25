// Every line ur prints for a person goes through the one writer that leaves a terminal's controls out (urCli.printed), and
// a name that holds one can still be confirmed, as it is shown.

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// ur status quotes reasons that other members, services and files gave: at a terminal none of its lines moves the cursor,
// and a pipe gets the text as it is.
func TestUrStatusPrintsNoControlAReasonHolds(t *testing.T) {
	const reason = "refused\x1b[2J\u202e\u009b by its host"
	const shown = "refused[2J by its host"
	for _, terminal := range []bool{true, false} {
		cli, stdout, _ := newTestUrCli("none")
		cli.stdoutIsTerminal = func() bool { return terminal }
		printUrStatus(cli, &urStatusReply{Instance: "default", State: "stopped", Reason: reason})
		printUrTelemetryStatus(cli, &mcp.IngestTelemetryStatus{Port: 4318, Reason: reason})
		printUrCoverageReply(cli, &urStatusCoverageReply{Networks: []*urNetworkCoverage{{NetworkId: sidecar.NewId(), Unknown: reason}, {Lines: []string{reason}}}})
		want := reason
		if terminal {
			want = shown
		}
		if count := strings.Count(stdout.String(), want); count != 4 {
			t.Errorf("terminal %t: %d of 4 lines read %q: %q", terminal, count, want, stdout.String())
		}
		if terminal && strings.ContainsAny(stdout.String(), "\x1b\u202e\u009b") {
			t.Errorf("a line kept a control: %q", stdout.String())
		}
	}
}

// A name a terminal does not show whole is quoted, so it reads as no other name; one it does show stays as it is.
func TestATypedNameIsTheOneShown(t *testing.T) {
	for name, want := range map[string]string{
		"team/plan.md":         "team/plan.md",
		"notes/plan ä.md":      "notes/plan ä.md",
		"team/\x1b[2Kplan.md":  `"team/\x1b[2Kplan.md"`,
		"team/a\nteam/plan.md": `"team/a\nteam/plan.md"`,
		"team/\u202eplan.md":   `"team/\u202eplan.md"`,
		"team/plan.md ":        `"team/plan.md "`,
		"\"a\\x1b\"":           `"\"a\\x1b\""`,
		"":                     `""`,
	} {
		if shown := urTypedName(name); shown != want {
			t.Errorf("%q is shown as %s, not %s", name, shown, want)
		}
	}
}

// A history whose path holds a control is dropped by the name the question shows, and the daemon gets the path itself.
func TestHistoryDropTakesAPathATerminalDoesNotShow(t *testing.T) {
	const path = "notes/\x1b[2Kplan.md"
	confirmed := []string{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodHistoryPreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urHistoryPreviewReply{PreviewIds: []string{"00112233445566778899aabbccddeeff"}, ConfirmText: path}, nil
			}},
			{Name: urMethodHistoryDrop, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urHistoryDropParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				confirmed = append(confirmed, params.ConfirmPath)
				return &urHistoryReply{}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{`"notes/\x1b[2Kplan.md"`}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "history", "drop", sidecar.NewId().String() + ":" + path}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if len(confirmed) != 1 || confirmed[0] != path {
		t.Errorf("the daemon was given %q", confirmed)
	}
	if !strings.Contains(tty.written.String(), `type "notes/\x1b[2Kplan.md" to drop its history: `) {
		t.Errorf("the question reads %q", tty.written.String())
	}
}
