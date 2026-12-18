// A local control socket carrying only synthetic names and queries.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A word query and a glob keep their distinct forms across the daemon
// boundary, and terminal control characters cannot be rendered.
func TestUrFindGlobsAndWords(t *testing.T) {
	requests := make(chan sidecar.FileFindArgs, 2)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodFind, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args sidecar.FileFindArgs
			if err := json.Unmarshal(call.Params, &args); err != nil {
				return nil, err
			}
			requests <- args
			return &sidecar.FileFindResult{Files: []*sidecar.FileFindMatch{{Path: "notes.md", Why: "name: notes.md\x1b[31m"}}, Remaining: 1}, nil
		}})
		if err != nil {
			panic(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cli.stdout, cli.stderr = stdout, stderr
	if code := testUrRun(cli, "find", "budget", "notes", "--limit", "4", "--everywhere"); code != 0 {
		t.Fatalf("words %d, %s", code, stderr.String())
	}
	if args := <-requests; args.Query != "budget notes" || args.Pattern != "" || !args.Everywhere || args.Limit != 4 {
		t.Fatalf("words %+v", args)
	}
	if code := testUrRun(cli, "find", "*.md"); code != 0 {
		t.Fatalf("glob %d, %s", code, stderr.String())
	}
	if args := <-requests; args.Query != "" || args.Pattern != "*.md" {
		t.Fatalf("glob %+v", args)
	}
	if strings.Contains(stdout.String(), "\x1b") || !strings.Contains(stderr.String(), "Narrow") {
		t.Fatalf("output %q, %q", stdout.String(), stderr.String())
	}
}
