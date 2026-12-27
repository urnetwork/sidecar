// A local control socket carrying only synthetic names and queries.
package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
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

// Files that deleted mail alone found stand last, under a line of their own.
func TestUrFindDeletedMail(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodFind, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.FileFindResult{
				Files:   []*sidecar.FileFindMatch{{Path: "lease.pdf", Why: `Dana wrote "the lease" on Dec 1`}},
				Deleted: []*sidecar.FileFindMatch{{Path: "old.pdf", Why: "Dana wrote \"an old\x1b[31m lease\" on Dec 1"}}, DeletedCount: 3,
			}, nil
		}})
		if err != nil {
			panic(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cli.stdout, cli.stderr = stdout, stderr
	if code := testUrRun(cli, "find", "lease"); code != 0 {
		t.Fatalf("exit %d, %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "lease.pdf") || !strings.Contains(lines[0], `Dana wrote "the lease" on Dec 1`) || lines[1] != "From deleted mail:" || !strings.HasPrefix(lines[2], "old.pdf") {
		t.Errorf("it printed %q", lines)
	}
	if strings.Contains(stdout.String(), "\x1b") || !strings.Contains(stderr.String(), "2 more from deleted mail.") {
		t.Errorf("output %q, %q", stdout.String(), stderr.String())
	}
}

// The folder the person is in goes with a find, so its names lead. What the daemon ranks last stands below its count.
func TestUrFindFromHereAndFoldedMatches(t *testing.T) {
	froms := make(chan string, 1)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodFind, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var params struct {
				From string `json:"from"`
			}
			if err := json.Unmarshal(call.Params, &params); err != nil {
				return nil, err
			}
			froms <- params.From
			return &sidecar.FileFindResult{Hidden: 1, Files: []*sidecar.FileFindMatch{{Path: "/w/report.md", Why: "name: report.md"},
				{Path: "/w/node_modules", Kind: "folder", Why: "ignored folder"}, {Path: "/w/.report.md", Folded: true, Why: "name: .report.md"}}}, nil
		}})
		if err != nil {
			panic(err)
		}
	})
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(folder)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cli.stdout, cli.stderr = stdout, stderr
	if code := testUrRun(cli, "find", "report.md"); code != 0 {
		t.Fatalf("find %d, %s", code, stderr.String())
	}
	if from := <-froms; from != filepath.ToSlash(folder) {
		t.Errorf("the find is made from %q, want %q", from, folder)
	}
	want := []string{"/w/report.md — name: report.md", "/w/node_modules/ — ignored folder", "1 hidden", "  /w/.report.md — name: .report.md"}
	if lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n"); !slices.Equal(lines, want) {
		t.Errorf("the find prints %q, want %q", lines, want)
	}
}
