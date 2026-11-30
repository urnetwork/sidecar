package main

// GIT-M13-07's ur git tests (DESIGN-COMPUTE §13.8): ur git sends git's argv as given, flags and all, with its absolute
// working directory to git.run, prints git's stdout and stderr apart and exits with git's status; --network first names
// the network; and ur status's git line shows the unsupported commands' counts, the most asked first, cut at its bound.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon whose git.run answers as told and records what it was sent.
type testUrGitDaemon struct {
	stateLock sync.Mutex
	params    []*sidecar.DaemonGitRunParams
	counts    []*sidecar.GitUnsupportedCount
}

func (self *testUrGitDaemon) register(daemon *sidecar.Daemon) {
	methods := []*sidecar.DaemonMethod{
		{Name: sidecar.DaemonMethodGitRun, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonGitRunParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			self.params = append(self.params, params)
			self.stateLock.Unlock()
			if params.Args[0] == "rebase" {
				return &sidecar.DaemonGitRunResult{Stderr: "git: 'rebase' is not supported by ur git; supported: add\n", ExitCode: 1}, nil
			}
			return &sidecar.DaemonGitRunResult{Stdout: "On branch main\n", Stderr: "a warning\n", ExitCode: 0}, nil
		}},
		{Name: sidecar.DaemonMethodGitStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.DaemonGitStatusResult{Unsupported: self.counts}, nil
		}},
	}
	for _, method := range methods {
		if err := daemon.RegisterMethod(method); err != nil {
			panic(err)
		}
	}
}

func TestUrGitPassesArgvAndExitStatus(t *testing.T) {
	fake := &testUrGitDaemon{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.cwd = func() (string, error) { return "/work/repo", nil }
	if code := testUrRun(cli, "git", "commit", "-am", "fix the -x flag", "--allow-empty"); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if stdout.String() != "On branch main\n" || stderr.String() != "a warning\n" {
		t.Fatalf("ur git printed %q and %q", stdout.String(), stderr.String())
	}
	if len(fake.params) != 1 || strings.Join(fake.params[0].Args, "|") != "commit|-am|fix the -x flag|--allow-empty" || fake.params[0].Dir != "/work/repo" || fake.params[0].Network != "" {
		t.Fatalf("git.run was sent %+v", fake.params)
	}
	stdout.Reset()
	stderr.Reset()
	if code := testUrRun(cli, "git", "--network=home", "rebase", "-i", "HEAD~2"); code != 1 {
		t.Fatalf("an unsupported command exited %d", code)
	}
	if !strings.Contains(stderr.String(), "not supported by ur git") || fake.params[1].Network != "home" || strings.Join(fake.params[1].Args, "|") != "rebase|-i|HEAD~2" {
		t.Fatalf("ur git --network: %+v, %q", fake.params[1], stderr.String())
	}
	// help and version flags are git's to answer, not ur's
	if code := testUrRun(cli, "git", "-h"); code != 0 || strings.Join(fake.params[2].Args, "|") != "-h" {
		t.Fatalf("ur git -h: %d, %+v", code, fake.params)
	}
}

func TestUrStatusGitLine(t *testing.T) {
	reply := &sidecar.DaemonGitStatusResult{Unsupported: []*sidecar.GitUnsupportedCount{{Name: "rebase", Count: 4}, {Name: "cherry-pick", Count: 1}}}
	if line := formatUrGitStatus(reply, defaultUrGitStatusSettings()); line != "git:        unsupported commands asked for: rebase 4, cherry-pick 1" {
		t.Fatalf("the git line: %q", line)
	}
	if line := formatUrGitStatus(reply, &urGitStatusSettings{NameCount: 1}); line != "git:        unsupported commands asked for: rebase 4, and 1 more" {
		t.Fatalf("the cut git line: %q", line)
	}
	fake := &testUrGitDaemon{counts: reply.Unsupported}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	printUrStatusGit(context.Background(), cli)
	if stdout.String() != "git:        unsupported commands asked for: rebase 4, cherry-pick 1\n" {
		t.Fatalf("ur status printed %q", stdout.String())
	}
	// none counted: nothing printed
	fake.counts = nil
	stdout.Reset()
	printUrStatusGit(context.Background(), cli)
	if stdout.String() != "" {
		t.Fatalf("ur status with no counts printed %q", stdout.String())
	}
}
