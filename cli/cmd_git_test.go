package cli

// GIT-M13-07's ur git tests (DESIGN-COMPUTE §13.8): ur git sends git's argv as given, flags and all, with its absolute
// working directory to git.run, prints git's stdout and stderr apart and exits with git's status; --network first names
// the network; and ur status's git line shows the unsupported commands' counts, the most asked first, cut at its bound.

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
			if name := params.Args[0]; name == "rebase" || name == "psuh" {
				return &sidecar.DaemonGitRunResult{Stderr: "git: '" + name + "' is not supported by ur git; supported: add\n", ExitCode: 1}, nil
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
	stderr.Reset()
	if code := testUrRun(cli, "git", "psuh"); code != 1 || !strings.HasSuffix(stderr.String(), "\nhint: did you mean ur git push?\n") {
		t.Fatalf("ur git psuh: %d, %q", code, stderr.String())
	}
	fake.params = fake.params[:2]
	// a flag of git's own before any command is git's to answer; help is ur's (help_test.go)
	if code := testUrRun(cli, "git", "--version"); code != 0 || len(fake.params) != 3 || strings.Join(fake.params[2].Args, "|") != "--version" {
		t.Fatalf("ur git --version: %d, %+v", code, fake.params)
	}
}

// ur git's own failure is printed without the Team invite it names.
func TestUrGitErrorPrintsNoInvite(t *testing.T) {
	cli, _, stderr := newTestUrCli(filepath.Join(shortTestDirectory(t), "s"))
	_, bearer, _ := newTestUrTeamInvite(t)
	cli.cwd = func() (string, error) { return "/work/repo", nil }
	cli.spawnDaemon = func(args []string) error { return errors.New("the host refused " + bearer) }
	if code := testUrRun(cli, "git", "status"); code != urExitFailed || !strings.Contains(stderr.String(), "the host refused ") {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), bearer) {
		t.Errorf("ur git printed an invite: %q", stderr.String())
	}
}

func TestUrGitRecordsAnUnavailableWorktreeNetworkInProcessRing(t *testing.T) {
	directory := shortTestDirectory(t)
	settings := sidecar.DefaultSidecarSettings()
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		t.Cleanup(daemon.Close)
		stop, err := startUrSupportLog(daemon, directory, settings, false, true, sidecar.NewNoopLogger())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stop(sidecar.SupportLogStopReasonClosed) })
		instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{
			Backend: sidecar.NewSidecarMemoryBackend(), Settings: settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(instance.Close)
		for _, method := range urGitMethods(&urDaemonNetwork{daemon: daemon, instance: instance}) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	dir := filepath.Join(t.TempDir(), "CANARY-retired-worktree")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fileSystem, closeFileSystem, err := sidecar.NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	missingNetwork := sidecar.NewId().String()
	repo := sidecar.NewId()
	url := (&sidecar.GitRemoteUrl{Network: missingNetwork, RepoId: repo}).String()
	if _, err := sidecar.InitGitRepository(t.Context(), &sidecar.GitInitArgs{FileSystem: fileSystem, Remote: url}); err != nil {
		t.Fatal(err)
	}
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	cli.cwd = func() (string, error) { return dir, nil }
	if code := testUrRun(cli, "git", "fetch", "origin", "CANARY-retired-ref"); code != 128 ||
		stdout.Len() != 0 || !strings.Contains(stderr.String(), "nobody is signed in on this computer yet: run ur login") {
		t.Fatalf("the stale worktree answered %d, %q and %q", code, stdout.String(), stderr.String())
	}
	log, ok := settings.SupportLog.(*sidecar.SupportLog)
	if !ok || log == nil {
		t.Fatal("the daemon did not open its support log")
	}
	bundle, err := log.Bundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, event := range bundle.Document.Events {
		if event.Component != "git" {
			continue
		}
		count++
		if event.Code != "transfer_failed" || event.Severity != "degraded" || len(event.Fields) != 2 ||
			event.Fields["git_operation"] != "fetch" || event.Fields["git_failure"] != "other" {
			t.Fatalf("the unresolved fetch event is %+v", event)
		}
	}
	if count != 1 {
		t.Fatalf("the process ring has %d Git events", count)
	}
	data, err := json.Marshal(bundle.Document)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"CANARY", missingNetwork, repo.String()} {
		if strings.Contains(string(data), private) {
			t.Fatal("the process ring exposed stale-worktree data")
		}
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

// Hands a call each connection only once the time ur has for reaching the daemon has run out, so a call that counts its
// answer to that time is cut on every order. The daemon itself is reached under the test's own context.
func lapseTestUrCallTimeout(t *testing.T, cli *urCli) {
	dial := cli.dialDaemon
	cli.settings.CallTimeout = time.Millisecond
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		client, err := dial(t.Context(), socketPath, hello)
		<-ctx.Done()
		return client, err
	}
}

// A clone or a push that takes longer than a call may take still ends well: only ur's connection is under CallTimeout.
func TestUrGitOutlastsTheCallTimeout(t *testing.T) {
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodGitRun, Long: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.DaemonGitRunResult{Stdout: "pushed\n"}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	lapseTestUrCallTimeout(t, cli)
	cli.cwd = func() (string, error) { return "/work/repo", nil }
	if code := cli.main(t.Context(), []string{"ur", "git", "push"}); code != urExitOk || stdout.String() != "pushed\n" {
		t.Errorf("ur git push: %d, %q, %q", code, stdout.String(), stderr.String())
	}
}
