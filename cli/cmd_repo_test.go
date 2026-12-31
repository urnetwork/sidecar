package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's two repository methods, answering what a test sets and keeping what create was asked.
type testUrRepos struct {
	reply     *sidecar.DaemonGitRepositoriesReply
	made      []*sidecar.DaemonGitRepositoriesCreateParams
	confirmed []bool
}

func newTestUrRepos(t *testing.T, reply *sidecar.DaemonGitRepositoriesReply) (*testUrRepos, func(args ...string) (int, string, string)) {
	t.Helper()
	repos := &testUrRepos{reply: reply}
	daemon := startTestUrMethodsDaemon(t, shortTestDirectory(t), &testUrDaemonTarget{},
		&sidecar.DaemonMethod{Name: sidecar.DaemonMethodGitRepositoriesList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return repos.reply, nil
		}},
		&sidecar.DaemonMethod{Name: sidecar.DaemonMethodGitRepositoriesCreate, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonGitRepositoriesCreateParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			repos.made, repos.confirmed = append(repos.made, params), append(repos.confirmed, call.Confirmed)
			return repos.reply, nil
		}})
	return repos, func(args ...string) (int, string, string) {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		code := cli.main(context.Background(), append([]string{"ur", "repo"}, args...))
		return code, stdout.String(), stderr.String()
	}
}

const testUrRepoAddress = "ur://home/id:0b5e110d-212c-4e70-8f01-6a3d529c7e44"

// create passes the name and the team's switch as they are typed, needs no question, and prints lines a shell takes.
func TestUrRepoCreate(t *testing.T) {
	repository := &sidecar.GitRepositoryView{RepoId: sidecar.NewId(), Name: "my notes", Address: testUrRepoAddress, Folder: "nötes", Own: true, Access: "write"}
	repos, run := newTestUrRepos(t, &sidecar.DaemonGitRepositoriesReply{Repository: repository})
	code, stdout, stderr := run("create", "my notes", "--network=home")
	if code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	want := "made my notes: " + testUrRepoAddress + "\n" +
		"to start in a new folder:\n" +
		"  git clone " + testUrRepoAddress + " 'nötes'\n" +
		"to send a repository you have, in its folder:\n" +
		"  git remote add origin " + testUrRepoAddress + "\n" +
		"  git push -u origin HEAD\n"
	if stdout != want {
		t.Errorf("it prints\n%s\nwant\n%s", stdout, want)
	}
	if made := repos.made[0]; made.Name != "my notes" || made.Network != "home" || made.Team || made.Git || !repos.confirmed[0] {
		t.Errorf("asked %+v, confirmed %v", made, repos.confirmed[0])
	}

	repository.Resumed, repository.Team = true, true
	if _, stdout, _ = run("create", "my notes", "--git", "--team"); !strings.HasPrefix(stdout, "finished my notes: ") || !strings.Contains(stdout, "your team sees it") {
		t.Errorf("finished for the team:\n%s", stdout)
	}
	if !repos.made[1].Team || !repos.made[1].Git {
		t.Error("--team or --git is lost")
	}
	_, stdout, _ = run("create", "my notes", "--json")
	answered := &sidecar.GitRepositoryView{}
	if err := json.Unmarshal([]byte(stdout), answered); err != nil || answered.Address != testUrRepoAddress || !answered.Resumed {
		t.Errorf("--json: %v\n%s", err, stdout)
	}
	repository.Address = ""
	if _, stdout, _ = run("create", "my notes"); strings.Contains(stdout, "git clone") {
		t.Errorf("without an address:\n%s", stdout)
	}
}

// A refusal is the daemon's sentence, with the address of the repository that has the name, and no success.
func TestUrRepoRefused(t *testing.T) {
	repos, run := newTestUrRepos(t, &sidecar.DaemonGitRepositoriesReply{
		Refusal:    &sidecar.GitHostRefusal{Code: sidecar.GitRepositoryCodeTaken, Message: "You already have a repository with this name."},
		Repository: &sidecar.GitRepositoryView{Name: "notes", Address: testUrRepoAddress},
	})
	for _, args := range [][]string{{"create", "notes"}, {"create", "notes", "--json"}} {
		code, stdout, stderr := run(args...)
		if code == urExitOk || stdout != "" || !strings.Contains(stderr, "You already have a repository with this name. Its address: "+testUrRepoAddress) {
			t.Errorf("%v: exit %d\n%s\n%s", args, code, stdout, stderr)
		}
	}
	repos.reply = &sidecar.DaemonGitRepositoriesReply{Refusal: &sidecar.GitHostRefusal{Code: sidecar.GitHostCodeNotEnrolled, Message: "This device isn't set up in the network yet."}}
	if code, _, stderr := run("ls"); code == urExitOk || !strings.Contains(stderr, "isn't set up") {
		t.Errorf("ls: exit %d %s", code, stderr)
	}
}

// ls says of each what a person needs before they use it. A teammate's title can't move the cursor.
func TestUrRepoLs(t *testing.T) {
	nameless := sidecar.NewId()
	repos, run := newTestUrRepos(t, &sidecar.DaemonGitRepositoriesReply{View: &sidecar.GitRepositoriesView{CanMake: true, Repositories: []*sidecar.GitRepositoryView{
		{RepoId: sidecar.NewId(), Name: "it's", Address: testUrRepoAddress, Own: true, Unfinished: true},
		{RepoId: sidecar.NewId(), Name: "notes", Address: testUrRepoAddress, Own: true, Access: "write"},
		{RepoId: sidecar.NewId(), Name: "plans", Own: true, Unfinished: true, Device: "laptop"},
		{RepoId: sidecar.NewId(), Name: "site\x1b[2J\r\u202e", Address: testUrRepoAddress, Team: true, Access: "read"},
		{RepoId: nameless, Address: testUrRepoAddress},
	}}})
	code, stdout, stderr := run("ls")
	if code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	lines := strings.Split(stdout, "\n")
	for i, want := range []string{
		`not finished: ur repo create 'it'\''s' finishes it`, "notes  " + testUrRepoAddress, "plans  being made on laptop",
		"read only, shown to your team", nameless.String() + "  " + testUrRepoAddress + "  this device can't open it", "ur repo create <name> makes one",
	} {
		if len(lines) <= i || !strings.Contains(lines[i], want) {
			t.Errorf("line %d lacks %q:\n%s", i+1, want, stdout)
		}
	}
	if strings.ContainsAny(stdout, "\x1b\r\u202e") {
		t.Errorf("a title reaches the terminal raw: %q", stdout)
	}

	repos.reply = &sidecar.DaemonGitRepositoriesReply{View: &sidecar.GitRepositoriesView{Repositories: []*sidecar.GitRepositoryView{}}}
	if _, stdout, _ = run("ls"); stdout != "no repositories yet\nthis device can't make one: use one of your own devices\n" {
		t.Errorf("an empty list:\n%s", stdout)
	}
	if _, stdout, _ = run("ls", "--json"); !strings.Contains(stdout, `"repositories":[]`) {
		t.Errorf("--json: %s", stdout)
	}
}
