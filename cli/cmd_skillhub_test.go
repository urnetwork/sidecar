package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Each word of ur skillhub calls its method with what was given, and prints what comes back for a person.
func TestUrSkillhub(t *testing.T) {
	yes := true
	status := &sidecar.SkillsView{On: &yes, DefaultOn: false, Own: []string{"our-lamps"}, Library: &sidecar.SkillLibraryStatus{Kept: true, Counter: 3, MadeMillis: 1798459200000, SkillCount: 2233, ByteCount: 52400000}}
	wick := sidecar.SkillFound{Name: "wick", Description: "Trim a wick\x1b[2J", Origin: sidecar.SkillOriginLibrary, Repository: "https://git.example/author/lamps", License: "MIT"}
	for _, one := range []struct {
		args      []string
		method    string
		params    string
		confirmed bool
		reply     any
		printed   string
	}{
		{args: []string{"search", "trim", "a", "lamp"}, method: sidecar.DaemonMethodSkillsFind, params: `{"needed":"trim a lamp","library":true}`, reply: &sidecar.DaemonSkillsFindReply{Found: []*sidecar.SkillFound{&wick}},
			printed: "wick\n  Trim a wick"},
		{args: []string{"search", "zebra"}, method: sidecar.DaemonMethodSkillsFind, params: `{"needed":"zebra","library":true}`, reply: &sidecar.DaemonSkillsFindReply{}, printed: "No skill fits.\n"},
		{args: []string{"show", "wick"}, method: sidecar.DaemonMethodSkillsFind, params: `{"name":"wick","library":true}`, reply: &sidecar.DaemonSkillsFindReply{Opened: &sidecar.SkillContent{SkillFound: wick, File: "SKILL.md", Content: []byte("Trim it.\n"), Files: []string{"run.sh"}}},
			printed: "Trim it.\n\nThe skill's other files, which open with name and file: run.sh\n"},
		{args: []string{"show", "wick", "run.sh"}, method: sidecar.DaemonMethodSkillsFind, params: `{"name":"wick","file":"run.sh","library":true}`, reply: &sidecar.DaemonSkillsFindReply{Opened: &sidecar.SkillContent{SkillFound: wick, File: "run.sh", Content: []byte("echo\x00\n")}}, printed: "echo\x00\n"},
		{args: []string{"get", "wick"}, method: sidecar.DaemonMethodSkillsGet, params: `{"name":"wick"}`, confirmed: true, reply: &wick, printed: "wick is one of your own skills now."},
		{args: []string{"remove", "wick"}, method: sidecar.DaemonMethodSkillsRemove, params: `{"name":"wick"}`, confirmed: true, reply: &wick, printed: "wick is no longer one of your own skills.\n"},
		{args: []string{"off"}, method: sidecar.DaemonMethodSkillsLibrary, params: `{}`, reply: status, printed: "This session:  on\nNew sessions:  off\n"},
		{args: []string{"on", "--default"}, method: sidecar.DaemonMethodSkillsLibrary, params: `{"default":true,"on":true}`, reply: status, printed: "This session:"},
		{args: []string{"status"}, method: sidecar.DaemonMethodSkillsStatus, params: `{}`, reply: status, printed: "This session:  on\nNew sessions:  off\nLibrary:       2233 skills of 2026-12-28, 52 MB\nYour own:      our-lamps\n"},
		{args: []string{"update"}, method: sidecar.DaemonMethodSkillsUpdate, params: `{}`, reply: status, printed: "This session:"},
		{args: []string{"delete"}, method: sidecar.DaemonMethodSkillsKeep, params: `{"kept":false}`, reply: &sidecar.SkillsView{Own: []string{}, Library: &sidecar.SkillLibraryStatus{}}, printed: "New sessions:  off\nLibrary:       not on this device; ur skillhub update gets it\nYour own:      none\n"},
		{args: []string{"status"}, method: sidecar.DaemonMethodSkillsStatus, params: `{}`, reply: &sidecar.SkillsView{Own: []string{}, OwnProblem: "the storage is locked"}, printed: "New sessions:  off\nLibrary:       this device keeps none\nYour own:      can't be read now: the storage is locked\n"},
	} {
		called := 0
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: one.method, Handler: func(_ context.Context, call *sidecar.DaemonCall) (any, error) {
				called += 1
				given, want := map[string]any{}, map[string]any{}
				if json.Unmarshal(call.Params, &given) != nil || json.Unmarshal([]byte(one.params), &want) != nil {
					t.Errorf("params %s", call.Params)
				}
				if got, _ := json.Marshal(given); string(got) != string(mustJson(t, want)) || call.Confirmed != one.confirmed {
					t.Errorf("%v: params %s, want %s, confirmed %t", one.args, got, one.params, call.Confirmed)
				}
				return one.reply, nil
			}}); err != nil {
				t.Fatal(err)
			}
		})
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(t.Context(), append([]string{"ur", "skillhub"}, one.args...)); code != urExitOk || called != 1 || !strings.HasPrefix(stdout.String(), one.printed) || strings.Contains(stdout.String(), "\x1b") {
			t.Errorf("%v: exit %d, %d calls, %q, said %q", one.args, code, called, stdout, stderr)
		}
	}
}

// The first search on a device brings the library and then answers. The next ones ask for nothing more.
func TestUrSkillhubSearchBringsTheLibrary(t *testing.T) {
	calls := []string{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodSkillsFind, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
				calls = append(calls, "find")
				if len(calls) == 1 {
					return &sidecar.DaemonSkillsFindReply{Absent: true}, nil
				}
				return &sidecar.DaemonSkillsFindReply{Found: []*sidecar.SkillFound{{Name: "wick", Description: "Trim a wick", Origin: sidecar.SkillOriginLibrary}}}, nil
			}},
			{Name: sidecar.DaemonMethodSkillsUpdate, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
				calls = append(calls, "update")
				return &sidecar.SkillsView{}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "skillhub", "search", "trim"}); code != urExitOk || strings.Join(calls, " ") != "find update find" ||
		!strings.HasPrefix(stdout.String(), "wick\n") || !strings.Contains(stderr.String(), "Getting SkillHub's library") {
		t.Errorf("exit %d after %v: %q, said %q", code, calls, stdout, stderr)
	}
}
