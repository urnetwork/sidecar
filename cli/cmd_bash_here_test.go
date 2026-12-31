package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
)

// A daemon with two repos in memory, and what a script saved.
type testScriptDaemon struct {
	stateLock sync.Mutex
	notes     sidecar.Id
	files     map[string]string
	version   uint64
	saves     []*sidecar.ScriptSaveParams
	methods   []string
	// plum is written with git: where its working copy goes, and what git was run with there.
	copy   string
	copied bool
	gits   []string
	// Where what stood there before is, once, "" for nothing.
	kept string
	// What scripts asked for in vain.
	missing []string
}

func startTestScriptDaemon(t *testing.T) (*testScriptDaemon, string) {
	t.Helper()
	script := &testScriptDaemon{copy: filepath.Join(t.TempDir(), "copy"), notes: sidecar.NewId(), version: 1, files: map[string]string{"todo.md": "fix the gate\n", "2026/may.md": "Plum Ltd\n"}}
	plum := sidecar.NewId()
	serve := func(name string, answer func(params json.RawMessage) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Handler: func(_ context.Context, call *sidecar.DaemonCall) (any, error) {
			script.stateLock.Lock()
			defer script.stateLock.Unlock()
			script.methods = append(script.methods, name)
			return answer(call.Params)
		}}
	}
	place := func(params json.RawMessage) (*sidecar.ScriptPlace, error) {
		place := &sidecar.ScriptPlace{}
		if err := json.Unmarshal(params, place); err != nil {
			return nil, err
		}
		if place.RepoId != script.notes {
			// plum has no file by these names
			place.Path = "none/" + place.Path
		}
		return place, nil
	}
	absent := &sidecar.ScriptRefusal{Kind: sidecar.ScriptAbsent}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			serve(sidecar.DaemonMethodScriptRepos, func(json.RawMessage) (any, error) {
				return &sidecar.ScriptReposReply{Repos: []*sidecar.ScriptRepo{{RepoId: script.notes, Name: "notes", Url: "ur://plum-home/id:" + script.notes.String()}, {RepoId: plum, Name: "plum", Git: true, Url: "ur://plum-home/id:" + plum.String()}}}, nil
			}),
			serve(sidecar.DaemonMethodScriptList, func(params json.RawMessage) (any, error) {
				at := &sidecar.ScriptPlace{}
				if err := json.Unmarshal(params, at); err != nil {
					return nil, err
				}
				if at.RepoId == plum {
					return &sidecar.ScriptListReply{Entries: []*sidecar.ScriptEntry{{Name: ".git", Folder: true, Generated: true}}}, nil
				}
				names := map[string]bool{}
				for name := range script.files {
					if rest, ok := strings.CutPrefix("/"+name, strings.TrimSuffix("/"+at.Path, "/")+"/"); ok {
						child, _, folder := strings.Cut(rest, "/")
						names[child] = folder
					}
				}
				if len(names) == 0 {
					return &sidecar.ScriptListReply{Refusal: absent}, nil
				}
				reply := &sidecar.ScriptListReply{}
				for name, folder := range names {
					reply.Entries = append(reply.Entries, &sidecar.ScriptEntry{Name: name, Folder: folder})
				}
				return reply, nil
			}),
			serve(sidecar.DaemonMethodScriptStat, func(params json.RawMessage) (any, error) {
				at, err := place(params)
				if err != nil {
					return nil, err
				}
				content, ok := script.files[at.Path]
				if !ok {
					return &sidecar.ScriptStatReply{Refusal: absent}, nil
				}
				return &sidecar.ScriptStatReply{Version: &sidecar.ScriptVersion{Version: script.version, ByteCount: int64(len(content))}}, nil
			}),
			serve(sidecar.DaemonMethodScriptRead, func(params json.RawMessage) (any, error) {
				read := &sidecar.ScriptReadParams{}
				if err := json.Unmarshal(params, read); err != nil {
					return nil, err
				}
				content, ok := script.files[read.Path]
				if !ok {
					return &sidecar.ScriptReadReply{Refusal: absent}, nil
				}
				// five bytes to a part
				part := content[read.Offset:min(int(read.Offset)+5, len(content))]
				return &sidecar.ScriptReadReply{Version: &sidecar.ScriptVersion{Version: script.version, ByteCount: int64(len(content))}, Content: []byte(part)}, nil
			}),
			serve(sidecar.DaemonMethodScriptSave, func(params json.RawMessage) (any, error) {
				save := &sidecar.ScriptSaveParams{}
				if err := json.Unmarshal(params, save); err != nil {
					return nil, err
				}
				if save.RepoId == plum && !script.copied {
					return &sidecar.ScriptSaveReply{Refusal: &sidecar.ScriptRefusal{Kind: sidecar.ScriptUncopied}}, nil
				}
				script.version += 1
				script.saves = append(script.saves, save)
				reply := &sidecar.ScriptSaveReply{}
				for _, change := range save.Changes {
					if change.Path == "refused" {
						return &sidecar.ScriptSaveReply{Refusal: &sidecar.ScriptRefusal{Kind: sidecar.ScriptDenied, Path: change.Path, Text: "not here"}}, nil
					}
					delete(script.files, change.Path)
					if !change.Remove {
						script.files[change.Path] = string(change.Content)
					}
					reply.Versions = append(reply.Versions, &sidecar.ScriptVersion{Version: script.version})
				}
				return reply, nil
			}),
			serve(sidecar.DaemonMethodScriptCopy, func(json.RawMessage) (any, error) {
				reply := &sidecar.ScriptCopyReply{Directory: script.copy, Clone: !script.copied, Kept: script.kept}
				script.kept = ""
				return reply, nil
			}),
			serve(sidecar.DaemonMethodGitRun, func(params json.RawMessage) (any, error) {
				run := &sidecar.DaemonGitRunParams{}
				if err := json.Unmarshal(params, run); err != nil {
					return nil, err
				}
				script.gits = append(script.gits, strings.Join(run.Args, " "))
				if run.Args[0] == "clone" {
					script.copied = true
				}
				return &sidecar.DaemonGitRunResult{Stdout: "in " + run.Dir + "\n"}, nil
			}),
			serve(sidecar.DaemonMethodBashMissingNote, func(params json.RawMessage) (any, error) {
				note := &sidecar.DaemonBashMissingNoteParams{}
				if err := json.Unmarshal(params, note); err != nil {
					return nil, err
				}
				script.missing = append(script.missing, note.Names...)
				return &sidecar.DaemonBashMissingNoteReply{}, nil
			}),
			serve(urMethodIdList, func(json.RawMessage) (any, error) {
				return &urIdListReply{Addresses: []*urIdAddress{{Address: "sam@plum.example"}}}, nil
			}),
			serve(urMethodBurnerList, func(json.RawMessage) (any, error) { return &urBurnerListReply{}, nil }),
			serve(urMethodMailList, func(json.RawMessage) (any, error) {
				return &sidecar.MailInboxPage{Messages: []*sidecar.MailInboxMessage{
					{Id: "202612/two", TimeMillis: 1798459200000, From: "ines@plum.example", Subject: "Re: Saturday", ThreadKey: "t1", ByteCount: 10},
					{Id: "202612/one", TimeMillis: 1798372800000, From: "sam@plum.example", Subject: "Saturday", ThreadKey: "t1", ByteCount: 10},
				}}, nil
			}),
			serve(sidecar.DaemonMethodShareList, func(json.RawMessage) (any, error) { return nil, errors.New("shares were asked for") }),
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	return script, daemon.socketPath
}

// ur bash runs a script here: over the network's files through the daemon, over its own folder as /tmp, and with ur's
// commands by their plain names.
func TestUrBashHere(t *testing.T) {
	for _, one := range []struct {
		args   []string
		stdin  string
		stdout string
		stderr string
		code   int
		saves  int
	}{
		{args: []string{"cat /evs/notes/todo.md; ls /evs; ls /evs/notes"}, stdout: "fix the gate\nmail\nnotes\nplum\n2026\ntodo.md\n"},
		{args: []string{"-c", `echo "$0 $1 $#"`, "me", "x y"}, stdout: "me x y 1\n"},
		{args: []string{`echo "$1"`, "x y"}, stdout: "x y\n"},
		{stdin: "echo from stdin; cat /evs/notes/2026/may.md", stdout: "from stdin\nPlum Ltd\n"},
		{args: []string{"tr a-z A-Z > /evs/notes/new; cat /evs/notes/new"}, stdin: "piped\n", stdout: "PIPED\n", saves: 1},
		{args: []string{"buffer; for i in 1 2 3; do echo $i > /evs/notes/$i; done; rm /evs/notes/todo.md; sync; ls /evs/notes"}, stdout: "1\n2\n2026\n3\n", saves: 1},
		{args: []string{"echo x > /evs/notes/refused; echo $?"}, stdout: "1\n", stderr: "bash: line 1: /evs/notes/refused: not here\n", saves: 1},
		{args: []string{"mkdir /evs/notes/x; mv /evs/notes/todo.md /evs/notes/y/z"}, code: 1, stderr: "mv: cannot move '/evs/notes/todo.md' to '/evs/notes/y/z': No such file or directory\nbash: the folder /evs/notes/y isn't there\n" +
			"bash: the folder /evs/notes/x is empty: it is there for this script, and stays once a file is in it\n"},
		{args: []string{"ls /evs/mail/sam@plum.example"}, stdout: "20261227-saturday\n"},
		{args: []string{"echo x > /tmp/made; cat /tmp/made; cat /etc/hosts"}, stdout: "x\n", stderr: "cat: /etc/hosts: No such file or directory\n", code: 1},
		{args: []string{"share; ur share"}, stderr: "ur share: shares were asked for\nur share: shares were asked for\n", code: 1},
		{args: []string{"python3 x.py"}, stderr: "bash: line 1: python3: command not found\nur bash starts no program; ur bash --enclave runs one on a machine of yours\n", code: 127},
		{args: []string{"ur hook"}, stderr: "ur: hook isn't for a script\n", code: 1},
		{args: []string{"read < ⟦ask:text:Demo⟧"}, stderr: "ur bash: a value that only you type goes to an enclave; use ur bash --enclave\n", code: urExitUsage},
		{args: []string{"./none.sh"}, stderr: "ur bash: ./none.sh: no such file\n", code: urExitUsage},
		{args: []string{"--nosuch", "x"}, stderr: "ur bash: no option --nosuch" + testUrBashUsage(), code: urExitUsage},
	} {
		daemon, socketPath := startTestScriptDaemon(t)
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.stdin = strings.NewReader(one.stdin)
		code := cli.main(t.Context(), append([]string{"ur", "bash"}, one.args...))
		if code != one.code || stdout.String() != one.stdout || stderr.String() != one.stderr || len(daemon.saves) != one.saves {
			t.Errorf("%q\nexit %d, want %d, %d saves, want %d\n got %q\nwant %q\nsaid %q\nwant %q", one.args, code, one.code, len(daemon.saves), one.saves, stdout, one.stdout, stderr, one.stderr)
		}
	}
}

// SHL-24. A script that an agent started reads the file that a command writes, and says by which sign it went. A person's finds
// it emptied, as in bash, and is told why.
func TestUrBashReadsAFileFirstForAnAgent(t *testing.T) {
	const script = "printf 'oar\\nnet\\n' > /tmp/a; sort /tmp/a > /tmp/a; cat /tmp/a"
	for _, one := range []struct {
		mark   string
		stdout string
		stderr string
	}{
		{stderr: "bash: /tmp/a was emptied before sort read it, since > empties its file first: write to another file, then mv that one over it\n"},
		{mark: "CODEX_THREAD_ID", stdout: "net\noar\n", stderr: "bash: read /tmp/a before writing it\nbash: a command reads the file that it writes here, since CODEX_THREAD_ID is set, so an agent " +
			"started what this command runs in; if you typed it yourself, run it in a terminal you opened yourself\n"},
	} {
		_, socketPath := startTestScriptDaemon(t)
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.getenv = func(name string) string {
			if name == one.mark {
				return "1"
			}
			return ""
		}
		if code := cli.main(t.Context(), []string{"ur", "bash", script}); code != 0 || stdout.String() != one.stdout || stderr.String() != one.stderr {
			t.Errorf("%q: exit %d, %q\n%s", one.mark, code, stdout, stderr)
		}
	}
}

// SHL-23. A script that an agent gives, as a word or on standard input, replaces whole numbers and says so with the sign it
// went by. One in a file has the real sed, as a person's has and one whose starters don't read.
func TestUrBashReplacesWholeNumbersForAnAgent(t *testing.T) {
	const script = "printf 'oar 4\\noar 41\\n' > /tmp/a; sed -i 's/oar 4/net 9/' /tmp/a; cat /tmp/a"
	const left = "bash: 1 place was left as it was, since the number in \"oar 4\" is part of a longer one there:\n  /tmp/a:2  \"oar 41\"\n" +
		"  if it was meant too, this makes \"net 91\" of it: sed -i 's/oar [4]/net 9/' /tmp/a\nbash: a number is replaced whole here, since "
	for name, one := range map[string]struct {
		mark      string
		processes []string
		sign      string
	}{
		"a person":       {processes: []string{"ur", "zsh", "terminal", "init"}},
		"nobody can say": {},
		"a mark":         {mark: "CODEX_THREAD_ID", processes: []string{"ur", "zsh", "init"}, sign: "CODEX_THREAD_ID is set, so an agent started what this command runs in"},
		"a program":      {processes: []string{"ur", "zsh", "claude", "terminal", "init"}, sign: "claude started what this command runs in"},
	} {
		_, socketPath := startTestScriptDaemon(t)
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.settings.ScriptProcesses = testRootedProcesses{&testCallerProcesses{pid: cli.pid, names: one.processes}}
		cli.getenv = func(name string) string {
			if name == one.mark {
				return "1"
			}
			return ""
		}
		wantOut, wantErr := "net 9\nnet 91\n", ""
		if one.sign != "" {
			wantOut, wantErr = "net 9\noar 41\n", left+one.sign+"; if you typed it yourself, run it in a terminal you opened yourself\n"
		}
		if code := cli.main(t.Context(), []string{"ur", "bash", script}); code != 0 || stdout.String() != wantOut || stderr.String() != wantErr {
			t.Errorf("%s: exit %d, %q\n%s\nwant\n%s", name, code, stdout, stderr, wantErr)
		}
		stdout.Reset()
		stderr.Reset()
		cli.stdin = strings.NewReader(script + "\n")
		if code := cli.main(t.Context(), []string{"ur", "bash"}); code != 0 || stdout.String() != wantOut || stderr.String() != wantErr {
			t.Errorf("%s, on standard input: exit %d, %q\n%s\nwant\n%s", name, code, stdout, stderr, wantErr)
		}
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(t.Context(), []string{"ur", "bash", testScriptFile(t, script)}); code != 0 || stdout.String() != "net 9\nnet 91\n" || stderr.Len() != 0 {
			t.Errorf("%s, in a file: exit %d, %q\n%s", name, code, stdout, stderr)
		}
		code := cli.main(t.Context(), []string{"ur", "bash", "printf 'oar 4\\noar 41\\n' > /tmp/b; grep 'oar 4' /tmp/b"})
		if said := strings.Contains(stderr.String(), "bash: 1 of the 2 lines has the number only as part of a longer one. Without them: grep -w 'oar 4' /tmp/b\n"); code != 0 || said != (one.sign != "") {
			t.Errorf("%s: a search said %q", name, stderr)
		}
	}
}

func testScriptFile(t *testing.T, script string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "mend.sh")
	if err := os.WriteFile(name, []byte(script+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// SHL-23. In an agent's session a line of the network that would become the one beside it stays, with the two commands that go
// on, and each does what its words say. One that becomes another item is changed, and said. A person's has the real sed, and so
// has a script file.
func TestUrBashLooksAtAnAgentsChangeFirst(t *testing.T) {
	const plan, both = "# Boat\n\n- Tar the hull\n- Mend the net\n", "- Mend the net"
	const sign = "bash: a change is looked at first here, since CODEX_THREAD_ID is set, so an agent started what this command runs in; if you typed it yourself, run it in a terminal you opened yourself\n"
	run := func(isAgent bool, stdin string, words ...string) (code int, plan string, stderr string) {
		daemon, socketPath := startTestScriptDaemon(t)
		daemon.files["plan.md"] = "# Boat\n\n- Tar the hull\n- Mend the net\n"
		cli, _, errors := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.getenv = func(name string) string {
			if isAgent && name == "CODEX_THREAD_ID" {
				return "1"
			}
			return ""
		}
		cli.stdin = strings.NewReader(stdin)
		code = cli.main(t.Context(), append([]string{"ur", "bash"}, words...))
		return code, daemon.files["plan.md"], errors.String()
	}
	const twice, another = "sed -i 's/- Tar.*/- Mend the net/' /evs/notes/plan.md", "sed -i 's/- Tar.*/- Buy rope/' /evs/notes/plan.md"
	out, again := "sed -i '/^- Tar the hull$/d' /evs/notes/plan.md", `sed -i '/^- Tar the hull$/c\- Mend the net' /evs/notes/plan.md`
	const back = `grep -qxF -e '- Tar the hull' /evs/notes/plan.md || sed -i '/^- Buy rope$/i\- Tar the hull' /evs/notes/plan.md`
	want := `bash: /evs/notes/plan.md wasn't changed: line 3, "- Tar the hull", would say the same as line 4, "- Mend the net", which then stands there twice` +
		"\nTo take line 3 out: " + out + "\nTo have the other one twice all the same: " + again + "\n"
	const made = "sed 's/- Tar.*/- Mend the net/' /evs/notes/plan.md > /tmp/plan; "
	for _, script := range []string{
		twice, made + "mv /tmp/plan /evs/notes/plan.md", made + "cp /tmp/plan /evs/notes/plan.md", made + "cat /tmp/plan > /evs/notes/plan.md",
		`awk '{sub(/- Tar.*/, "- Mend the net")} 1' /evs/notes/plan.md > /tmp/plan; tee /evs/notes/plan.md < /tmp/plan > /dev/null`,
	} {
		if code, held, said := run(true, "", script); code == 0 || held != plan || !strings.HasPrefix(said, want) || !strings.HasSuffix(said, sign) {
			t.Errorf("%s: exit %d, %q\n%s\nwant\n%s", script, code, held, said, want+sign)
		}
	}
	if code, held, said := run(true, twice+"\n"); code == 0 || held != plan || !strings.HasPrefix(said, want) || !strings.HasSuffix(said, sign) {
		t.Errorf("on standard input: exit %d, %q\n%s\nwant\n%s", code, held, said, want+sign)
	}
	if code, held, said := run(true, "", testScriptFile(t, twice)); code != 0 || held != strings.Replace(plan, "- Tar the hull", both, 1) || said != "" {
		t.Errorf("in a file: exit %d, %q\n%s", code, held, said)
	}
	for _, one := range []struct {
		script  string
		isAgent bool
		want    string
		said    string
	}{
		{script: out, isAgent: true, want: strings.Replace(plan, "- Tar the hull\n", "", 1)},
		{script: again, isAgent: true, want: strings.Replace(plan, "- Tar the hull", both, 1)},
		{script: another, isAgent: true, want: strings.Replace(plan, "Tar the hull", "Buy rope", 1),
			said: `bash: line 3 of /evs/notes/plan.md, "- Tar the hull", was replaced by one that has no word of it. If it was to stay: ` + back + "\n" + sign},
		{script: another + "; " + back + "; " + back, isAgent: true, want: strings.Replace(plan, "hull\n", "hull\n- Buy rope\n", 1),
			said: `bash: line 3 of /evs/notes/plan.md, "- Tar the hull", was replaced by one that has no word of it. If it was to stay: ` + back + "\n" + sign},
		{script: twice, want: strings.Replace(plan, "- Tar the hull", both, 1)},
		{script: another, want: strings.Replace(plan, "Tar the hull", "Buy rope", 1)},
	} {
		if code, held, said := run(one.isAgent, "", one.script); code != 0 || held != one.want || said != one.said {
			t.Errorf("%s, an agent %t: exit %d, %q\n%s\nwant %q\n%s", one.script, one.isAgent, code, held, said, one.want, one.said)
		}
	}
}

// A chain that ends at a process without a parent.
type testRootedProcesses struct{ *testCallerProcesses }

func (self testRootedProcesses) Process(pid int) (*sidecar.ProcessInfo, error) {
	info, err := self.testCallerProcesses.Process(pid)
	if err == nil && pid == self.pid+len(self.names)-1 {
		info.ParentPid = 0
	}
	return info, err
}

// git works in a repository's folder: the first change or git command makes it a working copy, whose changes stay there
// until git pushes them. A folder that saves each change says so of a commit, and shows its history.
func TestUrBashGitInAFolder(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		says   string
		gits   string
		saves  int
		kept   string
	}{
		{script: "cd /evs/plum; echo x > a; echo y > b; git add a b; git commit -m 'Two files'", saves: 2, stdout: "in /evs/plum\nin /evs/plum\n",
			says: "bash: /evs/plum is a Git repository: its changes stay on this device until git -C /evs/plum add -A, git -C /evs/plum commit -m \"...\" and git -C /evs/plum push\n", gits: "clone URL copy|add a b|commit -m Two files"},
		{script: "git -C /evs/plum log /evs/plum/src", stdout: "in /evs/plum\n", gits: "clone URL copy|log src"},
		{script: "git -C /evs/plum log; git -C /evs/plum status", kept: "/var/old copies/plum", stdout: "in /evs/plum\nin /evs/plum\n", gits: "clone URL copy|log|status",
			says: "bash: git writes this repository now. What was kept of it here before is in '/var/old copies/plum'\n"},
		{script: "cd /evs/notes; git commit -am x", says: "bash: /evs/notes saves each file as it is written, so nothing is left to commit: git log shows each save\n"},
		{script: "cd /evs/notes; git add -A && git commit -qm x && git push && echo went on", stdout: "went on\n", says: "bash: /evs/notes saves each file as it is written, so nothing is left to add: git log shows each save\n" +
			"bash: /evs/notes saves each file as it is written, so nothing is left to commit: git log shows each save\n" +
			"bash: /evs/notes saves each file as it is written, so nothing is left to push: git log shows each save\n"},
		{script: "cd /evs/notes; git merge x", says: "git: each change here is saved as it is made, so there is nothing to commit or push; git log shows them\n"},
		{script: "cd /evs/notes; git log", stdout: "in /evs/notes\n", gits: "clone URL copy|log"},
		{script: "cd /evs/notes/2026; git log", says: "fatal: cannot change to '/evs/notes/2026': No such file or directory\n", gits: "clone URL copy"},
	} {
		daemon, socketPath := startTestScriptDaemon(t)
		daemon.kept = one.kept
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.main(t.Context(), []string{"ur", "bash", one.script})
		gits := strings.Join(daemon.gits, "|")
		if at := strings.Index(gits, "ur://"); 0 <= at {
			url, _, _ := strings.Cut(gits[at:], " ")
			gits = strings.Replace(gits, url, "URL", 1)
		}
		if stdout.String() != one.stdout || stderr.String() != one.says || gits != one.gits || len(daemon.saves) != one.saves {
			t.Errorf("%s\nprinted %q, want %q\nsaid %q, want %q\ngit %q, want %q, %d saves", one.script, stdout, one.stdout, stderr, one.says, gits, one.gits, len(daemon.saves))
		}
	}
}

// ur bash works in /tmp, and leaves its process in the folder where it was.
func TestUrBashGivesTheFolderBack(t *testing.T) {
	folder := t.TempDir()
	t.Chdir(folder)
	_, socketPath := startTestScriptDaemon(t)
	cli, stdout, stderr := newTestUrCli(socketPath)
	if code := cli.main(t.Context(), []string{"ur", "bash", "echo here"}); code != 0 || stdout.String() != "here\n" {
		t.Errorf("exit %d, %q, %q", code, stdout, stderr)
	}
	before, err := os.Stat(folder)
	if err != nil {
		t.Fatal(err)
	}
	if now, err := os.Stat("."); err != nil || !os.SameFile(before, now) {
		t.Errorf("the process stands in another folder, %v", err)
	}
}

// What a script asked for in vain is told once, by the names it gave, at its end.
func TestUrBashNotesWhatIsMissing(t *testing.T) {
	daemon, socketPath := startTestScriptDaemon(t)
	cli, _, _ := newTestUrCli(socketPath)
	cli.settings.ScriptTemporary = t.TempDir()
	cli.main(t.Context(), []string{"ur", "bash", "ffmpeg -i canary.mp4; ./mine.sh; ls /tmp | nosuch"})
	slices.Sort(daemon.missing)
	if got := strings.Join(daemon.missing, " "); got != "./mine.sh ffmpeg nosuch" {
		t.Errorf("told %q", got)
	}
}

// An input that fails by a fault of ours, once the output has a line: a script's input is copied from its start on, beside its
// commands, and a fault there ends the script wherever it is.
type testCrashingInput struct{ printed chan struct{} }

func (self *testCrashingInput) Read([]byte) (int, error) {
	<-self.printed
	panic("kiln")
}

type testPrintedOutput struct {
	io.Writer
	once    sync.Once
	printed chan struct{}
}

func (self *testPrintedOutput) Write(data []byte) (int, error) {
	defer self.once.Do(func() { close(self.printed) })
	return self.Writer.Write(data)
}

// A fault in ur bash itself ends its script and not ur: one line says so and names the file that has the place, with
// nothing of the script in it.
func TestUrBashOutlivesAPanic(t *testing.T) {
	_, socketPath := startTestScriptDaemon(t)
	cli, stdout, stderr := newTestUrCli(socketPath)
	printed := make(chan struct{})
	cli.settings.ScriptTemporary, cli.stdin, cli.stdout = t.TempDir(), &testCrashingInput{printed: printed}, &testPrintedOutput{Writer: stdout, printed: printed}
	code := cli.main(t.Context(), []string{"ur", "bash", "echo before; cat; echo after"})
	name := filepath.Join(filepath.Dir(socketPath), urDaemonLogDirectoryName, urScriptCrashFileName)
	if code != bash.StatusCrashed || stdout.String() != "before\n" || stderr.String() != "ur bash: "+(&bash.CrashError{}).Error()+". What failed is in "+name+"\n" {
		t.Errorf("exit %d, %q, said %q", code, stdout, stderr)
	}
	if report, err := os.ReadFile(name); err != nil || !strings.Contains(string(report), "testCrashingInput") || strings.Contains(string(report), "kiln") {
		t.Errorf("the report is %q, %v", report, err)
	}
}

// ur ls and ur cat are ur bash's, by an address or a folder of the network.
func TestUrLsAndCat(t *testing.T) {
	for _, one := range []struct {
		args   []string
		stdout string
		says   string
		code   int
	}{
		{args: []string{"ls"}, stdout: "mail\nnotes\nplum\n"},
		{args: []string{"ls", "-1", "/evs/notes"}, stdout: "2026\ntodo.md\n"},
		{args: []string{"cat", "URL/2026/may.md"}, stdout: "Plum Ltd\n"},
		{args: []string{"cat", "-n", "/evs/notes/todo.md"}, stdout: "     1\tfix the gate\n"},
		{args: []string{"cat"}, says: "ur cat: which file? ur ls lists the repositories\n", code: urExitUsage},
		{args: []string{"cat", "README.md"}, says: "ur cat: README.md: ur cat reads the network's files, by ur:// or /evs/<name>; for a file on this computer use cat itself\n", code: urExitUsage},
		{args: []string{"runs"}, says: "ur has no runs: it is ur harness runs\n", code: urExitUsage},
	} {
		daemon, socketPath := startTestScriptDaemon(t)
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		for i := range one.args {
			one.args[i] = strings.Replace(one.args[i], "URL", "ur://plum-home/id:"+daemon.notes.String(), 1)
		}
		if code := cli.main(t.Context(), append([]string{"ur"}, one.args...)); code != one.code || stdout.String() != one.stdout || stderr.String() != one.says {
			t.Errorf("%v: exit %d, %q, said %q", one.args, code, stdout, stderr)
		}
	}
}

// A script's file is run by its name, from the caller's own folder.
func TestUrBashRunsAFile(t *testing.T) {
	_, socketPath := startTestScriptDaemon(t)
	name := filepath.Join(t.TempDir(), "count.sh")
	if err := os.WriteFile(name, []byte("#!/bin/bash\nwc -l < /evs/notes/todo.md\nnosuch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli, stdout, stderr := newTestUrCli(socketPath)
	cli.settings.ScriptTemporary = t.TempDir()
	if code := cli.main(t.Context(), []string{"ur", "bash", name}); code != 127 || stdout.String() != "1\n" || stderr.String() != name+": line 3: nosuch: command not found\n" {
		t.Errorf("exit %d, %q, %q", code, stdout, stderr)
	}
}

// A command of ur in a script has the script's files and no others: a name of /evs is its url where the command takes
// one, a name of /tmp the computer's own, and one of the computer's no file.
func TestUrBashNamesItsFilesToCommands(t *testing.T) {
	var got []string
	record := func(word string) {
		before := urCommands[word]
		urCommands[word] = &urCommand{name: word, usage: "  ur " + word, raw: func(_ context.Context, cli *urCli, args []string) int {
			got = args
			io.WriteString(cli.stdout, strings.Join(args, " ")+"\n")
			return urExitOk
		}}
		t.Cleanup(func() {
			if delete(urCommands, word); before != nil {
				urCommands[word] = before
			}
		})
	}
	outside := filepath.Join(t.TempDir(), "theirs")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"share", "rg", "git", "go", "test-script-words"} {
		record(word)
	}
	for _, one := range []struct {
		script string
		// URL is the notes repo's url, TMP the computer's folder for /tmp
		words   []string
		printed string
		says    string
	}{
		{script: "cd /evs/notes; share add todo.md /evs/notes/2026/may.md plain --to=/evs/notes ur://other/x", words: []string{"add", "URL/todo.md", "URL/2026/may.md", "plain", "--to=URL", "ur://other/x"},
			printed: "add todo.md /evs/notes/2026/may.md plain --to=/evs/notes ur://other/x\n"},
		{script: "echo x > /tmp/a; share add /tmp/a", words: []string{"add", "TMP/a"}},
		{script: "cd /tmp; mkdir d; cd d; echo x > a; share add a", words: []string{"add", "TMP/d/a"}},
		{script: "share add " + outside, says: "share: " + outside + ": No such file or directory\n"},
		{script: "share add --file=" + outside, says: "share: --file=" + outside + ": No such file or directory\n"},
		{script: "share add '~/x'", says: "share: ~/x: No such file or directory\n"},
		{script: "test-script-words /evs/notes/todo.md", says: "test-script-words: /evs/notes/todo.md: this command takes a file of the computer; cp it to /tmp first\n"},
		{script: "cd /evs/notes/2026; ur rg -n Plum", words: []string{"-n", "Plum", "URL/2026"}},
		{script: "cd /evs/notes; ur rg -g '!*.log' --max-count 2 Plum", words: []string{"-g", "!*.log", "--max-count", "2", "Plum", "URL"}},
		{script: "ur rg Plum", words: []string{"Plum", "TMP"}},
		{script: "rg Plum ur://plum-home/x", words: []string{"Plum", "ur://plum-home/x"}},
		{script: "rg Plum /evs/notes", printed: "/evs/notes/2026/may.md:Plum Ltd\n"},
		{script: "ur rg Plum /evs/notes", words: []string{"Plum", "URL"}},
		{script: "git clone /evs/notes /tmp/n", words: []string{"-C", "TMP", "clone", "URL", "TMP/n"}},
		{script: "mkdir /tmp/app; cd /tmp/app; go build --offline", words: []string{"build", "--offline", "TMP/app"}},
		{script: "mkdir /tmp/app; go build /tmp/app", words: []string{"build", "TMP/app"}},
	} {
		daemon, socketPath := startTestScriptDaemon(t)
		got = nil
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.main(t.Context(), []string{"ur", "bash", one.script})
		named := strings.NewReplacer("ur://plum-home/id:"+daemon.notes.String(), "URL", cli.settings.ScriptTemporary, "TMP")
		words := []string{}
		for _, word := range got {
			words = append(words, named.Replace(word))
		}
		if got != nil && !slices.Equal(words, one.words) || got == nil && one.words != nil || stderr.String() != one.says || one.printed != "" && stdout.String() != one.printed {
			t.Errorf("%s\n got %q\nwant %q\nprinted %q\nsaid %q, want %q", one.script, words, one.words, stdout, stderr, one.says)
		}
	}
}

// Past the number of files a script may replace or remove by itself, the person is asked on their terminal.
func TestUrBashAsksBeforeManyChanges(t *testing.T) {
	for _, one := range []struct {
		answer string
		left   int
	}{{answer: "no", left: 60}, {answer: "yes", left: 0}} {
		daemon, socketPath := startTestScriptDaemon(t)
		for i := range 60 {
			daemon.files["many/"+strings.Repeat("x", i+1)] = "text"
		}
		cli, _, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{one.answer}}, nil }
		cli.main(t.Context(), []string{"ur", "bash", "rm -r /evs/notes/many"})
		left := 0
		for name := range daemon.files {
			if strings.HasPrefix(name, "many/") {
				left += 1
			}
		}
		if left != one.left {
			t.Errorf("%s: %d files left, want %d, said %q", one.answer, left, one.left, stderr)
		}
	}
}

// A command of ur never takes the place of a Unix command in a script: ur in front of it reaches it.
func TestNoUrCommandHidesAUnixOne(t *testing.T) {
	for name := range (&urScript{}).commands() {
		if name != "rg" && slices.Contains(bash.CommandNames(), name) {
			t.Errorf("%s in a script is ur's: add it to urScriptUnixNames", name)
		}
	}
}
