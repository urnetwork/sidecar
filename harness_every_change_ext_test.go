//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	_ "github.com/urnetwork/sidecar/scriptevs"
)

// The first line of ours that says what a call changed, or that it changed nothing.
var everyChangeLine = regexp.MustCompile(`^(changed|new|moved|deleted|emptied|wrote over|made|set the (mode|time)|saved|staged|unstaged|committed|pushed|fetched|on the branch|\S+ is your clone of|\S+ (is back at|has [0-9]+ commits? more)) `)

var everyNothingLine = regexp.MustCompile(`^(Nothing was (changed|added|committed|pushed|cloned|deleted|moved)|No file was changed|Nothing of the script ran)`)

// The first line of ours in an answer, apart from the status that a script ended with.
func firstOwnLine(answer string) string {
	for line := range strings.Lines(answer) {
		line, isOurs := strings.CutPrefix(strings.TrimRight(line, "\n"), "[sidecar] ")
		if isOurs && !strings.HasPrefix(line, "exit ") {
			return line
		}
	}
	return ""
}

// A command of ur bash that can change something. setup runs before each of the others, in the command's own folder, which
// holds a.md with two lines and b.md with one.
type everyChange struct {
	setup, change string
	// Leaves everything as it is. A command without a change is one that these files don't have.
	nothing string
	// It isn't there for /evs.
	isTemporary bool
}

var everyChanging = map[string]*everyChange{
	"awk": {change: `awk '{print $1 > "c.md"}' a.md`, nothing: `awk '{print $1 > "a.md"}' none.md`}, "gawk": {change: `gawk '{print $1 > "c.md"}' a.md`}, "mawk": {change: `mawk '{print $1 > "c.md"}' a.md`}, "nawk": {change: `nawk '{print $1 > "c.md"}' a.md`},
	"dash":  {change: `dash -c 'echo three > c.md'`, nothing: `dash -c 'rm -f none.md'`},
	"bash":  {change: `bash -c 'echo three >> a.md'`, nothing: `bash -c 'cp -n a.md b.md'`},
	"chgrp": {change: `chgrp users a.md; touch c.md`, isTemporary: true}, "chmod": {change: `chmod 755 a.md`, nothing: `chmod 600 a.md`, isTemporary: true}, "chown": {change: `chown nobody a.md; touch c.md`, isTemporary: true},
	"cp":     {change: `cp a.md c.md`, nothing: `cp -n a.md b.md`},
	"csplit": {change: `csplit -s a.md 2`, nothing: `csplit -s a.md 9`},
	"dd":     {change: `dd if=a.md of=c.md 2>/dev/null`, nothing: `dd if=none.md of=a.md`},
	"evs":    {change: `evs write "$PWD/c.md" < a.md`},
	"find":   {change: `find . -name '*.md' -delete`, nothing: `find . -name '*.zip' -delete`},
	"gunzip": {setup: `gzip a.md`, change: `gunzip a.md.gz`, nothing: `gunzip b.md`}, "gzip": {change: `gzip a.md`, nothing: `gzip none.md`},
	"install": {change: `install a.md c.md`, nothing: `install none.md c.md`},
	"link":    {change: `link a.md c.md`, nothing: `link none.md c.md`, isTemporary: true}, "ln": {change: `ln -s a.md c.md`, nothing: `ln -s a.md b.md`, isTemporary: true},
	"mkdir":  {change: `mkdir -p in/it`, nothing: `mkdir -p "$PWD"`},
	"mktemp": {change: `mktemp c.XXXXXX`, nothing: `mktemp -d none/c.XXXXXX`},
	"mv":     {change: `mv a.md c.md`, nothing: `mv -n a.md b.md`},
	"patch":  {setup: `sed 's/one/four/' a.md > c.md; diff -u a.md c.md > c.diff`, change: `patch a.md c.diff`, nothing: `patch a.md none.diff`},
	"rm":     {change: `rm a.md`, nothing: `rm -f none.md`}, "rmdir": {setup: `mkdir /tmp/in`, change: `rmdir /tmp/in`, nothing: `rmdir none`},
	"sed":   {change: `sed -i 's/one/four/' a.md`, nothing: `sed -i 's/nine/four/' a.md`},
	"sh":    {change: `sh -c 'echo three > c.md'`, nothing: `sh -c 'rm -f none.md'`},
	"shred": {change: `shred -u a.md`, nothing: `shred none.md`, isTemporary: true},
	"sort":  {change: `sort -r -o a.md a.md`, nothing: `sort -o b.md b.md`},
	"split": {change: `split -l 1 a.md`, nothing: `split -l 1 none.md`},
	"tar":   {change: `tar cf c.tar a.md`, nothing: `tar xf none.tar`},
	"tee":   {change: `echo three | tee -a a.md`, nothing: `echo three | tee none/a.md`},
	"touch": {change: `touch c.md`, nothing: `touch -c none.md`}, "truncate": {change: `truncate -s 3 a.md`, nothing: `truncate -s 6 b.md`}, "unlink": {change: `unlink a.md`, nothing: `unlink none.md`},
	"unzip": {setup: `zip -q c.zip a.md; rm a.md`, change: `unzip -q c.zip`, nothing: `unzip -q none.zip`}, "zip": {change: `zip -q c.zip a.md`, nothing: `zip -q c.zip none.md`},
	"ur":    {change: `ur evs write "$PWD/c.md" < a.md`},
	"xargs": {change: `echo a.md | xargs rm`, nothing: `echo none.md | xargs rm -f`},
	"env":   {change: `env cp a.md c.md`, nothing: `env rm -f none.md`}, "timeout": {change: `timeout 5 cp a.md c.md`, nothing: `timeout 5 rm -f none.md`},
	"buffer": {change: `buffer; cp a.md c.md; sync`, nothing: `buffer; rm -f none.md; sync`},
	"exec":   {change: `exec > c.md; echo three`}, "eval": {change: `eval 'rm a.md'`, nothing: `eval 'rm -f none.md'`},
	">": {change: `echo three > a.md`, nothing: `if false; then echo three > a.md; fi`}, ">>": {change: `echo three >> a.md`, nothing: `printf '' >> a.md`}, "&>": {change: `echo three &> c.md`, nothing: `printf 'three\n' &> b.md`},
	"mkfifo": {nothing: `mkfifo c`}, "mknod": {nothing: `mknod c p`},
}

// The commands of ur bash that only read, print or run nothing else.
var everyReading = strings.Fields(`[ arch b2sum base32 base64 basename basenc bc cal cat cksum cmp column comm cut date df diff dir dirname du echo egrep expand expr factor false fgrep file fmt fold grep
	groups hd head hexdump hostname id ifconfig join jq logname ls md5sum ncal nl nproc numfmt od paste pathchk pr printenv printf ptx pwd readlink realpath rev rg seq sha1sum sha224sum sha256sum sha384sum
	sha512sum shasum shuf sleep stat strings sum sync tac tail test tr tree true tsort tty uname unexpand uniq vdir wc which whoami xxd yes zcat`)

// The tools that may change something and change no file: what they change, their own answers tell. A tool that writes files
// belongs in the test below with a call of it.
var everyOtherTool = map[string]string{
	"folder_write": "a file on the person's phone, told in the same words (TestGivenFolderChangesAreTold)", "folder_delete": "the same",
	"agent_launch": "starts an agent", "agent_prompt": "gives an agent its next work", "agent_stop": "stops an agent", "job_stop": "stops a command that runs behind the turn",
	"context_edit": "what the agent itself still reads", "work_plan": "the run's plan", "work_items": "the items of that plan",
	"thread_file": "what waits for the person", "report_problem": "a report, once the person sends it", "record_append": "one record, whose id it answers",
	"go_build": "a program that is to run later", "go_run": "whatever the program asks for", "repo_create": "a repository, once the person says yes",
	"enclave_create": "an enclave", "enclave_delete": "the same", "enclave_start": "the same", "enclave_stop": "the same",
	// no command of ours, and nobody sees which files it touched
	"bash": "whatever the shell of an enclave's container does", "ssh_exec": "whatever another computer's shell does",
}

// SKL-22. Every tool and every command of ur bash that can change something says what it changed, or first that it changed
// nothing. One that is new and is in none of the lists fails here.
func TestEveryChangeIsSaid(t *testing.T) {
	call, anew, writers := sidecar.RunEveryChangeForTest(t)
	names := bash.CommandNames()
	for _, name := range names {
		if strings.Contains(name, " ") {
			// the shell's own step, which no script can type
			continue
		}
		isReading := slices.Contains(everyReading, name)
		if everyChanging[name] == nil == !isReading {
			t.Errorf("%s: a command is in one of the two lists: everyChanging with a script that changes something, or everyReading", name)
		}
	}
	run := func(script string) string {
		return call(sidecar.HarnessToolUrBash, map[string]string{"command": script})
	}
	folders := 0
	begin := func(one *everyChange) string {
		if folders += 1; folders%8 == 0 {
			// an agent has room for so many answers
			anew()
		}
		folder := "/evs/house/at/" + strings.Repeat("i", folders%40+1) + string(rune('a'+folders/40))
		if one.isTemporary {
			folder = strings.Replace(folder, "/evs/house", "/tmp", 1)
		}
		enter := "cd " + folder + " && "
		run(`mkdir -p ` + folder + ` && ` + enter + `printf 'one\ntwo\n' > a.md && printf 'three\n' > b.md`)
		if one.setup != "" {
			run(enter + one.setup)
		}
		return enter
	}
	for _, name := range slices.Sorted(maps.Keys(everyChanging)) {
		one := everyChanging[name]
		if one.change != "" {
			if answer := run(begin(one) + one.change); !everyChangeLine.MatchString(firstOwnLine(answer)) {
				t.Errorf("%s: %s doesn't say what it changed:\n%s", name, one.change, answer)
			}
			if answer := run("if false; then " + one.change + "; fi"); !everyNothingLine.MatchString(firstOwnLine(answer)) {
				t.Errorf("%s: a script that never came to %s doesn't say so:\n%s", name, one.change, answer)
			}
		}
		if one.nothing == "" {
			continue
		}
		if answer := run(begin(one) + one.nothing); !everyNothingLine.MatchString(firstOwnLine(answer)) {
			t.Errorf("%s: %s doesn't say first that it changed nothing:\n%s", name, one.nothing, answer)
		}
	}
	reading := ""
	for i, name := range everyReading {
		if i%20 == 0 {
			anew()
			reading = begin(&everyChange{})
		}
		answer := run(reading + name + " a.md < b.md | head -3")
		for line := range strings.Lines(answer) {
			if line, isOurs := strings.CutPrefix(line, "[sidecar] "); isOurs && (everyChangeLine.MatchString(line) || everyNothingLine.MatchString(line)) {
				t.Errorf("%s only reads, and is answered with a change:\n%s", name, answer)
			}
		}
	}

	evs := func(name string) string { return "/evs/house/" + name }
	git := func(argv ...string) *everyCall {
		return &everyCall{tool: sidecar.HarnessToolGit, args: map[string]any{"args": argv}}
	}
	calls := map[string][]*everyCall{
		sidecar.HarnessToolUrBash: {{args: map[string]string{"command": "echo three > /tmp/c.md"}}, {args: map[string]string{"command": "rm -f /tmp/none.md"}, isNothing: true}},
		"write": {{args: map[string]string{"path": evs("w.md"), "content": "one\n"}}, {args: map[string]string{"path": "w.md", "content": "one\n"}}, {args: map[string]string{"path": "/evs/boat/src/new.txt", "content": "one\n"}},
			{args: map[string]string{"path": "w.md", "content": "one\n"}, isNothing: true}},
		"edit": {{args: map[string]string{"path": evs("note.md"), "oldText": "one lamp", "newText": "two lamps"}}, {args: map[string]string{"path": "w.md", "oldText": "one", "newText": "two"}},
			{args: map[string]string{"path": "/evs/boat/README.md", "oldText": "first", "newText": "last"}}},
		sidecar.HarnessToolEvsWrite:  {{args: map[string]any{"path": evs("v.md"), "content": "one\n", "base_version": 0}}},
		sidecar.HarnessToolEvsDelete: {{args: map[string]any{"path": evs("v.md"), "base_version": 1}}},
		sidecar.HarnessToolGit: {
			git("-C", "/evs/boat", "add", "-A"), git("-C", "/evs/boat", "add", "-A").nothing(), git("-C", "/evs/boat", "restore", "--staged", "README.md"), git("-C", "/evs/boat", "commit", "-m", "Add"),
			git("-C", "/evs/boat", "restore", "README.md"), git("-C", "/evs/boat", "restore", "README.md").nothing(), git("-C", "/evs/boat", "commit", "-m", "Add").nothing(), git("-C", "/evs/boat", "push"),
			git("-C", "/evs/boat", "push").nothing(), git("-C", "/evs/boat", "branch", "oak"), git("-C", "/evs/boat", "branch", "oak").nothing(), git("-C", "/evs/boat", "switch", "oak"), git("-C", "/evs/boat", "mv", "b.txt", "c.txt"),
			git("-C", "/evs/boat", "rm", "src/lamp.txt"), git("-C", "/evs/boat", "commit", "-m", "Move"), git("-C", "/evs/boat", "checkout", "main"), git("-C", "/evs/boat", "merge", "oak"), git("-C", "/evs/boat", "merge", "oak").nothing(),
			git("-C", "/evs/boat", "reset", "--hard", "HEAD~1"), git("-C", "/evs/boat", "tag", "v1"), git("-C", "/evs/boat", "branch", "-D", "oak"), git("-C", "/evs/boat", "fetch").nothing(), git("-C", "/evs/boat", "pull").nothing(),
			git("-C", "/evs/boat", "stash").nothing(), git("clone", "/evs/boat"), git("clone", "/evs/boat").nothing(), git("init", "shelf"),
		},
	}
	for _, name := range writers {
		if calls[name] == nil && everyOtherTool[name] == "" {
			t.Errorf("%s: a tool that may change something needs a call here, or a word in everyOtherTool on what it changes", name)
		}
	}
	anew()
	for _, name := range []string{sidecar.HarnessToolUrBash, "write", "edit", sidecar.HarnessToolEvsWrite, sidecar.HarnessToolEvsDelete, sidecar.HarnessToolGit} {
		for _, one := range calls[name] {
			line, want := everyChangeLine, "what it changed"
			if one.isNothing {
				line, want = everyNothingLine, "that it changed nothing"
			}
			if answer := call(name, one.args); !line.MatchString(firstOwnLine(answer)) {
				t.Errorf("%s %v doesn't say %s:\n%s", name, one.args, want, answer)
			}
		}
	}
}

type everyCall struct {
	tool      string
	args      any
	isNothing bool
}

func (self *everyCall) nothing() *everyCall {
	self.isNothing = true
	return self
}
