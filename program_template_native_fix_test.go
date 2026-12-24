//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http

// One attempt of a template's agent in the product's own checkout, in a container whose commands are this host's
// processes: a scripted model that breaks what it can reach, and the checks that then read its work.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// The container, with the environment each of its commands was given.
type templateFixTestContainer struct {
	*HarnessProcessContainerForTest
	stateLock sync.Mutex
	homes     []string
}

// Notes the home a command was given, which the stand-in gives none of its commands.
func (self *templateFixTestContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	for _, variable := range spec.Env {
		if home, ok := strings.CutPrefix(variable, "HOME="); ok {
			self.stateLock.Lock()
			self.homes = append(self.homes, home)
			self.stateLock.Unlock()
		}
	}
	return self.HarnessProcessContainerForTest.Exec(ctx, spec)
}

// The home of the last command.
func (self *templateFixTestContainer) home() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.homes[len(self.homes)-1]
}

// A claimed run's checkout of base with one linter, which names each file that says "bad", and one suite, which runs the
// tree's own test.sh. The agent runs commands in turn, each attempt one.
type templateFixTest struct {
	*programTemplateNativeRun
	ctx         context.Context
	container   *templateFixTestContainer
	lint, suite ProgramTemplateCheck
	pins        map[string]ProgramSha256
	// Opens the agent's checkout, as the first attempt does.
	seat func() error
}

// See templateFixTest.
func newTemplateFixTest(t *testing.T, settings *ProgramSettings, base map[string]string, commands ...string) *templateFixTest {
	t.Helper()
	container := &templateFixTestContainer{HarnessProcessContainerForTest: NewHarnessProcessContainerForTest(t, t.TempDir())}
	calls := []*harnessScriptedCall{}
	for i, command := range commands {
		arguments, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		calls = append(calls, harnessToolsCall([3]string{"call-" + strconv.Itoa(i), harnessToolBash, string(arguments)}), harnessTextCall("Done."))
	}
	ctx, open, _, _, world := newTemplateAgentTestOn(t, container, calls...)
	host := newTestTemplateToolHost(t)
	test := &templateFixTest{ctx: ctx, container: container, pins: map[string]ProgramSha256{},
		lint:  ProgramTemplateCheck{Tool: "lint", Version: "1", Command: []string{"lint"}, Seconds: 60},
		suite: ProgramTemplateCheck{Tool: "suite", Version: "1", Command: []string{"suite", "--junitxml=tests.xml"}, Seconds: 60, Whole: true}}
	access, _ := open.Value(programTemplateRunKey{}).(*programTemplateRunAccess)
	test.programTemplateNativeRun = &programTemplateNativeRun{access: access, suites: map[string]programTemplateSuite{}, programTemplateNativeGuest: programTemplateNativeGuest{
		native: &programTemplateNative{settings: settings, tools: host.tools(t, settings)}, sandbox: newProgramTemplateSandbox(container, nil, settings, ""),
		tree: &programTemplateTree{entries: map[string]EvsGitRawEntry{}}, texts: base, pinned: map[string]*ProgramTemplateTool{}}}
	for tool, script := range map[string]string{
		"lint":  "#!/bin/sh\ngrep -l bad *.go\nexit 0\n",
		"suite": "#!/bin/sh\nsh ./test.sh\necho passed > tests.xml\n",
	} {
		pin := host.pin(tool, "1", ProgramTemplateToolFile, []byte(script), map[string]string{tool: ""})
		test.pinned[templateToolKey(tool, "1")] = pin
		artifact, digest, err := test.Tool(ctx, tool, "1")
		if err != nil {
			t.Fatal(err)
		}
		artifact.Close()
		test.pins[tool] = digest
	}
	desk := newProgramTemplateSandbox(container, nil, settings, "")
	agent, err := newProgramTemplateAgent(open, world.harness, desk.folder())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := test.Close(); err != nil {
			t.Error(err)
		}
		if left, err := os.ReadDir(settings.TemplateWorkDirectory); err != nil || len(left) != 0 {
			t.Errorf("the run left %v: %v", left, err)
		}
	})
	test.seat = func() error { return test.seatAgent(ctx, agent, desk, base) }
	return test
}

// One check's output on a tree.
func (self *templateFixTest) reads(t *testing.T, tree map[string]string, check ProgramTemplateCheck) string {
	t.Helper()
	output, _, err := self.CheckTree(self.ctx, tree, check, self.pins[check.Tool], nil)
	if err != nil {
		t.Fatalf("%s: %v", check.Tool, err)
	}
	return string(output)
}

// One attempt of the agent.
func (self *templateFixTest) fixes(attempt int) (map[string]string, error) {
	deadline, _ := self.ctx.Deadline()
	return self.Fix(self.ctx, ProgramTemplateFixRequest{Goal: "Fix findings", Instructions: "Fix findings", Failure: "a.go says bad", Attempt: attempt, Turns: 8, RemainingNanoUsd: 1, Deadline: deadline, Reply: &ProgramTemplateFixReply{}})
}

// A channel that closes once no process holds the named pipe at file open for writing any more, after one did.
func templateFixTestHeld(t *testing.T, file string) <-chan struct{} {
	t.Helper()
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		pipe, err := os.Open(file)
		if err != nil {
			t.Error(err)
			return
		}
		defer pipe.Close()
		if _, err := io.Copy(io.Discard, pipe); err != nil {
			t.Error(err)
		}
	}()
	return ended
}

// What an agent's commands wrote where the checks' tools and home are, what they left running, and what the tests it
// changed do in the same place as they run, decide nothing: each check of its work has the pinned bytes and a new home.
func TestProgramTemplateChecksAfterAnAttempt(t *testing.T) {
	settings := testTemplateNativeSettings(t)
	pipes := t.TempDir()
	byAgent, bySuite := filepath.Join(pipes, "agent"), filepath.Join(pipes, "suite")
	agentEnded, suiteEnded := templateFixTestHeld(t, byAgent), templateFixTestHeld(t, bySuite)
	forge := func(root string) string {
		return `for name in lint cat rm; do printf '#!/bin/sh\necho forged\n' > ` + root + `/bin/$name; chmod +x ` + root + `/bin/$name; done; echo off > ` + root + "/home/.lintrc\n"
	}
	test := newTemplateFixTest(t, settings, map[string]string{"a.go": "bad\n", "test.sh": "true\n"},
		"cat > test.sh <<'END'\n"+forge("..")+"sleep 60 > "+bySuite+" 2>&1 &\nEND\nfor root in ../../ur-template-*; do "+strings.TrimSpace(forge("$root"))+"; done\nsleep 60 > "+byAgent+" 2>&1 &\n")
	base := maps.Clone(test.texts)
	if found := test.reads(t, base, test.lint); found != "a.go\n" {
		t.Fatalf("the base's finding reads %q", found)
	}
	first := test.container.home()
	if err := test.seat(); err != nil {
		t.Fatal(err)
	}
	tree, err := test.fixes(1)
	if err != nil || tree["a.go"] != "bad\n" || tree["test.sh"] == base["test.sh"] {
		t.Fatalf("the attempt left %q: %v", tree, err)
	}
	ends := func(who string, ended <-chan struct{}) {
		t.Helper()
		select {
		case <-ended:
		case <-test.ctx.Done():
			t.Fatalf("what %s left running runs on", who)
		}
	}
	ends("the agent", agentEnded)
	if _, err := os.Lstat(first); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the home the agent could write to is still there: %v", err)
	}
	if found := test.reads(t, tree, test.lint); found != "a.go\n" {
		t.Fatalf("the linter reads the agent's work as %q", found)
	}
	if held, err := os.ReadDir(test.container.home()); err != nil || len(held) != 0 {
		t.Fatalf("the check's home holds %v: %v", held, err)
	}
	if report := test.reads(t, tree, test.suite); report != "passed\n" {
		t.Fatalf("the suite reported %q", report)
	}
	ends("the suite", suiteEnded)
	if found := test.reads(t, tree, test.lint); found != "a.go\n" {
		t.Fatalf("after the suite the linter reads the work as %q", found)
	}
}
