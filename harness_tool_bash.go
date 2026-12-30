//go:build !ios_extension && !sidecar_http

// bash, the enclave profile's command tool (DESIGN-COMPUTE §7.5's bash row and §11.10; R-HARN-5, D-HARN-9, D-HARN-11,
// D-HARN-31, Q-HARN-29; HARN-M14-05, plan HARNESS-MODES's runtime contracts): W, served in the enclave profile alone,
// so the local profile stays shell-free (CO-6, IC-7).
//
//	run      `/bin/bash -c <command>` as root in the agents' container (HarnessContainer), with no stdin, HOME=/root
//	         and the container's search path, from its root directory
//	order    the arguments and the time are checked first, a refused call starting nothing and tainting nothing; a private run
//	         requires the daemon's crossing check (QD-2062 and QD-2066), including its conservative write-ahead
//	         taint (harnessContainerTaint) even when the person declines, and only then the
//	         process starts
//	limit    timeout_s, or BashTimeout where it names none (harness_enclave_timeout.go); at the limit the command and
//	         everything it started are stopped and joined, and the output read so far returns with timed_out
//	output   stdout and stderr, each its first BashStreamByteCount bytes, marked truncated past them; the exit code
//	         where the command ended by itself
//	cancel   an aborted turn stops the command the same way and the call fails with none of its output
//	result   untrusted, as every enclave-profile result is (§7.8): one JSON object, the model's text and the card's
//	         details alike
//
// A command runs alone in its batch (sequential), since commands share the container.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// How bash runs a command in the container: the shell's path there and its flag, the user, and the environment the
// process gets beside the container's search path (EnclaveContainerExec.Env).
const (
	harnessBashShellPath = "/bin/bash"
	harnessBashShellFlag = "-c"
	harnessBashUser      = "root"
	harnessBashHome      = "HOME=/root"
)

// The tool's description, which the model reads: fixed by the build.
const harnessBashDescription = "Runs a command with bash as root in this enclave's agents' container and returns its " +
	"exit code, stdout and stderr. Set timeout_s to how long the command needs, from 1 to 86400 seconds, 120 by " +
	"default, so a long build or test run is not cut short. A command still running at its limit is stopped with " +
	"everything it started, and its output so far is returned with timed_out. Each of stdout and stderr keeps its " +
	"first 256 KiB."

// The tool's argument schema.
var harnessBashSchema = []byte(`{"type":"object","properties":{` +
	`"command":{"type":"string","description":"The command, run with bash -c."},` +
	`"timeout_s":{"type":"integer","minimum":1,"maximum":86400,"description":"Seconds the command may run; 120 if omitted."}},` +
	`"required":["command"],"additionalProperties":false}`)

// The tool's refusals, each constant.
var (
	// The call names no command, or the arguments do not read.
	errHarnessBashCommand = errors.New("bash needs a command")
	// The call is not an enclave-profile run's.
	errHarnessBashCall = errors.New("bash runs only in an enclave-profile run")
	// The run holds its person's private data, which a run that uses the container may not.
	errHarnessBashPrivate = errors.New("private_container: in an enclave a run holds its person's private data or the agents' " +
		"container, not both, and this one holds private data: run the command in a run of its own")
)

// Registers bash for the enclave profile alone.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     harnessToolBash,
		Profiles: []HarnessProfile{HarnessProfileEnclave},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil {
				return nil, ErrHarnessToolOff
			}
			return &harnessBashTool{settings: harness.settings, clock: harness.clock, container: harness.container}, nil
		},
	})
}

// bash for one Harness.
type harnessBashTool struct {
	settings *HarnessSettings
	clock    Clock
	// nil on a Harness with no container, which refuses every call
	container HarnessContainer
}

var _ HarnessTool = (*harnessBashTool)(nil)

// The registered name, which weak harness also declares where the profile serves it (harness_strength_prompt.go).
func (self *harnessBashTool) Name() string {
	return harnessToolBash
}

// What the model reads of the tool, fixed by the build.
func (self *harnessBashTool) Description() string {
	return harnessBashDescription
}

// The arguments: the command, and timeout_s.
func (self *harnessBashTool) Schema() []byte {
	return harnessBashSchema
}

// Sequential: commands share the container, so a batch's commands run one at a time.
func (self *harnessBashTool) Mode() string {
	return HarnessToolSequential
}

// W (§7.5's table): it runs, and the recorder records the call.
func (self *harnessBashTool) Tier() string {
	return HarnessToolTierWrite
}

// What a call names.
type harnessBashArgs struct {
	Command  *string         `json:"command"`
	TimeoutS json.RawMessage `json:"timeout_s"`
}

// What the model and the card read: the exit code where the command ended by itself, absent once it was stopped.
type harnessBashResult struct {
	ExitCode        *int   `json:"exit_code,omitempty"`
	TimedOut        bool   `json:"timed_out"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
}

// The command and the time args give it, or why they name none.
func (self *harnessBashTool) command(args []byte) (string, time.Duration, error) {
	var in harnessBashArgs
	if err := harnessToolArgs(args, &in); err != nil {
		return "", 0, fmt.Errorf("%w: %w", errHarnessBashCommand, err)
	}
	if in.Command == nil || *in.Command == "" {
		return "", 0, errHarnessBashCommand
	}
	timeout, err := harnessBashTimeout(self.settings, in.TimeoutS)
	if err != nil {
		return "", 0, err
	}
	if self.settings.BashStopTimeout <= 0 {
		return "", 0, fmt.Errorf("%w: no time to stop a command", errHarnessEnclaveProcessArgs)
	}
	return *in.Command, timeout, nil
}

// See harnessContainerTool.
func (self *harnessBashTool) entersContainer(args []byte) bool {
	_, _, err := self.command(args)
	return self.container != nil && err == nil
}

// Runs one command: see the file header.
func (self *harnessBashTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Profile() != HarnessProfileEnclave || call.Run() == nil {
		return nil, errHarnessBashCall
	}
	if self.container == nil {
		return nil, ErrHarnessContainerUnavailable
	}
	command, timeout, err := self.command(args)
	if err != nil {
		return nil, err
	}
	// Only a measured daemon can offer the person a crossing (§7.8).
	// The run checks it while recording the container taint below.
	marks, err := call.Run().Marks()
	if err != nil || marks&HarnessMarkPrivate != 0 && call.Run().crossingRole() == nil {
		return nil, errHarnessBashPrivate
	}
	// write-ahead: the run reads as the container's before anything runs there (D-HARN-11), or as one that reads
	// something untrusted where the command is the Harness's own, whose caller registers what the model reads of it
	taint := func() error { return call.Run().Taint(ctx, harnessContainerTaint) }
	if call.opening && marks&HarnessMarkPrivate == 0 {
		taint = func() error { return call.Run().taintCovered(ctx) }
	}
	if err := taint(); err != nil {
		return nil, fmt.Errorf("the run's taint did not persist, so the command did not start: %w", err)
	}
	// nobody types into a measured agent's room, where the marks are the command's own text
	if call.measuredRoom() == nil && strings.ContainsAny(command, humanOpen+humanClose) {
		secure, ok := self.container.(interface {
			HumanEnclaveHost
			HumanInput() *HumanInput
		})
		if !ok {
			// an enclave has no dialog of its own, and a call's dialog goes to no other device (QD-2000)
			return nil, ErrHumanInputUnavailable
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := self.clock.AfterFunc(timeout, cancel)
		defer stop()
		input := secure.HumanInput()
		if input != nil {
			call.Run().humanInput.Store(input)
		}
		result, err := input.bash(ctx, secure, "", HumanInputRequest{RunId: call.Run().Id(), AgentId: call.AgentId(), Tool: "bash", Call: command, Tainted: call.Run().Tainted()})
		if err != nil {
			return nil, err
		}
		out, err := json.Marshal(result)
		if err != nil {
			return nil, ErrHumanInputEnclave
		}
		return &HarnessToolResult{Text: string(out), Details: out, Trust: HarnessToolUntrusted}, nil
	}
	if call.commandSyntax {
		started := self.clock.Now()
		check, err := self.executeCommand(ctx, []string{harnessBashShellPath, "-n", harnessBashShellFlag, command}, timeout)
		if err != nil {
			return nil, err
		}
		timeout -= self.clock.Now().Sub(started)
		if check.timedOut || timeout <= 0 {
			check.timedOut = true
			return harnessBashOutcome(call.Run(), check)
		}
		if check.exitCode != 0 {
			return harnessBashOutcome(call.Run(), check)
		}
	}
	outcome, err := self.executeCommand(ctx, []string{harnessBashShellPath, harnessBashShellFlag, command}, timeout)
	if err != nil {
		return nil, err
	}
	return harnessBashOutcome(call.Run(), outcome)
}

// Execute with the same private-mark check and write-ahead taint already made by Execute.
// Both passes run only in the agents' container under a single command timeout.
func (self *harnessBashTool) executeCommand(ctx context.Context, argv []string, timeout time.Duration) (*harnessEnclaveProcessOutcome, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil, errHarnessBashCall
	}
	directory := call.enclaveDir
	room := call.measuredRoom()
	var env []string
	if room != nil {
		// a measured agent's command enters its room, with the room's own homes and no cache of another run's
		directory, argv, env = room.root, room.argv(argv), room.env
	} else {
		shared, release, err := call.buildEnvironment(ctx, self.container)
		if err != nil {
			return nil, err
		}
		defer release()
		env = shared
	}
	capture := newHarnessEnclaveProcess(self.settings)
	if call.job != nil {
		call.job.watch(capture.snapshot)
	}
	process, err := self.container.Exec(ctx, &EnclaveContainerExec{
		User:   harnessBashUser,
		Dir:    directory,
		Argv:   argv,
		Env:    env,
		Stdout: &capture.stdout,
		Stderr: &capture.stderr,
	})
	if err != nil {
		if stopped := ctx.Err(); stopped != nil {
			// Stopped before its first process, which says nothing about the container. A command that gave its room to
			// the first pass is queued again (executeOnHost).
			return nil, stopped
		}
		return nil, err
	}
	call.commandStarted.Store(true)
	call.runCounts().hide()
	call.keepForAttempt(process)
	go capture.own(process, self.clock)
	if room == nil {
		finish := call.prefetchBuild(ctx, self.container, argv)
		defer finish()
	}
	outcome, err := capture.wait(ctx, self.clock, timeout, self.settings.BashStopTimeout)
	if err != nil {
		return nil, err
	}
	if system, ok := process.(EnclaveContainerMemoryKill); ok && !outcome.timedOut && outcome.exitCode != 0 {
		if peak, killed := system.MemoryKill(); killed {
			call.memoryKill.set(peak)
		}
	}
	if err := call.rescanContainerFiles(self.container); err != nil {
		return nil, err
	}

	return outcome, nil
}

// A syntax failure is a command result and carries the same untrusted provenance and display limits.
func harnessBashOutcome(run *HarnessRun, outcome *harnessEnclaveProcessOutcome) (*HarnessToolResult, error) {
	// a stream cut at its bound or by a stop can end inside a value the person hid
	if outcome.stdoutTruncated || outcome.timedOut {
		outcome.stdout = run.checkedStart(outcome.stdout)
	}
	if outcome.stderrTruncated || outcome.timedOut {
		outcome.stderr = run.checkedStart(outcome.stderr)
	}
	text, err := outcome.result()
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{answerKind: harnessAnswerCommand, Text: string(text), Details: text, Trust: HarnessToolUntrusted}, nil
}

// The result's JSON, its text as the command wrote it: no HTML escapes, each invalid UTF-8 sequence one U+FFFD.
func (self *harnessEnclaveProcessOutcome) result() ([]byte, error) {
	result := harnessBashResult{TimedOut: self.timedOut, Stdout: self.stdout, Stderr: self.stderr,
		StdoutTruncated: self.stdoutTruncated, StderrTruncated: self.stderrTruncated}
	if !self.timedOut {
		exitCode := self.exitCode
		result.ExitCode = &exitCode
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}
