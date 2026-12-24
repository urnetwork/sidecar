//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Claude Code and Codex under test, each its own released program in a sandbox, with the settings `ur install` wrote.
// What a run opened is read from the session files the program itself leaves in its home.

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// What one run left.
type runEvidence struct {
	// The harness's own record, the session's file first, and each file's name for the check's folder.
	form  sidecar.SkillTranscriptForm
	files [][]byte
	names []string
	// The stand-in's journal of the calls it answered; empty for the Harness, whose record names every tool.
	tools []byte
	// The end of what the harness printed.
	output   string
	exitCode int
	timedOut bool
}

// Runs requests on one harness.
type openingRunner interface {
	// The harness's release, for the report.
	version() string
	// How the skills came to be where the harness finds them, for the report.
	installed() string
	// Each skill's text as it stands there, by name.
	texts() map[string]string
	// Whether a session has to open the core skill, or always has it in its prompt.
	opensCore() bool
	// Runs one request in a folder of its own, its model calls through the meter.
	run(ctx context.Context, directory string, request *openingRequest, meter *runMeter) (*runEvidence, error)
}

// An attached harness.
type attachedRunner struct {
	settings *openingSettings
	pair     *openingPair
	home     *releaseHome
	// This program.
	self string
	// The folder with the harness's program and what it brings, and the program below it.
	folder  string
	program string
	release string
}

// Prepares a harness from its program's path: its release's name, and a home with ur installed.
func newAttachedRunner(ctx context.Context, settings *openingSettings, pair *openingPair, directory string, self string, binary string, ur string) (*attachedRunner, error) {
	if binary == "" {
		return nil, fmt.Errorf("name the %s program with -harness: none is looked for on this machine", pair.Harness)
	}
	resolved, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return nil, err
	}
	if resolved, err = filepath.Abs(resolved); err != nil {
		return nil, err
	}
	runner := &attachedRunner{settings: settings, pair: pair, self: self, folder: filepath.Dir(resolved), program: filepath.Base(resolved)}
	if filepath.Base(runner.folder) == "bin" {
		// Codex keeps its search program beside its bin/
		runner.folder = filepath.Dir(runner.folder)
		runner.program = filepath.Join("bin", runner.program)
	}
	if runner.home, err = makeReleaseHome(ctx, directory, pair.Harness, self, ur, settings); err != nil {
		return nil, err
	}
	question := runner.command(directory)
	question.words = append(question.words, "--version")
	ctx, cancel := context.WithTimeout(ctx, settings.InstallTimeout)
	defer cancel()
	result, err := question.run(ctx)
	if err != nil {
		return nil, err
	}
	if result.exitCode != 0 || result.timedOut {
		return nil, fmt.Errorf("the harness didn't say its version, and said:\n%s", result.output)
	}
	runner.release = strings.TrimSpace(result.output)
	return runner, nil
}

func (self *attachedRunner) version() string {
	return self.release
}

func (self *attachedRunner) installed() string {
	return self.home.installed
}

func (self *attachedRunner) texts() map[string]string {
	return self.home.texts
}

func (self *attachedRunner) opensCore() bool {
	return true
}

// The harness's program in a run's sandbox, with no words of its own yet.
func (self *attachedRunner) command(directory string) *sandboxCommand {
	return &sandboxCommand{
		directory:   directory,
		self:        self.self,
		ur:          self.self,
		harness:     self.folder,
		words:       []string{filepath.Join(sandboxHarness, self.program)},
		outputLimit: self.settings.OutputByteCount,
		stopTimeout: self.settings.StopTimeout,
	}
}

func (self *attachedRunner) run(ctx context.Context, directory string, request *openingRequest, meter *runMeter) (*runEvidence, error) {
	if err := self.home.makeRun(ctx, directory, request); err != nil {
		return nil, err
	}
	stop, err := serveMeter(filepath.Join(directory, "meter"), meter)
	if err != nil {
		return nil, err
	}
	defer stop()
	command := self.command(directory)
	command.ended = meter.stopped
	// by standard input, so that no list of this machine's processes shows a request
	command.input = request.Request
	form := sidecar.SkillTranscriptClaude
	switch self.pair.Harness {
	case harnessClaude:
		command.environment = []string{
			"ANTHROPIC_BASE_URL=http://" + meterAddress,
			"ANTHROPIC_API_KEY=" + placeholderKey,
			// a side call, such as a page's summary, goes to the one model that has a price here
			"ANTHROPIC_DEFAULT_HAIKU_MODEL=" + self.pair.Model,
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
			// as with the provider's own address: the tools of ur's server are named, and loaded when asked for
			"ENABLE_TOOL_SEARCH=true",
		}
		command.words = append(command.words, "--print", "--verbose", "--output-format", "stream-json",
			"--permission-mode", "bypassPermissions", "--model", self.pair.Model)
	case harnessCodex:
		form = sidecar.SkillTranscriptCodex
		command.environment = []string{
			"CODEX_HOME=" + sandboxHome + "/.codex",
			"PATH=" + filepath.Dir(sandboxUr) + ":" + sandboxHarness + "/codex-path:/usr/local/bin:/usr/bin:/bin",
			"OPENINGS_KEY=" + placeholderKey,
		}
		command.words = append(command.words, "exec", "--json", "--skip-git-repo-check", "--dangerously-bypass-approvals-and-sandbox",
			"-c", `model="`+self.pair.Model+`"`,
			"-c", `model_provider="meter"`,
			"-c", `model_providers.meter={name="OpenAI",base_url="http://`+meterAddress+`/v1",wire_api="responses",env_key="OPENINGS_KEY"}`,
			"-")
	default:
		return nil, fmt.Errorf("no attached harness is named %s", self.pair.Harness)
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.RunTimeout)
	defer cancel()
	result, err := command.run(ctx)
	if err != nil {
		return nil, err
	}
	meter.answering.Wait()
	evidence := &runEvidence{form: form, output: result.output, exitCode: result.exitCode, timedOut: result.timedOut}
	if evidence.tools, err = os.ReadFile(filepath.Join(directory, "meter", toolJournalFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return evidence, evidence.read(filepath.Join(directory, "home"), self.pair.Harness)
}

// Where each harness keeps its sessions, below the home folder.
var harnessSessionFolders = map[string]string{
	harnessClaude: ".claude/projects",
	harnessCodex:  ".codex/sessions",
}

// Reads the session's files, its own first. None is a missing record, which isn't an error.
func (self *runEvidence) read(home string, harness string) error {
	folder := filepath.Join(home, filepath.FromSlash(harnessSessionFolders[harness]))
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !entry.Type().IsRegular() || filepath.Ext(path) != ".jsonl" {
			return err
		}
		name, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		self.names = append(self.names, filepath.ToSlash(name))
		return nil
	})
	if err != nil {
		return err
	}
	// Claude Code keeps a subagent's file in a folder below its session's; Codex names each by its time, the session's first
	slices.SortStableFunc(self.names, func(a string, b string) int {
		if harness == harnessClaude {
			if deeper := strings.Count(a, "/") - strings.Count(b, "/"); deeper != 0 {
				return deeper
			}
		}
		return strings.Compare(a, b)
	})
	for _, name := range self.names {
		data, err := os.ReadFile(filepath.Join(folder, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		self.files = append(self.files, data)
	}
	return nil
}

// Serves the meter on a socket in the folder, until the answer is called.
func serveMeter(folder string, meter *runMeter) (func(), error) {
	directory, err := os.Open(folder)
	if err != nil {
		return nil, err
	}
	// a socket's address holds about a hundred bytes, fewer than a deep folder's path, so it is named by the open folder
	listener, err := net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/%s", directory.Fd(), meterSocket))
	if err != nil {
		directory.Close()
		return nil, err
	}
	server := &http.Server{Handler: meter, ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(listener)
	return func() {
		_ = server.Close()
		directory.Close()
	}, nil
}
