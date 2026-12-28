//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// sidecar's own Harness under test. It runs in this process with the release's own prompt, skills and tools, and its
// model is an open one behind a chat completions API. Of its tools, the ones that read and change files work on a
// folder made for the run. The ones that would need a network answer from the fakes instead.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The skills a run places. The release's own, unless a test gives other descriptions.
type placedSkill struct {
	name        string
	description string
	body        string
}

// The Harness, run in process.
type harnessRunner struct {
	settings *openingSettings
	pair     *openingPair
	core     string
	// The tools of every run, built once.
	runTools func() (map[string]*sidecar.HarnessToolSpec, error)
	// Other skills than the release's, for a test of descriptions; nil for the release's.
	placed []*placedSkill
}

func newHarnessRunner(settings *openingSettings, pair *openingPair) (*harnessRunner, error) {
	core, err := sidecar.SkillTextForSet(sidecar.SkillProfileLocal, releaseSkills())
	if err != nil {
		return nil, err
	}
	runner := &harnessRunner{settings: settings, pair: pair, core: core}
	runner.runTools = sync.OnceValues(runner.tools)
	return runner, nil
}

func (self *harnessRunner) version() string {
	if sidecar.Version == "" {
		// only a release's own build has a version
		return "sidecar's Harness of this checkout"
	}
	return "sidecar's Harness " + sidecar.Version
}

func (self *harnessRunner) installed() string {
	return "in the Harness's own prompt and behind its skill_read, with the support skill switched on"
}

func (self *harnessRunner) opensCore() bool {
	return false
}

func (self *harnessRunner) texts() map[string]string {
	texts := map[string]string{}
	if self.placed != nil {
		for _, skill := range self.placed {
			texts[skill.name] = "---\nname: " + skill.name + "\ndescription: >-\n  " + skill.description + "\n---\n\n" + skill.body
		}
		return texts
	}
	set := releaseSkills()
	for _, skill := range set {
		if skill.Name == sidecar.SkillName {
			// it is always in the prompt, and so has no rate
			continue
		}
		if text, err := skill.Text(sidecar.SkillProfileLocal, set); err == nil {
			texts[skill.Name] = text
		}
	}
	return texts
}

func (self *harnessRunner) run(ctx context.Context, directory string, request *openingRequest, meter *runMeter) (*runEvidence, error) {
	if err := makeRunFolders(directory); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: meter, ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(listener)
	defer server.Close()
	ctx, cancel := context.WithTimeout(ctx, self.settings.RunTimeout)
	defer cancel()

	tools, err := self.runTools()
	if err != nil {
		return nil, err
	}
	workspaces := filepath.Join(directory, "home")
	harness, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Router:          &chatRouter{base: "http://" + listener.Addr().String(), model: self.pair.Model},
		Journal:         newMemoryJournal(),
		Skill:           &fixedSkill{text: self.core},
		Runs:            newMemoryRuns(),
		Tools:           tools,
		Support:         func() (*sidecar.SupportClient, error) { return nil, errNoSupportHere },
		TurnHooks:       map[string]sidecar.HarnessTurnHook{},
		WorkspaceParent: workspaces,
	})
	if err != nil {
		return nil, err
	}
	defer harness.Close()
	agent, err := harness.NewAgent(ctx, &sidecar.HarnessAgentSpec{Name: "sam", Model: chatModelName, MaxTurnCount: self.settings.TurnCount})
	if err != nil {
		return nil, err
	}
	// the agent's workspace was made just now, beside the folders every run has
	entries, err := os.ReadDir(workspaces)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != "plum" && entry.Name() != ".local" {
			if err := makeProject(ctx, filepath.Join(workspaces, entry.Name()), request); err != nil {
				return nil, err
			}
		}
	}
	record := &eventRecord{settled: make(chan struct{})}
	defer agent.Subscribe(record.take)()
	if err := agent.Prompt(ctx, request.Request, nil); err != nil {
		return nil, errors.New("the Harness refused the prompt")
	}
	evidence := &runEvidence{form: sidecar.SkillTranscriptHarness, names: []string{"events.jsonl"}}
	select {
	case <-record.settled:
	case <-ctx.Done():
		evidence.timedOut = true
	}
	meter.answering.Wait()
	evidence.files = [][]byte{record.bytes()}
	return evidence, nil
}

// The events of one agent, one a line, as `ur harness --json` prints them.
type eventRecord struct {
	stateLock sync.Mutex
	data      []byte
	ended     bool
	settled   chan struct{}
}

func (self *eventRecord) take(event *sidecar.HarnessEvent) {
	data, err := event.Json()
	if err != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if event.Type == sidecar.HarnessEventMessageUpdate || self.ended {
		return
	}
	self.data = append(append(self.data, data...), '\n')
	if event.Type == sidecar.HarnessEventAgentSettled {
		self.ended = true
		close(self.settled)
	}
}

func (self *eventRecord) bytes() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.data)
}

// The Harness's own tools that do in a run what they do for a person: they read and change only the run's workspace, or
// the Harness's own state.
var harnessOwnTools = []string{"read", "write", "edit", "ls", "grep", "find", sidecar.HarnessToolRg, sidecar.HarnessToolResultRead,
	sidecar.HarnessToolSkillRead}

// The tools of a phone's agents alone: they reach the folders that the person picked there (DESIGN-COMPUTE.md §16.8, owner
// decision 1593). The made-up person works on a laptop, where the release offers none of them.
var phoneTools = []string{sidecar.HarnessToolFolderList, sidecar.HarnessToolFolderRead, sidecar.HarnessToolFolderWrite, sidecar.HarnessToolFolderDelete}

var errNoSupportHere = errors.New("no support service is reached from a check")

// The tools of a run: every one that the release registers for a person's own device and offers on a laptop, as it
// describes them. The Harness's own above work as they are. The rest answer from the fakes, and so do those that need a
// network, which are described as ur's MCP server describes them.
func (self *harnessRunner) tools() (map[string]*sidecar.HarnessToolSpec, error) {
	// a Harness that never runs an agent, for the tools it builds
	template, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Router:  &chatRouter{},
		Journal: newMemoryJournal(),
		Skill:   &fixedSkill{text: self.core},
		Runs:    newMemoryRuns(),
		Support: func() (*sidecar.SupportClient, error) { return nil, errNoSupportHere },
	})
	if err != nil {
		return nil, err
	}
	defer template.Close()
	tools := map[string]*sidecar.HarnessToolSpec{}
	fake := func(tool *ownTool, spec *sidecar.HarnessToolSpec) error {
		answer := toolFakes[tool.Name]
		if answer == nil {
			return fmt.Errorf("the Harness's tool %s has no made-up answer", tool.Name)
		}
		form, err := newToolForm(tool.InputSchema, nil)
		if err != nil {
			return fmt.Errorf("the form of the Harness's tool %s can't be read: %w", tool.Name, err)
		}
		spec.Name = tool.Name
		spec.Profiles = []sidecar.HarnessProfile{sidecar.HarnessProfileLocal}
		spec.New = func(*sidecar.Harness) (sidecar.HarnessTool, error) {
			return &fakeHarnessTool{tool: tool, form: form, fake: answer}, nil
		}
		tools[tool.Name] = spec
		return nil
	}
	for _, name := range template.Tools().Names(sidecar.HarnessProfileLocal) {
		if slices.Contains(phoneTools, name) {
			continue
		}
		tool, spec, _ := template.Tools().Tool(name, sidecar.HarnessProfileLocal)
		if spec.WeakOnly || slices.Contains(harnessOwnTools, name) {
			tools[name] = spec
			continue
		}
		own := &ownTool{Name: name, Description: tool.Description(), InputSchema: tool.Schema()}
		if err := fake(own, &sidecar.HarnessToolSpec{Skill: spec.Skill}); err != nil {
			return nil, err
		}
	}
	for _, own := range ownTools().tools {
		if tools[own.Name] == nil && sidecar.HarnessToolRegistered(own.Name) {
			if err := fake(own, &sidecar.HarnessToolSpec{}); err != nil {
				return nil, err
			}
		}
	}
	if self.placed != nil {
		lines := []string{"Integration skills: each covers one area of sidecar. Before you work in an area, read its skill with skill_read by its name."}
		for _, skill := range self.placed {
			lines = append(lines, "- "+skill.name+": "+skill.description)
		}
		tools[sidecar.HarnessToolSkillRead] = &sidecar.HarnessToolSpec{
			Name:     sidecar.HarnessToolSkillRead,
			Profiles: []sidecar.HarnessProfile{sidecar.HarnessProfileLocal},
			Skill:    &sidecar.HarnessToolSkill{Name: "integration_skills", Text: strings.Join(lines, "\n")},
			New: func(*sidecar.Harness) (sidecar.HarnessTool, error) {
				return &placedSkillTool{placed: self.placed}, nil
			},
		}
	}
	return tools, nil
}

// One of our tools with a made-up answer.
type fakeHarnessTool struct {
	tool *ownTool
	form *toolForm
	fake *toolFake
}

func (self *fakeHarnessTool) Name() string        { return self.tool.Name }
func (self *fakeHarnessTool) Description() string { return self.tool.Description }
func (self *fakeHarnessTool) Schema() []byte      { return self.tool.InputSchema }
func (self *fakeHarnessTool) Mode() string        { return sidecar.HarnessToolParallel }
func (self *fakeHarnessTool) Tier() string        { return sidecar.HarnessToolTierRead }

var errRefusedArguments = errors.New(refusedArguments)

// Answers as the Harness's own tools do: the data alone, with the trust beside it.
func (self *fakeHarnessTool) Execute(_ context.Context, _ string, args []byte, _ func(*sidecar.HarnessToolUpdate)) (*sidecar.HarnessToolResult, error) {
	arguments, fits := self.form.arguments(args)
	if !fits {
		return nil, errRefusedArguments
	}
	call := &fakeCall{arguments: arguments, now: time.Now(), fence: harnessFence(self.fake.source)}
	trust := sidecar.HarnessToolTrusted
	if self.fake.trust == mcp.McpTrustUntrusted {
		trust = sidecar.HarnessToolUntrusted
	}
	return &sidecar.HarnessToolResult{Text: jsonText(self.fake.data(call)), Trust: trust}, nil
}

// skill_read over other skills than the release's.
type placedSkillTool struct {
	placed []*placedSkill
}

func (self *placedSkillTool) Name() string        { return sidecar.HarnessToolSkillRead }
func (self *placedSkillTool) Description() string { return "Read a skill by its name." }
func (self *placedSkillTool) Mode() string        { return sidecar.HarnessToolParallel }
func (self *placedSkillTool) Tier() string        { return sidecar.HarnessToolTierRead }
func (self *placedSkillTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}`)
}

func (self *placedSkillTool) Execute(_ context.Context, _ string, args []byte, _ func(*sidecar.HarnessToolUpdate)) (*sidecar.HarnessToolResult, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, err
	}
	for _, skill := range self.placed {
		if skill.name == in.Name {
			return &sidecar.HarnessToolResult{Text: skill.body, Trust: sidecar.HarnessToolTrusted}, nil
		}
	}
	return nil, sidecar.ErrSkillReadUnknown
}

// The core skill, and any name an agent asks for.
type fixedSkill struct {
	text string
}

func (self *fixedSkill) Text(sidecar.HarnessProfile) (string, error) {
	return self.text, nil
}

func (self *fixedSkill) Register(_ context.Context, registration *sidecar.HarnessAgentRegistration) (string, error) {
	return registration.Name, nil
}
