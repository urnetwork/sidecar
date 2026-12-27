//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A prompt program as the owner's simplification of 2026-12-02 has it (QD-1647, S-PROGRAMS-7; DESIGN-COMPUTE §29.4,
// §29.5): its name the first prompt's first line after the record's redaction; its kind-58 version written when its
// first prompt arrives and at the person's acts, never at a later prompt or a launch; its agents and launches read
// from its runs and their cards, not from versions. The last two through the daemon's harness methods on one device,
// as TestNewSessionStartsPromptProgram drives them.

package sidecar_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// A prompt program's name is the first line left once the record's redaction has run over the whole prompt: a secret
// on it is marked before the cut and never kept, control characters read as spaces, the line is held to the bound, a
// prompt with no line left takes the fallback, and a session whose redactor cannot be read names its program by the
// fallback alone.
func TestPromptProgramNameIsRedacted(t *testing.T) {
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x57}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	noStore := func() (*sidecar.ProgramStore, error) { return nil, errors.New("no store in this test") }
	session, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{Store: noStore,
		Redactor: func() (*sidecar.Redactor, error) { return redactor, nil }})
	if err != nil {
		t.Fatal(err)
	}
	secret := "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	name := session.PromptProgramName("\n\n  Rotate "+secret+" on the build host\nthen redeploy", "lead")
	if strings.Contains(name, secret) || strings.Contains(name, "A1b2C3d4") || !strings.HasPrefix(name, "Rotate [REDACTED:") ||
		!strings.HasSuffix(name, "] on the build host") {
		t.Fatalf("the name of a prompt holding a secret: %q", name)
	}
	if name := session.PromptProgramName("Tab\tand\x1bescape", "lead"); name != "Tab and escape" {
		t.Fatalf("control characters named %q", name)
	}
	if name := session.PromptProgramName(" \n\t\n", "lead"); name != "lead" {
		t.Fatalf("a blank prompt named %q", name)
	}
	bound := sidecar.DefaultProgramSettings().NameMaxCharCount
	if name := session.PromptProgramName(strings.Repeat("word ", bound), "lead"); name == "" || bound < utf8.RuneCountInString(name) {
		t.Fatalf("a long first line named %d characters", utf8.RuneCountInString(name))
	}
	blind, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{Store: noStore,
		Redactor: func() (*sidecar.Redactor, error) { return nil, errors.New("the spool is not open") }})
	if err != nil {
		t.Fatal(err)
	}
	if name := blind.PromptProgramName("Rotate "+secret, "lead"); name != "lead" {
		t.Fatalf("a prompt no redactor read named its program %q", name)
	}
}

// A session's first prompt is redacted for its program before its run journals it, so the redaction list first meets
// what the person pasted there. The question it opens is still the run's (DESIGN-COMPUTE §37.7; SCRUB-1).
func TestPromptProgramAsksInItsRun(t *testing.T) {
	host := newTestProgramHost(t)
	list, err := sidecar.NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	host.redactor.SetList(list, func() bool { return true })
	// the real programs alone, as a Sidecar's Harness has them, with no counter over them
	sidecar.SetHarnessProgramsForTest(host.harness, host.records.HarnessPrograms)
	agent, _ := host.newSession("writer")
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Push with ghp_"+"A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	runId := agent.Run().Id()
	if len(view.Entries) != 1 || view.Entries[0].FirstSeenRunId == nil || *view.Entries[0].FirstSeenRunId != runId ||
		view.Entries[0].FirstSeenPlace != "prompt" || len(view.Entries[0].SeenAgainRunIds) != 0 {
		t.Fatalf("the pasted token is listed as %+v, not first met in run %s", view.Entries, runId)
	}
	if len(view.Asks) != 1 || view.Asks[0].RunId == nil || *view.Asks[0].RunId != runId {
		t.Fatalf("the pasted token opened the questions %+v, not run %s's", view.Asks, runId)
	}
}

// The first prompt writes the program's one version; later prompts and a launch write none; the person's act (a
// rename, written as the later tasks' acts are, replacing the newest version) writes the next, which the session's
// later prompts leave standing; and a record retried over a version that stands, as after a restart, counts as
// recorded and writes nothing.
func TestPromptProgramRecordedAtStartAndActs(t *testing.T) {
	host := newTestProgramHost(t)
	agent, _ := host.newSession("writer")
	program := *sidecar.HarnessAgentProgramForTest(agent)
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Write the launch announcement")
	first := host.programVersion(program)
	if first.Program.Name != "Write the launch announcement" || len(host.versionsOf(program)) != 1 {
		t.Fatalf("the first prompt's version: %+v", first.Program)
	}

	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Make it shorter")
	// the child's end wakes its parent, whose turn on it ends before the person writes again (D-PAR-6)
	heard := make(chan struct{}, 1)
	unsubscribe := agent.Subscribe(func(event *sidecar.HarnessEvent) {
		if event.Type == sidecar.HarnessEventAgentEnd {
			select {
			case heard <- struct{}{}:
			default:
			}
		}
	})
	defer unsubscribe()
	child, err := host.harness.Launch(t.Context(), agent.Id(), &sidecar.HarnessLaunchSpec{
		Name: "editor", Model: testProgramModel, Instructions: "Proofread the announcement.",
	})
	if err != nil {
		t.Fatal(err)
	}
	host.idle(child)
	select {
	case <-heard:
	case <-time.After(sidecar.ScaledForTest(60 * time.Second)):
		t.Fatal("the child's end woke no turn of its parent")
	}
	host.idle(agent)
	if versions := host.versionsOf(program); len(versions) != 1 {
		t.Fatalf("a later prompt and a launch left %d versions", len(versions))
	}

	renamed := *first.Program
	renamed.Name = "Launch announcement"
	if _, err := host.store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: &renamed, Replaces: &first.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "One more pass")
	newest := host.programVersion(program)
	if versions := host.versionsOf(program); len(versions) != 2 || newest.Program.Name != "Launch announcement" ||
		newest.Replaces == nil || *newest.Replaces != first.EntryId {
		t.Fatalf("after the person's rename: %d versions, the newest %+v", len(versions), newest)
	}
	asked, errs := host.records.asked()
	if len(asked) != 1 || errs[0] != nil {
		t.Fatalf("the session asked %d records: %v", len(asked), errs)
	}

	retried := *asked[0]
	retried.Name = "Another first line"
	if err := host.records.HarnessPrograms.RecordPromptProgram(t.Context(), &retried); err != nil {
		t.Fatalf("a record retried over a standing version: %v", err)
	}
	if versions := host.versionsOf(program); len(versions) != 2 || host.programVersion(program).Program.Name != "Launch announcement" {
		t.Fatalf("the retry wrote over the person's act: %d versions", len(versions))
	}
}

// A prompt program's agents are its runs': the session's agent and the two children it launches each run with the
// program on their run's root, which ProgramOfRun reads back from the record, and each child's card names the
// session's agent as its parent, the launch; the vault holds the one version the first prompt wrote, whose agents are
// its entry alone. Another session's runs read as its own program.
func TestPromptProgramReadsAgentsFromItsRuns(t *testing.T) {
	host := newTestProgramHost(t)
	lead, _ := host.newSession("lead")
	program := *sidecar.HarnessAgentProgramForTest(lead)
	host.prompt(lead, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Plan the quarterly report")
	children := []sidecar.HarnessAgent{}
	for _, name := range []string{"researcher", "drafter"} {
		child, err := host.harness.Launch(t.Context(), lead.Id(), &sidecar.HarnessLaunchSpec{
			Name: name, Model: testProgramModel, Instructions: "Help with the report.",
		})
		if err != nil {
			t.Fatal(err)
		}
		host.idle(child)
		children = append(children, child)
	}
	other, _ := host.newSession("other")
	host.prompt(other, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Book the venue")
	otherProgram := *sidecar.HarnessAgentProgramForTest(other)
	if otherProgram == program {
		t.Fatal("two sessions share a program")
	}

	agents := []string{}
	for _, agent := range append([]sidecar.HarnessAgent{lead}, children...) {
		if root := host.programOfRun(agent.Run().Id()); root == nil || *root != program {
			t.Fatalf("%s's run reads as program %v, not %s", agent.Name(), root, program)
		}
		agents = append(agents, agent.Name())
	}
	if len(agents) != 3 {
		t.Fatalf("the program's runs hold agents %v", agents)
	}
	for _, child := range children {
		if parent := host.skill.parentOf(child.Name()); parent == nil || *parent != lead.Id() {
			t.Fatalf("%s's card names parent %v, not the session's agent", child.Name(), parent)
		}
	}
	if root := host.programOfRun(other.Run().Id()); root == nil || *root != otherProgram {
		t.Fatalf("the other session's run reads as program %v", root)
	}
	version := host.programVersion(program)
	if versions := host.versionsOf(program); len(versions) != 1 || len(version.Program.Agents) != 1 ||
		version.Program.Agents[0].Spec.Name != lead.Name() || len(version.Program.Edges) != 0 {
		t.Fatalf("the vault holds %d versions, the newest with agents %+v and edges %+v", len(versions),
			version.Program.Agents, version.Program.Edges)
	}
}

// An unavailable store or a changed scope must prevent a pending capture from writing a version.
func TestPromptProgramRejectsUnavailableCaptureOrChangedScope(t *testing.T) {
	host := newTestProgramHost(t)
	unavailable, err := sidecar.NewProgramSession(&sidecar.ProgramSessionArgs{
		Store:    func() (*sidecar.ProgramStore, error) { return host.store, nil },
		Redactor: func() (*sidecar.Redactor, error) { return nil, errors.New("redactor unavailable") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if start, err := unavailable.CapturePromptProgram("do not persist", "lead"); start != nil || err == nil {
		t.Fatal("a missing redactor did not refuse the capture")
	}
	for _, bad := range []string{" \t\n", "bad\x00task", "\xff", strings.Repeat("x", sidecar.DefaultProgramSettings().RunInputMaxByteCount+1)} {
		if start, err := host.records.CapturePromptProgram(bad, "lead"); start != nil || err == nil {
			t.Fatal("an unusable prompt produced a capture")
		}
	}
	host.redactor.SetPiiHashing(false)
	start, err := host.records.CapturePromptProgram("First task\nContact alice@example.com", "lead")
	if err != nil {
		t.Fatal(err)
	}
	start.ProgramId, start.RunId = sidecar.NewId(), sidecar.NewId()
	start.Entry = sidecar.HarnessAgentSpec{Name: "lead", Model: testProgramModel, Profile: sidecar.HarnessProfileLocal}
	other := newTestProgramHost(t)
	if err := other.records.RecordPromptProgram(t.Context(), start); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Fatal("a pending definition could cross vaults")
	}
	host.redactor.SetPiiHashing(true)
	if err := host.records.RecordPromptProgram(t.Context(), start); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Fatal("a pending definition survived stricter redaction")
	}
	if len(host.versionsOf(start.ProgramId)) != 0 || len(other.versionsOf(start.ProgramId)) != 0 {
		t.Fatal("a refused retry appended a version")
	}
}

// Once the first turn is unusable, a later message cannot become the saved prompt.
func TestPromptProgramNoReplacementAfterUnusableFirstTurn(t *testing.T) {
	host := newTestProgramHost(t)
	host.router.answers = []string{"Waiting.", "Answered."}
	agent, _ := host.newSession("planner")
	id := *sidecar.HarnessAgentProgramForTest(agent)
	if err := agent.Prompt(t.Context(), " \t\n", nil); err != nil {
		t.Fatal(err)
	}
	host.idle(agent)
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "A later turn")
	if len(host.versionsOf(id)) != 0 {
		t.Fatal("a later turn replaced the unusable first prompt")
	}
}
