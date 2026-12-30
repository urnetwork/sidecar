//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The bridge accepts argv, never shell syntax. Literal punctuation, empty arguments and spaces
// survive one parse without granting access to a person's controls or a typed boundary.
func TestHarnessUrTerminalScope(t *testing.T) {
	words := []string{"agents", "summary", "it's a test; $value", "literal \\ slash", ""}
	got, err := harnessUrWords(harnessTerminalLine(words))
	if err != nil || !slices.Equal(words, got) {
		t.Fatalf("%q %v", got, err)
	}
	for _, args := range [][]string{{"agents", "send"}, {"models", "set"}, {"ssh", "example"}, {"bash", "help"}, {"secrets", "list"}, {"evs", "delete", "repository"}} {
		if usage, _ := HarnessCommandUsage(args); usage != "" {
			t.Errorf("intercepted %q as %s", args, usage)
		}
	}
	for _, args := range [][]string{{"jobs", "stop"}, {"mentor", "ask"}, {"result", "read"}, {"memory", "note"}} {
		h := &Harness{}
		if _, err := h.terminalCommand(t.Context(), &HarnessCommandParams{Words: args}, nil, nil); !errors.Is(err, errHarnessCommandNoRun) {
			t.Errorf("unbound %q: %v", args, err)
		}
	}
	if _, err := HarnessCommandDaemonMethod(nil).Handler(t.Context(), &DaemonCall{Params: []byte(`{"words":["support","ls"]}`)}); err == nil {
		t.Fatal("missing peer identity treated as a person")
	}
}

// HSTR-17. A terminal mutation without any bound process belongs to the member. A read of
// unattributed content taints both bound callers before any reply is delivered.
func TestHarnessUrTerminalBindsEveryAncestor(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{repoId: "notes"}
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		return map[Id]EvsRepoRemote{repoId: {Url: "ur://acme/notes"}}
	}
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	body := "one line"
	write := &HarnessCommandParams{Words: []string{"evs", "write", "ur://acme/notes/plan.md"}, Stdin: &body}
	if _, err := world.harness.terminalCommand(t.Context(), write, nil, nil); err != nil {
		t.Fatal(err)
	}
	writes := repo.written()
	if len(writes) != 1 || writes[0].AgentId != nil || writes[0].Tainted {
		t.Fatalf("terminal attribution %+v", writes)
	}
	repo.put("notes.md", "A saved note", NewId(), nil)
	other := newHarnessTestRun(t, world.runs, nil)
	bound := []*RunFile{{RunId: world.run.Id()}, {RunId: other.Id()}}
	read := &HarnessCommandParams{Words: []string{"evs", "read", "ur://acme/notes/notes.md"}}
	reply, err := world.harness.terminalCommand(t.Context(), read, bound, nil)
	if err != nil || reply.Trust != HarnessToolUntrusted || !world.run.Tainted() || !other.Tainted() {
		t.Fatalf("reply %+v %v, tainted %t %t", reply, err, world.run.Tainted(), other.Tainted())
	}
	// The same data is withheld where any caller cannot record its taint.
	missing := []*RunFile{{RunId: world.run.Id()}, {RunId: NewId()}}
	if reply, err := world.harness.terminalCommand(t.Context(), read, missing, nil); !errors.Is(err, errHarnessCommandCaller) || reply != nil {
		t.Fatalf("a missing ancestor returned %+v: %v", reply, err)
	}
	world.harness.runs = &harnessFailingTaintRuns{HarnessRunStore: world.runs}
	if reply, err := world.harness.terminalCommand(t.Context(), read, bound, nil); err == nil || reply != nil {
		t.Fatalf("a failed taint returned %+v: %v", reply, err)
	}
}

// ur skills read, for a harness that can't open a skill by itself (§15.1): the text that ur install writes, whether or not
// a run calls, with nothing read that could taint it. A name is all that it takes.
func TestHarnessUrTerminalReadsASkill(t *testing.T) {
	world := newHarnessTestWorld(t, nil, testSkillReadHarnessTools(), nil)
	run := newHarnessTestRun(t, world.runs, nil)
	read := func(bound []*RunFile, words ...string) (*HarnessCommandReply, error) {
		return world.harness.terminalCommand(t.Context(), &HarnessCommandParams{Words: append([]string{"skills", "read"}, words...)}, bound, nil)
	}
	for name, golden := range map[string]string{SkillName: "sidecar.installed.md", SkillGoName: "sidecar-go.md", SkillMailName: "sidecar-mail.md"} {
		want := testSkillReadFixture(t, "testdata/skill/"+golden)
		for _, bound := range [][]*RunFile{nil, {{RunId: run.Id()}}} {
			if reply, err := read(bound, name); err != nil || reply.Text != want || reply.Trust != HarnessToolTrusted {
				t.Errorf("%s with %d runs: %+v, %v", name, len(bound), reply, err)
			}
		}
	}
	if run.Tainted() {
		t.Error("a skill tainted the run that read it")
	}
	if _, err := read(nil, "sidecar-future"); !errors.Is(err, ErrSkillReadUnknown) {
		t.Errorf("a skill that isn't there: %v", err)
	}
	for _, words := range [][]string{{}, {""}, {"../sidecar"}, {SkillName, SkillGoName}, {"--name", SkillName, SkillName}} {
		if reply, err := read(nil, words...); err == nil {
			t.Errorf("%q answers %+v", words, reply)
		}
	}
	if _, takesInput := HarnessCommandUsage([]string{"skills", "read", SkillName}); takesInput {
		t.Error("it waits for input")
	}
}

// HSTR-16. The command grammar maps the CLI's positional web queries and date flags to the real
// typed schemas. A caller cannot override the array or duplicate the corresponding typed field.
func TestHarnessUrUsesCliSearchAndCalendarArguments(t *testing.T) {
	search := &WebSearchTool{settings: DefaultWebSearchSettings()}
	for _, row := range []struct {
		name   string
		schema []byte
		args   []string
		want   string
	}{
		{name: "web-search", schema: search.Schema(), args: []string{"release notes", "bug fixes", "--objective=Find changes", "--mode", WebSearchModeFast}, want: `{"mode":"fast","objective":"Find changes","queries":["release notes","bug fixes"]}`},
		{name: "web-search", schema: search.Schema(), args: []string{"--queries", `["injected"]`}},
		{name: "calendar list", schema: calendarListSchema, args: []string{"--from=2026-12-14", "--to", "2026-12-15"}, want: `{"end":"2026-12-15","start":"2026-12-14"}`},
		{name: "calendar list", schema: calendarListSchema, args: []string{"--from=today", "--start=today", "--to=tomorrow"}},
		{name: "agents ls", schema: agentToolListSchema, args: []string{"--retired"}, want: `{"include_retired":true}`},
	} {
		commands := harnessUrCommands()
		index := slices.IndexFunc(commands, func(cmd harnessUrCommand) bool { return cmd.name == row.name })
		shape, ok := readHarnessToolSchemaJSON(row.schema)
		if !ok || index < 0 {
			t.Fatalf("missing command or schema for %s", row.name)
		}
		data, err := commands[index].arguments(t.Context(), nil, row.args, nil, compileHarnessToolSchema(shape), DefaultHarnessSettings().ToolRefusalByteCount)
		if (err != nil) != (row.want == "") || string(data) != row.want {
			t.Errorf("%s %q got %s %v, want %s", row.name, row.args, data, err, row.want)
		}
	}
}

// A typo suggests a command the run can use without disclosing the misspelled input.
func TestHarnessUrSuggestsAnAvailableCommand(t *testing.T) {
	spec := harnessToolSpecs[harnessToolUr]
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{harnessToolUr: spec})
	agent := world.agent(t, harnessStrengthTestWeakModel)
	_, err := agent.urInvocation(t.Context(), spec, []byte(`{"command":"ur lss unpublished"}`))
	if err == nil || !strings.Contains(err.Error(), "ur ls") || strings.Contains(err.Error(), "unpublished") {
		t.Fatalf("unsafe or missing hint: %v", err)
	}
}

// A terminal caller with exactly one verified ancestor can use its mentor. An asserted identity
// never lends a different run the pairing or increases the tool ceiling.
func TestHarnessUrTerminalMentorUsesOnlyTheBoundRun(t *testing.T) {
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr]})
	current := world.agent(t, harnessStrengthTestWeakModel)
	other := world.agent(t, harnessStrengthTestWeakModel)
	mentor := &harnessTestTool{name: "mentor_ask", tier: HarnessToolTierRead, schema: []byte(`{"type":"object","properties":{"question":{"type":"string"}},"required":["question"],"additionalProperties":false}`)}
	current.toolSet.add(mentor.name, mentor, &HarnessToolSpec{Name: mentor.name, BuiltIn: true, Profiles: []HarnessProfile{HarnessProfileLocal}})
	if command, ok := harnessTerminalCommand([]string{"reviewer", "ask"}); ok && command.tool == "mentor_ask" {
		t.Fatal("a reviewer command acquired the paired mentor")
	}
	params := &HarnessCommandParams{Words: []string{"mentor", "ask", "Is this complete?"}}
	bound := &RunFile{RunId: current.run.Id()}
	otherRun := &RunFile{RunId: other.run.Id()}
	claim := &SidecarAgent{Label: current.name, Id: &current.id}
	if reply, err := world.harness.terminalCommand(t.Context(), params, []*RunFile{bound}, nil); err != nil || reply.Text != "ok" {
		t.Fatalf("paired terminal got %+v, %v", reply, err)
	}
	for _, runs := range [][]*RunFile{{otherRun}, {bound, otherRun}, nil} {
		if _, err := world.harness.terminalCommand(t.Context(), params, runs, claim); err == nil {
			t.Fatal("pairing crossed a run boundary")
		}
	}
	current.spec.Tools = []string{harnessToolUr}
	if _, err := world.harness.terminalCommand(t.Context(), params, []*RunFile{bound}, nil); err == nil {
		t.Fatal("terminal bypassed the paired agent's tool ceiling")
	}
}
