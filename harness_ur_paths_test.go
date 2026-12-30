//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// HSTR-17. A command's operand goes to the tool as it is, and the tool reads the place that it names. An address of another
// network, a path that climbs and a repo beside another's path write nothing, nor does a repo without a current grant.
func TestHarnessUrEvsUsesAdmittedRemote(t *testing.T) {
	network := newHarnessTestNetwork()
	id, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{id: "notes"}
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	agent := &harnessAgent{harness: world.harness, spec: &HarnessAgentSpec{}, strength: HarnessStrengthWeak, profile: HarnessProfileLocal}
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		return map[Id]EvsRepoRemote{id: {Url: "ur://acme/id:" + id.String()}}
	}
	run := func(line string) error {
		args, err := json.Marshal(map[string]string{"command": line, "stdin": "Today’s plan"})
		if err != nil {
			t.Fatal(err)
		}
		call, err := agent.urInvocation(t.Context(), harnessToolSpecs[harnessToolUr], args)
		if err != nil {
			return err
		}
		if call.spec.Name != HarnessToolEvsWrite {
			t.Fatalf("%s goes to %s", line, call.spec.Name)
		}
		_, err = world.call(t, call.spec.Name, string(call.args))
		return err
	}
	for _, line := range []string{"evs write ur://other/notes/today.md", "evs write ur://acme/notes/../today.md", "evs write ur://acme/notes/a --repo other", "evs write ur://acme/zebra/a"} {
		if err := run(line); err == nil || len(repo.writes) != 0 {
			t.Fatalf("%q wrote %d files, %v", line, len(repo.writes), err)
		}
	}
	const line = "evs write ur://acme/notes/today.md"
	if err := run(line); err != nil {
		t.Fatal(err)
	}
	if stored := repo.files["today.md"]; stored == nil || string(stored.content) != "Today’s plan" || len(repo.writes) != 1 || *repo.writes[0].Writes[0].IfBaseVersion != 0 {
		t.Fatal("the native path, body or expected base version changed")
	}
	// the same repo by its network's id, which another device may have shown, and as the tools write it
	for name, line := range map[string]string{"notes/other.md": "evs write " + EvsRepoIdUrl(network.Identity(), id) + "/notes/other.md", "more.md": "evs write /evs/notes/./more.md"} {
		if err := run(line); err != nil || repo.files[name] == nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	network.refused[protocol.AclAction_ACL_ACTION_WRITE] = map[Id]bool{id: true}
	if err := run("evs write ur://acme/notes/late.md"); err == nil || repo.files["late.md"] != nil {
		t.Fatal("wrote without a current grant")
	}
}

// HSTR-18. The agent can ask for a card for a file. It never invokes the person's editor.
func TestHarnessUrOpenOnlyListsFiles(t *testing.T) {
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr]})
	agent := world.agent(t, harnessStrengthTestWeakModel)
	call, err := agent.urInvocation(t.Context(), harnessToolSpecs[harnessToolUr], []byte(`{"command":"open release notes"}`))
	if err != nil || call.spec.Name != "find" || !strings.Contains(string(call.args), `"limit":5`) || !strings.Contains(string(call.args), "release notes") {
		t.Fatalf("open: %+v %v", call, err)
	}
	for _, name := range []string{"/bin/sh", "../ur", "PATH=/tmp rg x", "not_a_command"} {
		args, _ := json.Marshal(map[string]string{"command": name})
		if _, err := agent.urInvocation(t.Context(), harnessToolSpecs[harnessToolUr], args); err == nil || !strings.Contains(strings.ToLower(err.Error()), "no such command") {
			t.Fatalf("%s got %v", name, err)
		}
	}
}

// HSTR-18. ur open takes a path or words: a path is matched as one, and words are looked for in the files' names.
func TestHarnessUrOpenTellsWordsFromAPath(t *testing.T) {
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr]})
	agent := world.agent(t, harnessStrengthTestWeakModel)
	for command, want := range map[string]harnessFindArgs{
		"open notes/week.md": {Pattern: "notes/week.md"},
		"open week.md":       {Pattern: "week.md"},
		"open '*.md'":        {Pattern: "*.md"},
		"open odd":           {Query: "odd"},
		"open release notes": {Query: "release notes"},
		// words of a description, which no name is spelled as
		"open the v2.1 release notes": {Query: "the v2.1 release notes"},
		"open 'the and/or list'":      {Query: "the and/or list"},
		"open 'notes/week 1.md'":      {Query: "notes/week 1.md"},
		"open 'notes/week *.md'":      {Pattern: "notes/week *.md"},
	} {
		args, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		call, err := agent.urInvocation(t.Context(), harnessToolSpecs[harnessToolUr], args)
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		find := harnessFindArgs{}
		if err := json.Unmarshal(call.args, &find); err != nil || find.Pattern != want.Pattern || find.Query != want.Query {
			t.Errorf("%s asks find for %s: %v", command, call.args, err)
		}
	}
}

// HSTR-12. The shared source remains suitable for the installed skill. A weak run sees the command
// spelling for benign actions, and the typed name at a boundary.
func TestHarnessUrSkillUsesCommandsAndKeepsBoundaryNames(t *testing.T) {
	for _, profile := range []SkillProfile{SkillProfileLocal, SkillProfileEnclave, SkillProfileManaging} {
		skill, err := SkillText(profile)
		if err != nil {
			t.Fatal(err)
		}
		strong := harnessStrengthSkillText(HarnessStrengthStrong, skill)
		weak := harnessStrengthSkillText(HarnessStrengthWeak, skill)
		if !strings.Contains(strong, "agent_summary when reminded") || !strings.Contains(strong, harnessStrongLimits) ||
			!strings.Contains(weak, "ur agents summary is there") || strings.Contains(weak, "agent_summary") ||
			!strings.Contains(weak, "ur agents find") || !strings.Contains(weak, "agent_send") || strings.Contains(weak, "record_query") {
			t.Fatalf("skill for %s lost its status or command guidance", profile)
		}
	}
}

// The native ripgrep handler takes argv. The legacy local grep schema is a separate contract and
// an unavailable rg must not be sent through grep under a different grammar.
func TestHarnessUrKeepsNativeSearchGrammar(t *testing.T) {
	extra := map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr], HarnessToolRg: HarnessRgToolSpec()}
	world := newHarnessStrengthTestWorldWith(t, nil, extra)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	args := []byte(`{"command":"ur rg -n 'status line' notes"}`)
	resolved, err := agent.urInvocation(t.Context(), extra[harnessToolUr], args)
	if err != nil || resolved.spec.Name != HarnessToolRg || string(resolved.args) != `{"args":["-n","status line","notes"]}` {
		t.Fatalf("rg changed: %+v, %v", resolved, err)
	}
	without := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{harnessToolUr: extra[harnessToolUr]})
	if _, err := without.agent(t, harnessStrengthTestWeakModel).urInvocation(t.Context(), extra[harnessToolUr], args); err == nil {
		t.Fatal("an unregistered rg was treated as grep")
	}
}

// The mentor command can reach only an admitted pairing. A registry name alone and another
// agent's open pairing confer no authority.
func TestHarnessUrMentorUsesTheCallingAgentPair(t *testing.T) {
	ur := harnessToolSpecs[harnessToolUr]
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{harnessToolUr: ur})
	agent := world.agent(t, harnessStrengthTestWeakModel)
	other := world.agent(t, harnessStrengthTestWeakModel)
	command := []byte(`{"command":"ur mentor ask 'Is this complete?'"}`)
	mentor := &harnessTestTool{name: "mentor_ask", tier: HarnessToolTierRead, schema: []byte(`{"type":"object","properties":{"question":{"type":"string"}},"required":["question"],"additionalProperties":false}`)}
	agent.toolSet.add(mentor.name, mentor, &HarnessToolSpec{Name: mentor.name, BuiltIn: true, Profiles: []HarnessProfile{HarnessProfileLocal}})
	if _, err := agent.urInvocation(t.Context(), ur, []byte(`{"command":"ur reviewer ask why"}`)); err == nil {
		t.Fatal("a reviewer command acquired the paired mentor")
	}
	if _, err := other.urInvocation(t.Context(), ur, command); err == nil {
		t.Fatal("unpaired agent could call a mentor")
	}
	resolved, err := agent.urInvocation(t.Context(), ur, command)
	if err != nil || resolved.tool != mentor || string(resolved.args) != `{"question":"Is this complete?"}` {
		t.Fatalf("mentor dispatch %+v, %v", resolved, err)
	}
	agent.spec.Tools = []string{harnessToolUr}
	if _, err := agent.urInvocation(t.Context(), ur, command); err == nil {
		t.Fatal("pair escaped a tool ceiling")
	}
}

// A wait keeps its complete job list. A single-id reader or stopper cannot be used as a batch wait.
func TestHarnessUrJobsWaitArguments(t *testing.T) {
	var wait harnessUrCommand
	for _, command := range harnessUrCommands() {
		if command.name == "jobs wait" {
			wait = command
		}
	}
	shape, ok := readHarnessToolSchemaJSON([]byte(`{"type":"object","properties":{"ids":{"type":"array","minItems":1,"items":{"type":"string"}},"mode":{"type":"string","enum":["any","all"]},"timeout_ms":{"type":"integer","minimum":0}},"required":["ids","mode","timeout_ms"],"additionalProperties":false}`))
	if !ok {
		t.Fatal("invalid job fixture")
	}
	schema := compileHarnessToolSchema(shape)
	args, err := wait.arguments(t.Context(), nil, []string{"a", "--mode", "any", "b", "--timeout-ms=25"}, nil, schema, 256)
	if err != nil || string(args) != `{"ids":["a","b"],"mode":"any","timeout_ms":25}` {
		t.Fatalf("jobs wait %s, %v", args, err)
	}
	for _, words := range [][]string{
		{"--mode", "all", "--timeout-ms", "5"},
		{"a", "--mode", "sometimes", "--timeout-ms", "5"},
		{"a", "--mode", "all", "--timeout-ms", "-1"},
		{"a", "--mode", "all", "--timeout-ms", "5", "--ids", `["b"]`},
	} {
		if _, err := wait.arguments(t.Context(), nil, words, nil, schema, 256); err == nil {
			t.Errorf("accepted %q", words)
		}
	}
}

// A job read carries a one-based window. It never borrows a wait's array or timeout.
func TestHarnessUrJobsReadWindow(t *testing.T) {
	var read harnessUrCommand
	for _, command := range harnessUrCommands() {
		if command.name == "jobs read" {
			read = command
		}
	}
	shape, ok := readHarnessToolSchemaJSON([]byte(`{"type":"object","properties":{"id":{"type":"string"},"from":{"type":"integer","minimum":1},"lines":{"type":"integer","minimum":1}},"required":["id"],"additionalProperties":false}`))
	if !ok {
		t.Fatal("invalid job read fixture")
	}
	schema := compileHarnessToolSchema(shape)
	args, err := read.arguments(t.Context(), nil, []string{"job-a", "--from", "19", "--lines=3"}, nil, schema, 256)
	if err != nil || string(args) != `{"from":19,"id":"job-a","lines":3}` {
		t.Fatalf("jobs read %s, %v", args, err)
	}
	for _, words := range [][]string{
		{"job-a", "--from", "0"},
		{"job-a", "--lines", "-1"},
		{"job-a", "--lines", "1", "--lines", "2"},
		{"job-a", "job-b"},
		{"job-a", "--timeout-ms", "5"},
	} {
		if _, err := read.arguments(t.Context(), nil, words, nil, schema, 256); err == nil {
			t.Errorf("accepted %q", words)
		}
	}
}

// The list handler, never the command string, decides when the untrusted view can be read.
func TestHarnessUrHarnessListTrust(t *testing.T) {
	var list harnessUrCommand
	for _, command := range harnessUrCommands() {
		if command.name == "harness ls" {
			list = command
		}
	}
	shape, ok := readHarnessToolSchemaJSON([]byte(`{"type":"object","properties":{"enclave":{"type":"string"},"live":{"type":"boolean"},"untrusted":{"type":"string","enum":["withhold","include"]}},"additionalProperties":false}`))
	if !ok {
		t.Fatal("invalid harness list fixture")
	}
	schema := compileHarnessToolSchema(shape)
	args, err := list.arguments(t.Context(), nil, []string{"--enclave", "build1", "--live", "--untrusted=include"}, nil, schema, 256)
	if err != nil || string(args) != `{"enclave":"build1","live":true,"untrusted":"include"}` {
		t.Fatalf("harness list %s, %v", args, err)
	}
	if _, err := list.arguments(t.Context(), nil, []string{"--untrusted", "trusted"}, nil, schema, 256); err == nil {
		t.Fatal("unknown trust option was accepted")
	}
}

// A find takes one glob or the words of a description, however many it is given, as the terminal's does.
func TestHarnessUrFindGlobOrWords(t *testing.T) {
	var find harnessUrCommand
	for _, command := range harnessUrCommands() {
		if command.name == "find" {
			find = command
		}
	}
	shape, ok := readHarnessToolSchemaJSON([]byte(harnessFindSchema))
	if !ok {
		t.Fatal("find's own schema does not read")
	}
	schema := compileHarnessToolSchema(shape)
	for line, want := range map[string]string{
		`ur find 'src/**/*.go'`:                        `{"pattern":"src/**/*.go"}`,
		`ur find the tide table --path docs`:           `{"path":"docs","query":"the tide table"}`,
		`ur find "the tide table" --everywhere`:        `{"everywhere":true,"query":"the tide table"}`,
		`ur find tide table --pattern '*.md'`:          `{"pattern":"*.md","query":"tide table"}`,
		`ur find --query "tide table" --sort=time`:     `{"query":"tide table","sort":"time"}`,
		`ur find --limit 5 -- --odd name`:              `{"limit":5,"query":"--odd name"}`,
		`ur find notes/week\ 1.md --untrusted=exclude`: `{"query":"notes/week 1.md","untrusted":"exclude"}`,
	} {
		words, err := harnessUrWords(line)
		if err != nil {
			t.Fatal(err)
		}
		if args, err := find.arguments(t.Context(), nil, words[1:], nil, schema, 256); err != nil || string(args) != want {
			t.Errorf("%s: %s, %v, want %s", line, args, err, want)
		}
	}
	for _, words := range [][]string{{"tide", "--query", "table"}, {"*.md", "--query", "a", "--pattern", "b", "c"}} {
		if args, err := find.arguments(t.Context(), nil, words, nil, schema, 256); err == nil {
			t.Errorf("%q read as %s", words, args)
		}
	}
}

// HSTR-17. Each agents command can say what its tool requires, so a weak agent closes a thread as a strong one does.
func TestHarnessUrAgentsCommandsTakeWhatTheirToolsRequire(t *testing.T) {
	commands := map[string]harnessUrCommand{}
	for _, command := range harnessUrCommands() {
		commands[command.tool] = command
	}
	for _, spec := range AgentToolSpecs() {
		command, ok := commands[spec.Name]
		if !ok {
			// a boundary tool, which ur only names
			continue
		}
		var schema struct {
			Required []string `json:"required"`
		}
		if err := json.Unmarshal(spec.Schema, &schema); err != nil {
			t.Fatal(err)
		}
		for _, name := range schema.Required {
			if !slices.Contains(strings.Fields(command.positionals), name) {
				t.Errorf("%q has no place for the %s that %s requires", command.help(), name, spec.Name)
			}
		}
	}
	shape, ok := readHarnessToolSchemaJSON(agentToolCloseSchema)
	if !ok {
		t.Fatal("agent_close's own schema does not read")
	}
	closing, thread := commands[AgentToolClose], strings.Repeat("0a", 16)
	if args, err := closing.arguments(t.Context(), nil, []string{thread}, nil, compileHarnessToolSchema(shape), 256); err != nil || string(args) != `{"thread":"`+thread+`"}` {
		t.Errorf("ur agents close %s calls with %s, %v", thread, args, err)
	}
}

// ur calc is a script of one command, whose words reach it as they were given.
func TestHarnessUrCalcIsAScript(t *testing.T) {
	commands := harnessUrCommands()
	calc := commands[slices.IndexFunc(commands, func(command harnessUrCommand) bool { return command.name == "calc" })]
	shape, ok := readHarnessToolSchemaJSON(harnessShellSchema)
	if !ok {
		t.Fatal("the shell's own schema does not read")
	}
	table := "who,n\nOren's,3\n"
	for _, row := range []struct {
		line  string
		stdin *string
		want  string
	}{
		{line: `ur calc 'sum(n)' /evs/lamps/a.csv --by who`, want: "ur calc 'sum(n)' '/evs/lamps/a.csv' '--by' 'who'"},
		{line: `calc "2 * (3 + 4)"`, want: "ur calc '2 * (3 + 4)'"},
		{line: `ur calc 'sum(n)'`, stdin: &table, want: "printf %s 'who,n\nOren'\\''s,3\n' | ur calc 'sum(n)'"},
	} {
		words, err := harnessUrWords(row.line)
		if err != nil {
			t.Fatal(err)
		}
		args, err := calc.arguments(t.Context(), nil, words[1:], row.stdin, compileHarnessToolSchema(shape).taking(calc.tool), 256)
		var got struct {
			Command string `json:"command"`
		}
		if err != nil || json.Unmarshal(args, &got) != nil || got.Command != row.want {
			t.Errorf("%s: %s, %v, want %s", row.line, args, err, row.want)
		}
	}
	undo := commands[slices.IndexFunc(commands, func(command harnessUrCommand) bool { return command.name == "evs undo" })]
	args, err := undo.arguments(t.Context(), nil, []string{"/evs/lamps/a b.md", "--version", "3"}, nil, compileHarnessToolSchema(shape).taking(undo.tool), 256)
	if err != nil || !strings.Contains(string(args), `"ur evs undo '/evs/lamps/a b.md' '--version' '3'"`) {
		t.Errorf("undo: %s, %v", args, err)
	}
	if text := harnessWeakSkill("Scripts run in ur_bash."); strings.Contains(text, "calc") {
		t.Errorf("the shell's name became %q", text)
	}
}
