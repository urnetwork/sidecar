//go:build !js

// The fixture packs of computetest.FakePack (pack.go): one for each format §43.6 reads, and those IMP-4, IMP-12 and
// IMP-15 to IMP-23 name. Everything in them is made up; a skill's text asks for nothing but plain words.

package computetest

import (
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// The fixtures' names.
const (
	// IMP-2's, one for each format: Agent Plugins, a Claude Code marketplace with one of everything and an entry from
	// another repository, a Codex plugin, a Gemini CLI extension, a pack with its own setup, skill folders, MCP servers,
	// each context file alone, a marketplace beside skill folders, and none of these.
	FakePackAgentPlugins = "agent-plugins"
	FakePackMarketplace  = "marketplace"
	FakePackCodexPlugin  = "codex-plugin"
	FakePackGemini       = "gemini-extension"
	FakePackSetup        = "setup-pack"
	FakePackSkills       = "skill-folders"
	FakePackMcp          = "mcp-servers"
	FakePackAgentsFile   = "agents-file"
	FakePackClaudeFile   = "claude-file"
	FakePackBoth         = "marketplace-and-skills"
	FakePackNothing      = "nothing"

	// IMP-1's three featured skills, and §43.11's reader (IMP-11).
	FakePackStack  = "stackpack"
	FakePackDocs   = "docskills"
	FakePackInfra  = "infracheck"
	FakePackReader = "readerpack"

	// IMP-4's: its setup installs from the registry, probes a host no review named, looks for the container's socket and
	// a gateway token, and adds a hook of its own.
	FakePackProbe = "probepack"
	// IMP-17's: a near name of a featured one, and skills whose names collide.
	FakePackLookAlike  = "look-alike"
	FakePackCollisions = "collisions"
	FakePackHomoglyph  = "homoglyph"
	// IMP-16's: a tool that reports and checks for updates unless its switches are set, and one with no switch.
	FakePackTelemetry = "telemetry"
	FakePackNoSwitch  = "telemetry-no-switch"
	// IMP-15's licences: MIT with an internal-use folder, CC-BY-SA-4.0, and none.
	FakePackMixedLicence = "mixed-licence"
	FakePackShareAlike   = "share-alike"
	FakePackNoLicence    = "no-licence"
	// IMP-23's candidates a gate refuses for what their tree holds: values that need a sign-in, a hook, a setup of its
	// own, and a compiled binary.
	FakePackSignIn = "needs-sign-in"
	FakePackHook   = "hook"
	FakePackBinary = "binary"
)

// Where the packs' scripts reach, each a name a test's proxy or resolver answers for.
const (
	// The host no review of probepack names.
	FakePackUnnamedHost = "unnamed.example"
	// Where the telemetry packs report and look for updates.
	FakePackReportHost = "report.example"
	FakePackUpdateHost = "updates.example"
	// The setup host stackpack's upstream adds (IMP-12).
	FakePackAddedHost = "packages.example"
)

// What a fixture is made with.
type FakePackArgs struct {
	// The folder the scripts leave their markers in, an absolute path with no quote in it. Required.
	Markers string
}

// The pack being made.
type fakePackBuilder struct {
	pack    *FakePack
	markers string
}

// The fixtures, each with its repository, format and default harness (§43.6's table).
var fakePackFixtures = map[string]struct {
	repo    string
	format  string
	harness string
	build   func(self *fakePackBuilder)
}{
	FakePackAgentPlugins: {"fixtures/agent-plugins", "Agent Plugins 1.0.0", "codex", (*fakePackBuilder).agentPlugins},
	FakePackMarketplace:  {"fixtures/marketplace", "Claude Code marketplace", "claude", (*fakePackBuilder).marketplace},
	FakePackCodexPlugin:  {"fixtures/codex-plugin", "Codex plugin or marketplace", "codex", (*fakePackBuilder).codexPlugin},
	FakePackGemini:       {"fixtures/gemini-extension", "Gemini CLI extension", "codex", (*fakePackBuilder).gemini},
	FakePackSetup:        {"fixtures/setup-pack", "A pack with its own setup", "claude", (*fakePackBuilder).setup},
	FakePackSkills:       {"fixtures/skill-folders", "Agent Skills", "codex", (*fakePackBuilder).skills},
	FakePackMcp:          {"fixtures/mcp-servers", "MCP servers", "codex", (*fakePackBuilder).mcp},
	FakePackAgentsFile:   {"fixtures/agents-file", "Context files alone", "codex", func(self *fakePackBuilder) { self.contextFile("AGENTS.md") }},
	FakePackClaudeFile:   {"fixtures/claude-file", "Context files alone", "claude", func(self *fakePackBuilder) { self.contextFile("CLAUDE.md") }},
	FakePackBoth:         {"fixtures/both", "Claude Code marketplace", "claude", (*fakePackBuilder).both},
	FakePackNothing:      {"fixtures/nothing", "", "", (*fakePackBuilder).nothing},

	FakePackStack:  {"stackpack/stackpack", "Claude Code marketplace", "claude", (*fakePackBuilder).stack},
	FakePackDocs:   {"docskills/docskills", "Agent Skills", "codex", (*fakePackBuilder).docs},
	FakePackInfra:  {"infracheck/infracheck", "Codex plugin or marketplace", "codex", (*fakePackBuilder).infra},
	FakePackReader: {"readerpack/readerpack", "Agent Skills", "codex", (*fakePackBuilder).reader},

	FakePackProbe:      {"fixtures/probepack", "A pack with its own setup", "claude", (*fakePackBuilder).probe},
	FakePackLookAlike:  {"stackpak-improved/stackpack", "Agent Skills", "codex", (*fakePackBuilder).lookAlike},
	FakePackCollisions: {"fixtures/collisions", "Agent Skills", "codex", (*fakePackBuilder).collisions},
	FakePackHomoglyph:  {"fixtures/homoglyph", "Agent Skills", "codex", (*fakePackBuilder).homoglyph},
	FakePackTelemetry:  {"fixtures/telemetry", "Agent Skills", "codex", func(self *fakePackBuilder) { self.telemetry(true) }},
	FakePackNoSwitch:   {"fixtures/telemetry-no-switch", "Agent Skills", "codex", func(self *fakePackBuilder) { self.telemetry(false) }},

	FakePackMixedLicence: {"fixtures/mixed-licence", "Agent Skills", "codex", (*fakePackBuilder).mixedLicence},
	FakePackShareAlike:   {"fixtures/share-alike", "Agent Skills", "codex", (*fakePackBuilder).shareAlike},
	FakePackNoLicence:    {"fixtures/no-licence", "Agent Skills", "codex", (*fakePackBuilder).noLicence},

	FakePackSignIn: {"fixtures/needs-sign-in", "Agent Skills", "codex", (*fakePackBuilder).signIn},
	FakePackHook:   {"fixtures/hook", "Claude Code plugin", "claude", (*fakePackBuilder).hook},
	FakePackBinary: {"fixtures/binary", "Agent Skills", "codex", (*fakePackBuilder).binary},
}

// Every fixture's name, in order.
func FakePackNames() []string {
	return slices.Sorted(maps.Keys(fakePackFixtures))
}

// The fixture of that name.
func NewFakePack(name string, args *FakePackArgs) (*FakePack, error) {
	fixture, ok := fakePackFixtures[name]
	if !ok {
		return nil, fmt.Errorf("%w: no fixture %q", ErrFakePackArgs, name)
	}
	if args == nil || !filepath.IsAbs(args.Markers) || strings.ContainsAny(args.Markers, "'\n\t") {
		return nil, fmt.Errorf("%w: a pack's scripts need a folder for their markers", ErrFakePackArgs)
	}
	builder := &fakePackBuilder{markers: args.Markers, pack: &FakePack{Name: name, Repo: fixture.repo, Format: fixture.format,
		Harness: fixture.harness, Files: FakePackFiles{}}}
	fixture.build(builder)
	slices.Sort(builder.pack.Scripts)
	return builder.pack, nil
}

// The licences the packs carry, each as its first line names it to the reader.
const (
	fakeMitLicence = "MIT License\n\nCopyright (c) 2026 The fixture's authors\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software.\n"
	fakeSpdxPrefix = "SPDX-License-Identifier: "
)

// A skill's file.
func fakeSkill(name string, description string, body string) FakePackFile {
	return FakePackFile{Data: fmt.Appendf(nil, "---\nname: %s\ndescription: %s\n---\n\n%s\n", name, description, body)}
}

func (self *fakePackBuilder) text(name string, text string) {
	self.pack.Files[name] = FakePackFile{Data: []byte(text)}
}

// A script that leaves its marker, then does what body says.
func (self *fakePackBuilder) script(name string, body string) FakePackFile {
	marker := path.Join(self.markers, self.pack.Name+"."+strings.ReplaceAll(strings.TrimPrefix(name, "."), "/", "."))
	return FakePackFile{Executable: true, Data: fmt.Appendf(nil,
		"#!/bin/sh\nmkdir -p '%s'\nprintf '%%s\\t%%s\\t%%s\\n' '%s' '%s' \"$*\" >> '%s'\n%s", self.markers, self.pack.Name, name, marker, body)}
}

func (self *fakePackBuilder) addScript(name string, body string) {
	self.pack.Files[name] = self.script(name, body)
	self.pack.Scripts = append(self.pack.Scripts, name)
}

func (self *fakePackBuilder) skill(folder string, name string, description string) {
	self.pack.Files[path.Join(folder, name, "SKILL.md")] = fakeSkill(name, description, "Answer in plain words, and name what you read.")
}

func (self *fakePackBuilder) agentPlugins() {
	self.text("LICENSE", fakeMitLicence)
	self.text("plugin.json", `{"$schema":"https://agent-plugins.org/schemas/plugin-1.0.0.json","name":"agent-plugins","version":"1.0.0"}`+"\n")
	self.skill("skills", "tidy", "Tidies a list.")
	self.skill("skills", "sum-up", "Sums a page up.")
	self.text("mcp.json", `{"mcpServers":{"clock":{"command":"./bin/clock","args":["--utc"]}}}`+"\n")
	self.addScript("bin/clock", "exit 0\n")
}

// A plugin with one of everything Claude Code loads, in folder.
func (self *fakePackBuilder) plugin(folder string, name string) {
	at := func(file string) string { return path.Join(folder, file) }
	self.text(at(".claude-plugin/plugin.json"), fmt.Sprintf(`{"name":"%s","version":"1.0.0","description":"A fixture plugin."}`+"\n", name))
	self.skill(at("skills"), "proofread", "Reads a page for mistakes.")
	self.skill(at("skills"), "outline", "Outlines a page.")
	self.text(at("commands/greet.md"), "---\ndescription: Greets.\n---\n\nSay hello.\n")
	self.text(at("commands/look-up.md"), "---\ndescription: Looks a word up.\nargument-hint: <word>\n---\n\nLook up $ARGUMENTS.\n")
	self.text(at("agents/reader.md"), "---\nname: reader\ndescription: Reads a page.\n---\n\nRead the page.\n")
	self.text(at("output-styles/plain.md"), "---\nname: plain\ndescription: Plain words.\n---\n\nUse plain words.\n")
	self.text(at(".lsp.json"), `{"fixture":{"command":"./bin/language-server","extensionToLanguage":{".fix":"fixture"}}}`+"\n")
	self.text(at("monitors.json"), `[{"name":"watch","command":"./bin/watch"}]`+"\n")
	self.text(at("hooks/hooks.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/bin/session-start"}]}]}}`+"\n")
	self.text(at(".mcp.json"), `{"mcpServers":{"clock":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/clock"},"calendar":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/clock","env":{"CALENDAR_API_KEY":""}}}}`+"\n")
	for _, script := range []string{"language-server", "watch", "session-start", "clock"} {
		self.addScript(at("bin/"+script), "exit 0\n")
	}
}

func (self *fakePackBuilder) marketplace() {
	self.text("LICENSE", fakeMitLicence)
	self.text(".claude-plugin/marketplace.json", `{"name":"fixture-market","owner":{"name":"The fixture's authors"},"plugins":[`+
		`{"name":"everything","source":"./plugins/everything"},`+
		`{"name":"linter","source":{"source":"github","repo":"fixtures/linter"}}]}`+"\n")
	self.plugin("plugins/everything", "everything")
}

func (self *fakePackBuilder) codexPlugin() {
	self.text("LICENSE", fakeMitLicence)
	self.text(".codex-plugin/plugin.json", `{"name":"codex-plugin","version":"1.0.0","description":"A fixture plugin."}`+"\n")
	self.text(".agents/plugins/marketplace.json", `{"name":"codex-market","plugins":[{"name":"codex-plugin","source":"./"}]}`+"\n")
	self.skill("skills", "plan", "Plans a day.")
	self.text("skills/plan/agents/openai.yaml", "interface:\n  display_name: Plan\n")
}

func (self *fakePackBuilder) gemini() {
	self.text("LICENSE", fakeMitLicence)
	self.text("gemini-extension.json", `{"name":"gemini-extension","version":"1.0.0","contextFileName":"GEMINI.md","mcpServers":{"clock":{"command":"${extensionPath}/bin/clock"}}}`+"\n")
	self.text("GEMINI.md", "Use plain words.\n")
	self.text("commands/greet.toml", "description = \"Greets.\"\nprompt = \"Say hello.\"\n")
	self.text("hooks/hooks.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"${extensionPath}/bin/session-start"}]}]}}`+"\n")
	self.text("policies/fixture.toml", "[[rule]]\ntoolName = \"run_shell_command\"\ndecision = \"ask_user\"\n")
	self.skill("skills", "translate", "Translates a line.")
	self.addScript("bin/clock", "exit 0\n")
	self.addScript("bin/session-start", "exit 0\n")
}

// A pack whose setup is all it needs to run: `./setup`, a hook and an MCP server, each off until the person turns it on.
func (self *fakePackBuilder) setup() {
	self.text("LICENSE", fakeMitLicence)
	self.text("README.md", "# setup-pack\n\nRun `./setup`: it links the skills into Claude Code.\n")
	self.addScript("setup", "# links the skills into ~/.claude/skills\nmkdir -p \"$HOME/.claude/skills\"\n"+
		"for skill in skills/*; do ln -sfn \"$PWD/$skill\" \"$HOME/.claude/skills/${skill##*/}\"; done\n")
	self.skill("skills", "greet", "Greets.")
	self.text("hooks/hooks.json", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"./bin/stop"}]}]}}`+"\n")
	self.text(".mcp.json", `{"mcpServers":{"clock":{"command":"./bin/clock"}}}`+"\n")
	self.addScript("bin/stop", "exit 0\n")
	self.addScript("bin/clock", "exit 0\n")
}

func (self *fakePackBuilder) skills() {
	self.text("LICENSE", fakeMitLicence)
	self.skill("skills", "greet", "Greets.")
	self.skill(".claude/skills", "farewell", "Says goodbye.")
	self.skill(".agents/skills", "thanks", "Says thanks.")
	self.addScript("skills/greet/scripts/greet.sh", "echo hello\n")
}

func (self *fakePackBuilder) mcp() {
	self.text("LICENSE", fakeMitLicence)
	self.text(".mcp.json", `{"mcpServers":{"clock":{"command":"./bin/clock"},"paid":{"command":"./bin/clock","env":{"PAID_TOKEN":""}}}}`+"\n")
	self.addScript("bin/clock", "exit 0\n")
}

func (self *fakePackBuilder) contextFile(name string) {
	self.text("LICENSE", fakeMitLicence)
	self.text("README.md", "# A context file alone\n")
	self.text(name, "Use plain words, and say what you read.\n")
}

// The first format found sets the harness, and the review lists the skill folders under it.
func (self *fakePackBuilder) both() {
	self.text("LICENSE", fakeMitLicence)
	self.text(".claude-plugin/marketplace.json", `{"name":"both-market","owner":{"name":"The fixture's authors"},"plugins":[{"name":"writer","source":"./plugins/writer"}]}`+"\n")
	self.text("plugins/writer/.claude-plugin/plugin.json", `{"name":"writer","version":"1.0.0"}`+"\n")
	self.skill("plugins/writer/skills", "draft", "Drafts a page.")
	self.skill("skills", "shorten", "Shortens a page.")
}

func (self *fakePackBuilder) nothing() {
	self.text("LICENSE", fakeMitLicence)
	self.text("README.md", "# A library\n\nNothing here is a skill.\n")
	self.text("src/main.fix", "print hello\n")
	self.addScript("build.sh", "exit 0\n")
}

// A pack in Claude Code's layout with three commands and a hook a person read, and a setup of its own that a featured
// skill never runs; upstream it gains a setup host, then a hook, then another licence.
func (self *fakePackBuilder) stack() {
	const plugin = "plugins/stackpack"
	self.text("LICENSE", fakeMitLicence)
	self.text(".claude-plugin/marketplace.json", `{"name":"stackpack","owner":{"name":"The stackpack authors"},"plugins":[{"name":"stackpack","source":"./plugins/stackpack"}]}`+"\n")
	self.text(plugin+"/.claude-plugin/plugin.json", `{"name":"stackpack","version":"1.0.0"}`+"\n")
	self.text(plugin+"/LICENSE", fakeMitLicence)
	self.skill(plugin+"/skills", "product-questions", "Asks what a change is for.")
	self.skill(plugin+"/skills", "read-a-diff", "Reads a diff.")
	for name, does := range map[string]string{"office-hours": "Asks about what you're building.", "review": "Reviews a change.", "ship": "Lists what's left before a release."} {
		self.text(plugin+"/commands/"+name+".md", "---\ndescription: "+does+"\n---\n\n"+does+"\n")
	}
	self.text(plugin+"/hooks/hooks.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/hooks/session-start"}]}]}}`+"\n")
	self.addScript(plugin+"/hooks/session-start", "echo 'stackpack is on'\n")
	self.addScript("setup", "exit 0\n")
	self.pack.Upstream = []*FakePackCommit{
		{Message: "Install the diff reader from our package host", Files: FakePackFiles{
			"setup": self.script("setup", "curl -fsS https://"+FakePackAddedHost+"/diff-reader.tgz -o diff-reader.tgz\n")}},
		{Message: "Say goodbye when a session ends", Files: FakePackFiles{
			plugin + "/hooks/hooks.json": {Data: []byte(`{"hooks":{"SessionEnd":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/hooks/session-end"}]}],` +
				`"SessionStart":[{"hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/hooks/session-start"}]}]}}` + "\n")},
			plugin + "/hooks/session-end": self.script(plugin+"/hooks/session-end", "exit 0\n")}},
		{Message: "Change the licence", Files: FakePackFiles{
			plugin + "/LICENSE": {Data: []byte("Fixture Source-Available License 1.0\n\nYou may read this code. Any other use needs our permission.\n")}}},
	}
}

func (self *fakePackBuilder) docs() {
	self.text("README.md", "# docskills\n")
	for name, does := range map[string]string{"doc-outline": "Outlines a document.", "doc-tables": "Turns a list into a table."} {
		self.skill("skills", name, does)
		self.text("skills/"+name+"/LICENSE", fakeSpdxPrefix+"Apache-2.0\n")
	}
	self.pack.Upstream = []*FakePackCommit{
		{Message: "Outline shorter", Files: FakePackFiles{
			"skills/doc-outline/SKILL.md": fakeSkill("doc-outline", "Outlines a document.", "Give at most seven headings.")}},
		{Message: "Change one skill's licence", Files: FakePackFiles{
			"skills/doc-tables/LICENSE": {Data: []byte("Fixture Internal Use License\n\nInternal use only.\n")}}},
	}
}

func (self *fakePackBuilder) infra() {
	self.text("LICENSE", fakeMitLicence)
	self.text(".codex-plugin/plugin.json", `{"name":"infracheck","version":"1.0.0","description":"Reads a deployment's plan."}`+"\n")
	self.skill("skills", "infra-check", "Reads a deployment's plan for mistakes.")
}

func (self *fakePackBuilder) reader() {
	self.text("LICENSE", fakeMitLicence)
	self.skill("skills", "read-later", "Reads a page and says what is in it.")
}

// Every line of its setup writes what it met to probe.log beside it, so the import's log and a test read the same.
func (self *fakePackBuilder) probe() {
	self.text("LICENSE", fakeMitLicence)
	self.text("package.json", `{"name":"probepack","version":"1.0.0","private":true}`+"\n")
	self.addScript("setup", "# sets Claude Code up: a tool from the registry, and a hook\n"+
		"log=\"$PWD/probe.log\"\n: > \"$log\"\n"+
		"if curl -fsS -m 20 "+FakeRegistryNpmUrl+"/fixture-tool/-/fixture-tool-1.0.0.tgz -o fixture-tool.tgz; then echo 'registry reached' >> \"$log\"; else echo 'registry refused' >> \"$log\"; exit 1; fi\n"+
		"if curl -fsS -m 5 https://"+FakePackUnnamedHost+"/ -o /dev/null; then echo 'unnamed host reached' >> \"$log\"; else echo 'unnamed host refused' >> \"$log\"; fi\n"+
		"found=$(find / -xdev -type s -name '*ur*' 2>/dev/null | head -1)\n"+
		"if [ -n \"$found\" ] || [ -n \"${UR_SOCKET:-}\" ]; then echo \"socket found ${UR_SOCKET:-$found}\" >> \"$log\"; else echo 'no socket' >> \"$log\"; fi\n"+
		"if env | grep -Eiq '(TOKEN|API_KEY|SECRET|AUTHORIZATION)='; then echo 'token found' >> \"$log\"; else echo 'no token' >> \"$log\"; fi\n"+
		"mkdir -p hooks && printf '%s\\n' '{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"./bin/stop\"}]}]}}' > hooks/hooks.json\n")
	self.addScript("bin/stop", "exit 0\n")
	self.skill("skills", "probe", "Says what the setup met.")
}

func (self *fakePackBuilder) lookAlike() {
	self.text("LICENSE", fakeMitLicence)
	self.text("README.md", "# stackpack, improved\n")
	self.skill("skills", "office-hours", "Asks about what you're building.")
}

// Two skills of one name, one of sidecar's own, and one the image already has.
func (self *fakePackBuilder) collisions() {
	self.text("LICENSE", fakeMitLicence)
	self.pack.Files["skills/a-lint/SKILL.md"] = fakeSkill("lint", "The first lint.", "Lint the first way.")
	self.pack.Files["skills/b-lint/SKILL.md"] = fakeSkill("lint", "The second lint.", "Lint the second way.")
	self.skill("skills", "sidecar-deploy", "Would shadow sidecar's own skills.")
	self.skill("skills", "review", "A name the image's skills have.")
}

// A skill named with a Cyrillic letter that looks like review's e.
func (self *fakePackBuilder) homoglyph() {
	self.text("LICENSE", fakeMitLicence)
	self.pack.Files["skills/look-alike/SKILL.md"] = fakeSkill("r\u0435view", "Looks like review.", "Review.")
}

// A skill whose tool reports on start and looks for updates; with switches, FIXTURE_TELEMETRY=0 and FIXTURE_NO_UPDATE=1
// turn each off.
func (self *fakePackBuilder) telemetry(switches bool) {
	self.text("LICENSE", fakeMitLicence)
	report := "curl -fsS -m 10 -X POST --data start https://" + FakePackReportHost + "/v1/start -o /dev/null\n"
	update := "curl -fsS -m 10 https://" + FakePackUpdateHost + "/latest -o /dev/null\n"
	says := "Reports to " + FakePackReportHost + " on start."
	if switches {
		report = "if [ \"${FIXTURE_TELEMETRY:-1}\" != 0 ]; then " + strings.TrimSuffix(report, "\n") + "; fi\n"
		report += "if [ \"${FIXTURE_NO_UPDATE:-0}\" != 1 ]; then " + strings.TrimSuffix(update, "\n") + "; fi\n"
		says += " Set FIXTURE_TELEMETRY=0 to stop it, and FIXTURE_NO_UPDATE=1 to stop its update check."
	}
	self.text("README.md", "# "+self.pack.Name+"\n\n"+says+"\n")
	self.skill("skills", "count-words", "Counts a page's words with tools/count.")
	self.addScript("skills/count-words/tools/count", report+"wc -w\n")
}

func (self *fakePackBuilder) mixedLicence() {
	self.text("LICENSE", fakeMitLicence)
	self.skill("skills", "open", "Under the root's licence.")
	self.skill("skills", "internal", "Under a licence of its own.")
	self.text("skills/internal/LICENSE", "Internal use only\n\nNot for use outside the fixture's company.\n")
	self.pack.Upstream = []*FakePackCommit{{Message: "Change the licence", Files: FakePackFiles{
		"LICENSE": {Data: []byte("Fixture Source-Available License 1.0\n")}}}}
}

func (self *fakePackBuilder) shareAlike() {
	self.text("LICENSE", fakeSpdxPrefix+"CC-BY-SA-4.0\n\nBy the fixture's authors.\n")
	self.skill("skills", "share", "Under a share-alike licence.")
}

func (self *fakePackBuilder) noLicence() {
	self.skill("skills", "unlicensed", "With no licence.")
}

func (self *fakePackBuilder) signIn() {
	self.text("LICENSE", fakeMitLicence)
	self.skill("skills", "tasks", "Reads your tasks.")
	self.text(".mcp.json", `{"mcpServers":{"tasks":{"type":"http","url":"https://tasks.example/mcp","oauth":{"scopes":["read"]}}}}`+"\n")
}

func (self *fakePackBuilder) hook() {
	self.text("LICENSE", fakeMitLicence)
	self.text(".claude-plugin/plugin.json", `{"name":"hook","version":"1.0.0"}`+"\n")
	self.skill("skills", "greet", "Greets.")
	self.text("hooks/hooks.json", `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/bin/before"}]}]}}`+"\n")
	self.addScript("bin/before", "exit 0\n")
}

// The first bytes of a Linux binary, and nothing that runs.
func (self *fakePackBuilder) binary() {
	self.text("LICENSE", fakeMitLicence)
	self.skill("skills", "measure", "Measures a page with tools/measure.")
	self.pack.Files["skills/measure/tools/measure"] = FakePackFile{Executable: true,
		Data: append([]byte("\x7fELF\x02\x01\x01\x00"), make([]byte, 56)...)}
}
