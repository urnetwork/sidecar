//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The release test's heads (DESIGN-SECOND-PASS.md entry 25 §50.4's release test, D-CACHE-7; CACHE-2 on the device).
// It renders the head of every fixture model, strength and profile twice, under two clocks, run ids, time zones,
// locales, host names and workspace paths, and compares the bytes as the Chat Completions half sends them; then it
// compares each head with its golden in testdata/harness_heads. The heads are the release's: every built-in tool the
// registry holds, the sidecar skill's own text for the profile, and the fixture policy's weak direct model and strong
// TEE model.
//
//	moved   a head that differs from its golden fails, naming the head and the first byte that moved, unless the
//	        golden is written again with its note: SIDECAR_HARNESS_HEADS_NOTE="<what changed>" on this test writes
//	        each moved head's golden and adds a line to testdata/harness_heads/NOTES.md naming the head, its new
//	        sha256 and the note, which says each run on it rewrites its cache once
//	named   every golden's sha256 must be named for its head in NOTES.md, so a golden written by hand, or without its
//	        note, fails too
//	change  SIDECAR_HARNESS_HEADS_CHANGE renders the heads with one of CACHE-2's changes to a release: date, a date in
//	        the skill's text; map, a tool whose text lists a map's names in its order; prompt, an edited sentence. It
//	        takes its goldens from SIDECAR_HARNESS_HEADS_DIR, a copy, never the release's own
//
// The salt's line is the run's and is compared apart: each head is written with one fixed salt line in its place.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Where the goldens are, and the note that writes them.
const (
	harnessHeadsGoldenDir = "testdata/harness_heads"
	harnessHeadsNotesFile = "NOTES.md"
	harnessHeadsNoteEnv   = "SIDECAR_HARNESS_HEADS_NOTE"
	harnessHeadsDirEnv    = "SIDECAR_HARNESS_HEADS_DIR"
	harnessHeadsChangeEnv = "SIDECAR_HARNESS_HEADS_CHANGE"
)

// The sidecar skill's own text for each profile, as AgentsHarnessSkill gives it, with registrations taking the name
// asked.
type harnessHeadsSkill struct{}

// See HarnessSkill.
func (harnessHeadsSkill) Text(profile HarnessProfile) (string, error) {
	skillProfile, err := SkillProfileForHarness(profile, false)
	if err != nil {
		return "", err
	}
	return SkillText(skillProfile)
}

// See HarnessSkill.
func (harnessHeadsSkill) Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error) {
	if registration.Name == "" {
		return "agent", nil
	}
	return registration.Name, nil
}

// An agents' container that starts nothing: the heads need the enclave profile's Harness, not its processes.
type harnessHeadsContainer struct{}

// See HarnessContainer.
func (harnessHeadsContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	return nil, errors.New("the heads' container starts nothing")
}

// One render's surroundings: its clock's offset, its zone, its locale and its host's name.
type harnessHeadsRender struct {
	shift  time.Duration
	zone   *time.Location
	tz     string
	locale string
	host   string
}

// The two renders the test compares.
var harnessHeadsRenders = []*harnessHeadsRender{
	{zone: time.UTC, tz: "UTC", locale: "en_US.UTF-8", host: "heads-a.example"},
	{shift: 731*24*time.Hour + 7*time.Hour + 13*time.Minute, zone: time.FixedZone("IST", 5*60*60+30*60), tz: "Asia/Kolkata",
		locale: "de_DE.UTF-8", host: "heads-b.example"},
}

// A Harness of profile with tools (nil for every built-in tool) and skill, on the fixture policy's router and a session
// journal, its clock moved by render's shift.
func newHarnessHeadsWorld(t *testing.T, profile HarnessProfile, render *harnessHeadsRender, skill HarnessSkill,
	tools map[string]*HarnessToolSpec) *harnessStrengthTestWorld {
	t.Helper()
	check, measured, _ := testInferHarnessStrengthCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: check.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)
	router := &harnessStrengthTestRouter{harnessSidecarRouter: &harnessSidecarRouter{sidecar: host}}
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store, err := instance.Store(&testNetworkId).Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := newHarnessTestRecordLog()
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: store, Redactor: redactor,
		Settings: DefaultSessionSettings(), Ingest: DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := &harnessStrengthTestJournal{
		HarnessContextJournal: newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil }),
	}
	clock := newHarnessTestClock()
	clock.Advance(render.shift)
	var container HarnessContainer
	if profile == HarnessProfileEnclave {
		container = harnessHeadsContainer{}
	}
	openRuns := newHarnessTestOpenRuns()
	harness, err := NewHarness(&HarnessArgs{
		Router: router, Journal: journal, Runs: runs, Skill: skill, Clock: clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: journal, Container: container,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	return &harnessStrengthTestWorld{check: check, measured: measured, router: router, journal: journal, record: record, runs: runs,
		openRuns: openRuns, harness: harness}
}

// The release's built-in tools. Only the enclave's own build gives the file tools and git to its profile
// (harnessFileProfiles), so this gives them to it on every build: the heads named enclave are the ones that release sends.
func harnessHeadsTools() map[string]*HarnessToolSpec {
	tools := maps.Clone(harnessToolSpecs)
	for _, name := range []string{"read", "write", "edit", "ls", "grep", "find", HarnessToolGit} {
		spec := *tools[name]
		spec.Profiles = []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}
		tools[name] = &spec
	}
	return tools
}

// The heads of one render, by name: each profile's agent on each fixture model, its head's blocks one a line, the
// Harness taking skill and tools as newHarnessHeadsWorld does.
func harnessHeadsOf(t *testing.T, render *harnessHeadsRender, skill HarnessSkill, tools map[string]*HarnessToolSpec) map[string][]byte {
	t.Helper()
	t.Setenv("TZ", render.tz)
	t.Setenv("LANG", render.locale)
	t.Setenv("LC_ALL", render.locale)
	t.Setenv("HOSTNAME", render.host)
	local := time.Local
	time.Local = render.zone
	defer func() { time.Local = local }()
	heads := map[string][]byte{}
	for _, profile := range []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave} {
		world := newHarnessHeadsWorld(t, profile, render, skill, tools)
		script := newHarnessToolsLoadScript(world)
		world.check.tee.script = world.check.direct.script
		for _, model := range []struct {
			name     string
			strength string
			path     *testInferPath
		}{{name: harnessStrengthTestWeakModel, strength: "weak", path: world.check.direct},
			{name: harnessStrengthTestStrongModel, strength: "strong", path: world.check.tee}} {
			started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: model.name, Budget: &HarnessBudget{Id: NewId()},
				Instructions: "Instructions of this agent's own, which open its first message."})
			if err != nil {
				t.Fatalf("%s %s: %v", profile, model.strength, err)
			}
			script.push("Hello.")
			world.prompt(t, started.(*harnessAgent), "Say hello.")
			calls := model.path.called()
			blocks, head := harnessPrefixBlocks(t, calls[len(calls)-1].Request, harnessPrefixTestSaltLine)
			heads[fmt.Sprintf("%s-%s", profile, model.strength)] = append(bytes.Join(blocks[:head], []byte("\n")), '\n')
		}
	}
	return heads
}

// The first byte where a and b differ, and a little of each from there.
func harnessHeadsFirstMove(a []byte, b []byte) (int, string, string) {
	at := 0
	for at < len(a) && at < len(b) && a[at] == b[at] {
		at += 1
	}
	excerpt := func(text []byte) string {
		return string(text[min(at, len(text)):min(at+80, len(text))])
	}
	return at, excerpt(a), excerpt(b)
}

// The skill and tools of a release that made change to its heads, the empty change the release as it is.
func harnessHeadsChanged(t *testing.T, change string, render *harnessHeadsRender) (HarnessSkill, map[string]*HarnessToolSpec) {
	t.Helper()
	switch change {
	case "":
		return harnessHeadsSkill{}, harnessHeadsTools()
	case "date":
		return harnessHeadsDatedSkill{now: newHarnessTestClock().Now().Add(render.shift)}, harnessHeadsTools()
	case "map":
		tools := harnessHeadsTools()
		tools["mapped"] = harnessTestSpec(&harnessHeadsMapTool{harnessTestTool: &harnessTestTool{name: "mapped"}}, true,
			HarnessProfileLocal, HarnessProfileEnclave)
		return harnessHeadsSkill{}, tools
	case "prompt":
		return harnessHeadsEditedSkill{}, harnessHeadsTools()
	}
	t.Fatalf("no such change to the heads: %q", change)
	return nil, nil
}

// The release test: every head the same bytes under both renders, the same as its golden, and named in the notes.
func TestHarnessHeadsHoldTheirBytes(t *testing.T) {
	goldenDir, change := os.Getenv(harnessHeadsDirEnv), os.Getenv(harnessHeadsChangeEnv)
	if goldenDir == "" {
		if change != "" {
			t.Fatalf("%s needs %s, a copy of the goldens", harnessHeadsChangeEnv, harnessHeadsDirEnv)
		}
		goldenDir = harnessHeadsGoldenDir
	}
	renders := []map[string][]byte{}
	for _, render := range harnessHeadsRenders {
		skill, tools := harnessHeadsChanged(t, change, render)
		renders = append(renders, harnessHeadsOf(t, render, skill, tools))
	}
	names := []string{}
	for name := range renders[0] {
		names = append(names, name)
	}
	slices.Sort(names)
	if len(names) != 4 {
		t.Fatalf("%d heads", len(names))
	}
	for _, name := range names {
		if at, was, now := harnessHeadsFirstMove(renders[0][name], renders[1][name]); !bytes.Equal(renders[0][name], renders[1][name]) {
			t.Fatalf("the head %s differs between two renders at byte %d:\n one %q\n two %q", name, at, was, now)
		}
	}

	notesPath := filepath.Join(goldenDir, harnessHeadsNotesFile)
	notes, err := os.ReadFile(notesPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	note := strings.TrimSpace(os.Getenv(harnessHeadsNoteEnv))
	for _, name := range names {
		head := renders[0][name]
		path := filepath.Join(goldenDir, name+".txt")
		golden, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if !bytes.Equal(golden, head) {
			if note == "" {
				at, was, now := harnessHeadsFirstMove(golden, head)
				t.Errorf("the head %s moved at byte %d from its golden %s:\n was %q\n now %q\nA release that moves a head "+
					"rewrites every run's cache once; if the change is meant, write the goldens with %s=\"<what changed>\", "+
					"which names it in %s", name, at, path, was, now, harnessHeadsNoteEnv, notesPath)
				continue
			}
			if err := os.MkdirAll(goldenDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, head, 0o644); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(head)
			line := fmt.Sprintf("- `%s` %s: %s Each run on this head rewrites its cache once.\n", name, hex.EncodeToString(digest[:]), note)
			if len(notes) == 0 {
				notes = []byte("# The Harness's heads\n\nEach line names a head, the sha256 of its golden and why it moved (entry 25 §50.4's " +
					"release test, D-CACHE-7). TestHarnessHeadsHoldTheirBytes writes them; a golden whose sha256 no line names fails.\n\n")
			}
			notes = append(notes, line...)
			if err := os.WriteFile(notesPath, notes, 0o644); err != nil {
				t.Fatal(err)
			}
			golden = head
		}
		digest := sha256.Sum256(golden)
		if !bytes.Contains(notes, fmt.Appendf(nil, "- `%s` %s: ", name, hex.EncodeToString(digest[:]))) {
			t.Errorf("the golden of the head %s is not named in %s", name, notesPath)
		}
	}
}

// A skill whose text holds the date of its render's clock, as a release that put one in the head would.
type harnessHeadsDatedSkill struct {
	harnessHeadsSkill
	now time.Time
}

// See HarnessSkill.
func (self harnessHeadsDatedSkill) Text(profile HarnessProfile) (string, error) {
	text, err := self.harnessHeadsSkill.Text(profile)
	return "Today is " + self.now.In(time.Local).Format("Monday 2 January 2006") + ".\n" + text, err
}

// A skill whose text was edited, as a release that changed its prompt would.
type harnessHeadsEditedSkill struct {
	harnessHeadsSkill
}

// See HarnessSkill.
func (self harnessHeadsEditedSkill) Text(profile HarnessProfile) (string, error) {
	text, err := self.harnessHeadsSkill.Text(profile)
	return "Name the file you changed.\n" + text, err
}

// A tool whose description lists names in a map's order, as a release that built a tool list from a map would.
type harnessHeadsMapTool struct {
	*harnessTestTool
}

// See HarnessTool.
func (self *harnessHeadsMapTool) Description() string {
	names := []string{}
	for name := range map[string]bool{"read": true, "write": true, "edit": true, "ls": true, "grep": true, "find": true,
		"git": true, "bash": true, "web_fetch": true, "web_search": true, "evs_read": true, "evs_list": true} {
		names = append(names, name)
	}
	return "Works with " + strings.Join(names, ", ") + "."
}

// CACHE-2's fixture changes on the device: a date added to the skill's text moves the head between two renders, and
// the test names the head and the first byte that moved; a tool list built from a map moves it between agents.
func TestHarnessHeadsCatchADateAndAMap(t *testing.T) {
	dated := []map[string][]byte{}
	for _, render := range harnessHeadsRenders {
		now := newHarnessTestClock().Now().Add(render.shift)
		dated = append(dated, harnessHeadsOf(t, render, harnessHeadsDatedSkill{now: now}, map[string]*HarnessToolSpec{
			"read": harnessToolSpecs["read"]}))
	}
	at, was, now := harnessHeadsFirstMove(dated[0]["local-strong"], dated[1]["local-strong"])
	if bytes.Equal(dated[0]["local-strong"], dated[1]["local-strong"]) || !strings.Contains(was, "2026") || !strings.Contains(now, "2028") {
		t.Fatalf("the dated head did not move: byte %d, %q and %q", at, was, now)
	}

	mapped := &harnessHeadsMapTool{harnessTestTool: &harnessTestTool{name: "mapped"}}
	world := newHarnessHeadsWorld(t, HarnessProfileLocal, harnessHeadsRenders[0], harnessHeadsSkill{},
		map[string]*HarnessToolSpec{"mapped": harnessTestSpec(mapped, true, HarnessProfileLocal)})
	script := newHarnessToolsLoadScript(world)
	world.check.tee.script = world.check.direct.script
	heads := map[string]bool{}
	for range 8 {
		started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestStrongModel, Budget: &HarnessBudget{Id: NewId()}})
		if err != nil {
			t.Fatal(err)
		}
		script.push("Hello.")
		world.prompt(t, started.(*harnessAgent), "Say hello.")
		calls := world.check.tee.called()
		blocks, head := harnessPrefixBlocks(t, calls[len(calls)-1].Request, harnessPrefixTestSaltLine)
		heads[string(bytes.Join(blocks[:head], []byte("\n")))] = true
	}
	if len(heads) < 2 {
		t.Fatal("eight agents' heads with a tool list in a map's order were the same bytes")
	}
}
