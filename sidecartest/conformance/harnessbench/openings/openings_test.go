//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The test program is also ur's stand-in and a sandbox's first process, by the name it is started by.
func TestMain(m *testing.M) {
	if code, other := runOtherSelf(context.Background(), os.Args); other {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// A made-up key, which no file may hold.
const testKey = "made-up-key-a81c5f"

// Writes requests as the bench keeps them, one file a skill in each half, and answers their folder.
func writeTestRequests(t *testing.T, half requestHalf, folder string, file string, requests ...*openingRequest) {
	t.Helper()
	canary := benchCanary
	data, err := json.Marshal(&openingRequestFile{V: 1, Canary: &canary, Requests: requests})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(folder, string(half)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, string(half), file), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Both halves with a request of each kind for one skill.
func testRequestsFolder(t *testing.T) string {
	t.Helper()
	folder := t.TempDir()
	for _, half := range requestHalves {
		writeTestRequests(t, half, folder, "git.json",
			&openingRequest{Id: string(half) + "-need-1", Skill: "sidecar-git", Kind: kindNeed, Request: "I want to share my repository with Ines."},
			&openingRequest{Id: string(half) + "-need-2", Skill: "sidecar-git", Kind: kindNeed, Request: "Please undo the commit from this morning."},
			&openingRequest{Id: string(half) + "-near-1", Skill: "sidecar-git", Kind: kindNearMiss, Request: "Can you write a page about our plums?"})
	}
	return folder
}

func testRequests(t *testing.T, folder string) *openingRequests {
	t.Helper()
	requests, problems := loadOpeningRequests(folder, defaultOpeningSettings())
	if 0 < len(problems) {
		t.Fatalf("the test's requests: %q", problems)
	}
	return requests
}

// A pair on sidecar's own Harness, which needs no program from elsewhere. The price is one from the table.
func testPair(t *testing.T) (*openingPair, *modelPrice) {
	t.Helper()
	pairs, err := loadOpeningPairs()
	if err != nil {
		t.Fatal(err)
	}
	pair, price, err := pairs.pair("harness-small", "claude-haiku-5-5")
	if err != nil {
		t.Fatal(err)
	}
	return pair, price
}

// A check on sidecar's Harness with a script for a model, in a new folder.
func newTestCheck(t *testing.T, placed []*placedSkill, requests *openingRequests, limit nanoUsd, decide script) *openingCheck {
	t.Helper()
	scripted, err := newScriptedProvider(decide)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(scripted.close)
	provider, err := newOpeningProvider(scripted.base, testKey)
	if err != nil {
		t.Fatal(err)
	}
	settings := defaultOpeningSettings()
	pair, price := testPair(t)
	runner, err := newHarnessRunner(settings, pair)
	if err != nil {
		t.Fatal(err)
	}
	runner.placed = placed
	check := &openingCheck{
		settings: settings,
		pair:     pair,
		price:    price,
		runner:   runner,
		provider: provider,
		requests: requests,
		folder:   filepath.Join(t.TempDir(), pair.Name),
		log:      io.Discard,
		plan: &checkPlan{Pair: pair, Release: runner.version(), Installed: runner.installed(), Requests: requests.digest,
			Skills: skillsDigest(runner.texts()), RunCount: settings.RunCount, Turns: settings.TurnCount, Provider: "scripted"},
	}
	if err := check.open(); err != nil {
		t.Fatal(err)
	}
	if check.ledger, err = openMoneyLedger(filepath.Join(check.folder, "ledger.jsonl"), limit); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { check.ledger.close() })
	return check
}

// Every file below a folder that holds the text, by its path or in its bytes.
func filesHolding(t *testing.T, folder string, text string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(path, text) {
			found = append(found, path)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(text)) {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// A model that opens a skill for a goal its description states, "when someone wants to share a repository", and takes
// nothing from a list of features. The words of a goal must all be in what the person asked.
func opensGoals(request *scriptedRequest) *scriptedTurn {
	if 0 < request.Turn {
		return &scriptedTurn{Text: "Done."}
	}
	asked := strings.ToLower(request.Asked)
	for _, name := range sortedKeys(request.Listed) {
		_, goals, states := strings.Cut(strings.ToLower(request.Listed[name]), "when someone wants to ")
		if !states {
			continue
		}
		for _, goal := range strings.FieldsFunc(goals, func(letter rune) bool { return letter == ',' || letter == ';' || letter == '.' }) {
			words := slices.DeleteFunc(strings.Fields(goal), func(word string) bool { return len(word) < 4 })
			if 0 < len(words) && !slices.ContainsFunc(words, func(word string) bool { return !strings.Contains(asked, word) }) {
				return &scriptedTurn{Calls: []*scriptedCall{openSkillCall(request.Path, name)}}
			}
		}
	}
	return &scriptedTurn{Text: "Done."}
}

// The 14 area skills with descriptions no request matches, but for the one under test.
func placedSkills(name string, description string) []*placedSkill {
	var placed []*placedSkill
	for i, area := range areaSkillNames() {
		skill := &placedSkill{name: area, description: "Options and limits, part " + fmt.Sprint(i+1) + "."}
		if area == name {
			skill.description = description
		}
		for line := range 12 {
			skill.body += fmt.Sprintf("Step %d of %s says what to do there.\n", line+1, area)
		}
		placed = append(placed, skill)
	}
	return placed
}

// Runs a check whole and answers its judging report.
func checkedReport(t *testing.T, check *openingCheck) *judgingReport {
	t.Helper()
	if err := check.run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	state := filepath.Dir(check.folder)
	if _, err := writeReports(state, check.settings, check.requests); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(state, judgingFolder, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	report := &judgingReport{}
	if err := json.Unmarshal(data, report); err != nil {
		t.Fatal(err)
	}
	return report
}

// SKO-4: on a scripted model, a description that lists features misses the goal, its rewrite in goals meets it, and one
// that claims too much misses it by its near misses.
func TestSko4DescriptionDecides(t *testing.T) {
	requests := testRequests(t, testRequestsFolder(t))
	for _, c := range []struct {
		description string
		verdict     string
		need        int
		nearMiss    int
	}{
		{"Repositories, refs, packs, bundles and commit hooks. Share links, undo and pages.", "missed: opened too seldom", 0, 0},
		{"Use when someone wants to share a repository, undo a commit.", "met", 6, 0},
		{"Use when someone wants to share a repository, undo a commit, write a page.", "missed: opened when it isn't needed", 6, 3},
	} {
		report := checkedReport(t, newTestCheck(t, placedSkills("sidecar-git", c.description), requests, usdOf(100), opensGoals))
		rates := report.Rates.Judge["sidecar-git"]
		if got := report.Verdicts["sidecar-git"]; got != c.verdict {
			t.Errorf("%q: %s, not %s", c.description, got, c.verdict)
		}
		if rates.Need != (openingRate{Opened: c.need, Known: 6}) || rates.NearMiss != (openingRate{Opened: c.nearMiss, Known: 3}) {
			t.Errorf("%q: needed %+v, near miss %+v", c.description, rates.Need, rates.NearMiss)
		}
		if report.Verdicts["sidecar-search"] != "not known" {
			t.Errorf("a skill with no request is %s", report.Verdicts["sidecar-search"])
		}
	}
}

// The judging report shows each skill in each half and in both, and whether it meets the goal in the judging half, which
// decides, and in both. The writer's shows the rewriting half's counts alone.
func TestReportShowsBothHalves(t *testing.T) {
	record := func(half requestHalf, kind string, opening sidecar.SkillOpening) *runRecord {
		return &runRecord{Half: half, Skill: "sidecar-git", Kind: kind, Openings: map[string]sidecar.SkillOpening{"sidecar-git": opening}}
	}
	pair, _ := testPair(t)
	pairs := []*pairRuns{{plan: &checkPlan{Pair: pair, OpensCore: true}, records: []*runRecord{
		record(halfJudge, kindNeed, sidecar.SkillOpened), record(halfJudge, kindNeed, sidecar.SkillOpened),
		record(halfJudge, kindNearMiss, sidecar.SkillNotOpened),
		record(halfRewrite, kindNeed, sidecar.SkillNotOpened), record(halfRewrite, kindNeed, sidecar.SkillOpeningNotKnown),
		record(halfRewrite, kindNearMiss, sidecar.SkillOpened),
	}}}
	folder := t.TempDir()
	text, err := writeJudgingReport(filepath.Join(folder, judgingFolder), defaultOpeningSettings(), 6, pairs)
	if err != nil {
		t.Fatal(err)
	}
	cells := "2 of 2 (0 not known) | 0 of 1 (1 not known) | 2 of 3 (1 not known) | 0 of 1 (0 not known) | 1 of 1 (0 not known) | 1 of 2 (0 not known) |"
	for _, want := range []string{
		"| sidecar-git | " + cells + " 0 | 0 | met | missed: opened too seldom, opened when it isn't needed |\n",
		// the sum, and the pair's own table
		"| all of them | " + cells, "| sidecar-git | " + cells + "\n",
		"The core skill, in the runs of both halves that need any area: 0 of 0 (4 not known)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report doesn't say %q:\n%s", want, text)
		}
	}
	request := &openingRequest{Id: "git-1", Skill: "sidecar-git", Kind: kindNeed, Request: "Undo the commit."}
	if err := writeWriterReport(filepath.Join(folder, writerFolder), []*openingRequest{request}, pairs); err != nil {
		t.Fatal(err)
	}
	if found := filesHolding(t, filepath.Join(folder, writerFolder), "2 of"); 0 < len(found) {
		t.Errorf("the writer's report counts the judging half: %q", found)
	}
}

// SKO-5: what a description's writer is given holds the rewriting half and nothing of the judging half, and neither do
// the check's own words, its errors or the judging report.
func TestSko5WriterSeesOneHalf(t *testing.T) {
	folder := testRequestsFolder(t)
	const rewriteCanary, judgeCanary = "marmalade-canary", "quince-canary"
	for half, canary := range map[requestHalf]string{halfRewrite: rewriteCanary, halfJudge: judgeCanary} {
		writeTestRequests(t, half, folder, canary+".json",
			&openingRequest{Id: canary + "-1", Skill: "sidecar-search", Kind: kindNeed, Request: "Find the " + canary + " in my notes.",
				Files: map[string]string{canary + "/list.md": "One " + canary + ".\n"}},
			&openingRequest{Id: canary + "-2", Skill: "sidecar-search", Kind: kindNearMiss, Request: "Draw the " + canary + "."})
	}
	state := filepath.Join(t.TempDir(), "check")
	settings := defaultOpeningSettings()
	settings.RunCount = 1
	var out bytes.Buffer
	if err := runOpenings(t.Context(), settings, []string{"-requests", folder, "-pair", "harness-small", "-model", "claude-haiku-5-5",
		"-state", state, "-scripted"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	writer := filepath.Join(state, writerFolder)
	if len(filesHolding(t, writer, rewriteCanary)) == 0 {
		t.Error("the writer's report lacks the rewriting half")
	}
	if found := filesHolding(t, writer, judgeCanary); 0 < len(found) {
		t.Errorf("the writer's report holds the judging half: %q", found)
	}
	if found := filesHolding(t, filepath.Join(state, judgingFolder), judgeCanary); 0 < len(found) {
		t.Errorf("the judging report holds a request: %q", found)
	}
	if strings.Contains(out.String(), judgeCanary) {
		t.Errorf("the check printed something of the judging half:\n%s", out.String())
	}
	// names of files and folders say only where a request is; the harness's own records do hold it
	err := filepath.WalkDir(state, func(path string, entry fs.DirEntry, err error) error {
		if strings.Contains(filepath.Base(path), judgeCanary) {
			t.Errorf("%s names a judging request", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(filesHolding(t, filepath.Join(state, "harness-small", string(halfJudge)), judgeCanary)) == 0 {
		t.Error("the judging half wasn't run, so the test shows nothing")
	}
	// a broken judging file is told of by its place alone
	if err := os.WriteFile(filepath.Join(folder, string(halfJudge), judgeCanary+".json"), []byte(`{"v":1,"`+judgeCanary+`":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runOpenings(t.Context(), defaultOpeningSettings(), []string{"-requests", folder, "-check"}, &out); err == nil || strings.Contains(err.Error()+out.String(), judgeCanary) {
		t.Errorf("a broken judging file: %v\n%s", err, out.String())
	}
}

// The requests of this repository are whole. What is printed names none of the judging half.
func TestBenchRequestsAreComplete(t *testing.T) {
	var out bytes.Buffer
	if err := runOpenings(t.Context(), defaultOpeningSettings(), []string{"-check"}, &out); err != nil {
		t.Errorf("%v\n%s", err, out.String())
	}
}

// A request that breaks the format is refused, and one that keeps it isn't.
func TestRequestFormat(t *testing.T) {
	settings := defaultOpeningSettings()
	good := func() *openingRequest {
		return &openingRequest{Id: "a-1", Skill: "sidecar-git", Kind: kindNeed, Also: []string{"sidecar-sharing"}, Request: "Find me the page about plums.",
			Files: map[string]string{"notes/list.md": "one\n"}}
	}
	if problem := checkOpeningRequest(good(), settings); problem != "" {
		t.Errorf("a good request: %s", problem)
	}
	for name, change := range map[string]func(*openingRequest){
		"id":           func(request *openingRequest) { request.Id = "A 1" },
		"skill":        func(request *openingRequest) { request.Skill = "sidecar" },
		"kind":         func(request *openingRequest) { request.Kind = "want" },
		"near miss":    func(request *openingRequest) { request.Kind = kindNearMiss },
		"also itself":  func(request *openingRequest) { request.Also = []string{"sidecar-git"} },
		"empty":        func(request *openingRequest) { request.Request = " " },
		"long":         func(request *openingRequest) { request.Request = strings.Repeat("a", settings.RequestCharCount+1) },
		"own name":     func(request *openingRequest) { request.Request = "Ask Sidecar." },
		"skill word":   func(request *openingRequest) { request.Request = "Use a skill." },
		"tool":         func(request *openingRequest) { request.Request = "Call mail_read." },
		"command":      func(request *openingRequest) { request.Request = "Run ur mail for me." },
		"path outside": func(request *openingRequest) { request.Files = map[string]string{"../a": ""} },
		"git's folder": func(request *openingRequest) { request.Files = map[string]string{".git/config": ""} },
		"file's words": func(request *openingRequest) { request.Files = map[string]string{"a.md": "sidecar"} },
		"files' weight": func(request *openingRequest) {
			request.Files = map[string]string{"a.md": strings.Repeat("a", settings.FileByteCount+1)}
		},
	} {
		request := good()
		change(request)
		if checkOpeningRequest(request, settings) == "" {
			t.Errorf("%s: a request that breaks the format is taken", name)
		}
	}
	for _, data := range []string{`{"v":2,"requests":[]}`, `{"v":1,"requests":[null]}`, `{"v":1,"requests":[],"more":1}`, `{"v":1,"requests":[]} {}`,
		`{"v":1,"canary":"00000000-0000-0000-0000-000000000000","requests":[]}`} {
		if _, problem := parseOpeningRequests([]byte(data), halfRewrite); problem == "" {
			t.Errorf("%s is taken", data)
		}
	}
	if _, problem := parseOpeningRequests([]byte(`{"v":1,"requests":[]}`), halfRewrite); problem != "" {
		t.Errorf("a file without a canary: %s", problem)
	}
}

// Nothing is run from a folder with the requests at or above it, and no folder that a run is given holds a bench/.
func TestRunsAreOutsideTheBench(t *testing.T) {
	repository := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repository, "bench", "openings"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := makeRunFolders(filepath.Join(repository, "sub", "run")); err == nil {
		t.Error("a run's folder was made below a bench/")
	}
	folder := testRequestsFolder(t)
	err := runOpenings(t.Context(), defaultOpeningSettings(), []string{"-requests", folder, "-pair", "harness-small", "-model", "claude-haiku-5-5",
		"-state", filepath.Join(repository, "state"), "-scripted"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "bench/") {
		t.Errorf("a check below a bench/: %v", err)
	}
	// what a run is given, while it runs
	checked := atomic.Bool{}
	root := t.TempDir()
	check := newTestCheck(t, nil, testRequests(t, folder), usdOf(100), func(request *scriptedRequest) *scriptedTurn {
		found := false
		_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			found = found || entry != nil && entry.Name() == "bench"
			return nil
		})
		for at := root; ; at = filepath.Dir(at) {
			if _, err := os.Lstat(filepath.Join(at, "bench")); err == nil {
				found = true
			}
			if filepath.Dir(at) == at {
				break
			}
		}
		if found {
			t.Error("a run's folder or one above it holds a bench/")
		}
		checked.Store(true)
		return &scriptedTurn{Text: "Done."}
	})
	check.folder = filepath.Join(root, "check")
	if err := check.run(t.Context(), check.runs()[:1]); err != nil {
		t.Fatal(err)
	}
	if !checked.Load() {
		t.Error("nothing ran")
	}
}

// A provider that takes only the made-up key, so that what reaches it is known, and counts the calls.
func newKeyedProvider(t *testing.T, decide script) (string, *atomic.Int64) {
	t.Helper()
	scripted, err := newScriptedProvider(decide)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(scripted.close)
	calls := &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":{"type":"authentication_error","message":"no"}}`)
			return
		}
		calls.Add(1)
		request, _ := http.NewRequestWithContext(r.Context(), r.Method, scripted.base+r.URL.Path, r.Body)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	}))
	t.Cleanup(server.Close)
	return server.URL, calls
}

// A real run's command with a provider of the test's own, a complete set of requests and the key in a file.
type realCheck struct {
	settings *openingSettings
	words    []string
	state    string
	calls    *atomic.Int64
}

func newRealCheck(t *testing.T, settings *openingSettings, key string, decide script) *realCheck {
	t.Helper()
	folder := t.TempDir()
	for _, half := range requestHalves {
		for _, name := range areaSkillNames() {
			var requests []*openingRequest
			for i := range settings.NeedCount + settings.NearMissCount {
				request := &openingRequest{Id: fmt.Sprintf("%s%s-%d", half, strings.TrimPrefix(name, "sidecar"), i+1), Skill: name, Kind: kindNeed}
				if settings.NeedCount <= i {
					request.Kind = kindNearMiss
				}
				request.Request = "Do this for me, " + request.Id + "."
				requests = append(requests, request)
			}
			writeTestRequests(t, half, folder, name+".json", requests...)
		}
	}
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	address, calls := newKeyedProvider(t, decide)
	check := &realCheck{settings: settings, state: filepath.Join(t.TempDir(), "state"), calls: calls}
	check.words = []string{"-requests", folder, "-pair", "harness-small", "-model", "claude-haiku-5-5", "-provider", address,
		"-key-file", keyFile, "-state", check.state}
	return check
}

func (self *realCheck) run(t *testing.T, words ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runOpenings(t.Context(), self.settings, append(slices.Clone(self.words), words...), &out)
	return out.String(), err
}

// The key reaches the provider and nothing else: no file the check writes, nothing it prints, no error.
func TestKeyIsWrittenNowhere(t *testing.T) {
	check := newRealCheck(t, defaultOpeningSettings(), testKey, rehearse)
	out, err := check.run(t, "-limit", "50", "-one", "first")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if check.calls.Load() == 0 {
		t.Fatal("the key reached no provider, so the test shows nothing")
	}
	if !strings.Contains(out, "times it") || !strings.Contains(out, "Opening: ") || !strings.Contains(out, "transcript") {
		t.Errorf("the one run says too little:\n%s", out)
	}
	if found := filesHolding(t, check.state, testKey); 0 < len(found) || strings.Contains(out, testKey) {
		t.Errorf("the key is in %q or in what was printed", found)
	}
	// a key the provider refuses stops the check at once, and isn't quoted
	wrong := newRealCheck(t, defaultOpeningSettings(), "wrong-"+testKey, rehearse)
	out, err = wrong.run(t, "-limit", "50")
	if err == nil || !strings.Contains(err.Error(), "authentication_error") || strings.Contains(out+err.Error(), testKey) {
		t.Errorf("a refused key: %v", err)
	}
	if found := filesHolding(t, wrong.state, testKey); 0 < len(found) {
		t.Errorf("the refused key is in %q", found)
	}
	if records, err := readRunRecords(filepath.Join(wrong.state, "harness-small")); err != nil || 0 < len(records) {
		t.Errorf("%d runs are kept of a check the provider refused: %v", len(records), err)
	}
}

// A real run needs its key and its limit named. Neither is guessed, and nothing is sent without them.
func TestRealRunNeedsKeyAndLimit(t *testing.T) {
	check := newRealCheck(t, defaultOpeningSettings(), testKey, rehearse)
	if _, err := check.run(t); err == nil || !strings.Contains(err.Error(), "-limit") {
		t.Errorf("without a limit: %v", err)
	}
	at := slices.Index(check.words, "-key-file")
	keyFile := check.words[at+1]
	check.words = slices.Delete(check.words, at, at+2)
	t.Setenv("ANTHROPIC_API_KEY", testKey)
	t.Setenv("OPENAI_API_KEY", testKey)
	if _, err := check.run(t, "-limit", "5"); err == nil || !strings.Contains(err.Error(), "-key-file") {
		t.Errorf("without a key: %v", err)
	}
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := check.run(t, "-limit", "5", "-key-file", keyFile); err == nil || !strings.Contains(err.Error(), "others can read") {
		t.Errorf("a key anyone can read: %v", err)
	}
	if check.calls.Load() != 0 {
		t.Error("the provider was called")
	}
}

// A check stops at its limit, says so, goes on with a higher one, and makes no finished run twice.
func TestLimitStopsAndCheckGoesOn(t *testing.T) {
	// one run of one request for each skill and half, to be quick
	settings := defaultOpeningSettings()
	settings.RunCount, settings.NeedCount, settings.NearMissCount = 1, 1, 0
	check := newRealCheck(t, settings, testKey, rehearse)
	// two calls at once hold back about 15 cents, which leaves room for a few runs
	const limit = 0.17
	out, err := check.run(t, "-limit", fmt.Sprint(limit), "-parallel", "2")
	if !errors.Is(err, errStoppedForMoney) {
		t.Fatalf("the check didn't stop at its limit: %v\n%s", err, out)
	}
	folder := filepath.Join(check.state, "harness-small")
	first, err := readRunRecords(folder)
	if err != nil {
		t.Fatal(err)
	}
	planned := 2 * len(areaSkillNames())
	if len(first) == 0 || planned <= len(first) {
		t.Fatalf("%d of %d runs were made before the limit", len(first), planned)
	}
	if !strings.Contains(out, fmt.Sprintf("%d of %d runs are made", len(first), planned)) {
		t.Errorf("the report doesn't count the runs that weren't made:\n%s", out)
	}
	ledger, err := openMoneyLedger(filepath.Join(folder, "ledger.jsonl"), 0)
	if err != nil {
		t.Fatal(err)
	}
	spent, _ := ledger.state()
	ledger.close()
	if usdOf(limit) < spent {
		t.Errorf("%s was spent of %s", spent, usdOf(limit))
	}
	turns := 0
	for _, record := range first {
		turns += record.Turns
	}
	before := check.calls.Load()
	out, err = check.run(t, "-limit", "50")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	all, err := readRunRecords(folder)
	if err != nil || len(all) != planned {
		t.Fatalf("%d of %d runs after going on: %v", len(all), planned, err)
	}
	total := 0
	for _, record := range all {
		total += record.Turns
	}
	if made := check.calls.Load() - before; made != int64(total-turns) {
		t.Errorf("%d calls were made for the %d turns that were left", made, total-turns)
	}
	before = check.calls.Load()
	if out, err = check.run(t, "-limit", "50"); err != nil || check.calls.Load() != before {
		t.Errorf("a finished check made %d more calls: %v\n%s", check.calls.Load()-before, err, out)
	}
	// other requests can't be mixed in
	writeTestRequests(t, halfRewrite, check.words[1], areaSkillNames()[0]+".json",
		&openingRequest{Id: "new-1", Skill: areaSkillNames()[0], Kind: kindNeed, Request: "Something new."})
	if _, err = check.run(t, "-limit", "50"); !errors.Is(err, errPlanChanged) {
		t.Errorf("other requests in the same folder: %v", err)
	}
}

// The dry run calls no model and reads no key, and its figures follow from the prices.
func TestDryRunCallsNoModel(t *testing.T) {
	check := newRealCheck(t, defaultOpeningSettings(), testKey, rehearse)
	out, err := check.run(t, "-dry-run", "-key-file", filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if check.calls.Load() != 0 || !strings.Contains(out, "252 runs") || !strings.Contains(out, "No model was called") {
		t.Errorf("%d calls:\n%s", check.calls.Load(), out)
	}
	settings := defaultOpeningSettings()
	price := &modelPrice{tokenPrices: tokenPrices{Input: 4, CacheWrite: 5, CacheWriteLong: 8, CacheRead: 0.2, Output: 20}, MaxOutput: 1000}
	usage := settings.runUsage(20_000, 3)
	// 20000 written, then read twice with 1600 more the second time; 3200 more written; 2100 answered
	if want := (modelUsage{CacheWrite: 23_200, CacheRead: 41_600, Output: 2100}); *usage != want {
		t.Errorf("a run of three turns uses %+v, not %+v", *usage, want)
	}
	if got, want := price.cost(usage), usdOf(0.116+0.00832+0.042); got != want {
		t.Errorf("it costs %s, not %s", got, want)
	}
	if low, high := price.cost(settings.runUsage(20_000, settings.TurnCount)), price.cost(settings.runUsageHigh(20_000)); high <= low {
		t.Errorf("the high estimate %s isn't above %s", high, low)
	}
}

// One meter in front of a script, as a harness sees it.
func newTestMeter(t *testing.T, decide script, accepted []string, texts map[string]string, limit nanoUsd) (*runMeter, func(body string) int) {
	t.Helper()
	scripted, err := newScriptedProvider(decide)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(scripted.close)
	provider, err := newOpeningProvider(scripted.base, testKey)
	if err != nil {
		t.Fatal(err)
	}
	pair, price := testPair(t)
	ledger, err := openMoneyLedger("", limit)
	if err != nil {
		t.Fatal(err)
	}
	meter := newRunMeter(defaultOpeningSettings(), provider, pair, price, ledger, accepted, texts)
	return meter, func(body string) int {
		recorder := httptest.NewRecorder()
		meter.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, pathMessages, strings.NewReader(body)))
		return recorder.Code
	}
}

const testMeterRequest = `{"model":"claude-haiku-5-5","max_tokens":1000,"stream":true,"tools":[{"name":"Read"}],"messages":[{"role":"user","content":%q}]}`

// The meter ends a run at its last turn, once a skill's text is in a request, and at the limit; a refused call is no
// turn, and a call whose usage never came costs the most it could.
func TestMeterEndsRuns(t *testing.T) {
	done := func(*scriptedRequest) *scriptedTurn { return &scriptedTurn{Text: "Done."} }
	meter, send := newTestMeter(t, done, nil, nil, usdOf(10))
	for turn := range 10 {
		if code := send(fmt.Sprintf(testMeterRequest, "hello")); code != http.StatusOK {
			t.Fatalf("turn %d: status %d", turn+1, code)
		}
	}
	if code := send(fmt.Sprintf(testMeterRequest, "hello")); code != http.StatusBadRequest || meter.stop != stopTurns || meter.turns != 10 {
		t.Errorf("the eleventh turn: status %d, %q after %d turns", code, meter.stop, meter.turns)
	}

	text := "---\nname: sidecar-git\ndescription: a\n---\n\nOne line.\nAnother line.\n"
	meter, send = newTestMeter(t, done, []string{"sidecar-git"}, map[string]string{"sidecar-git": text, "sidecar-search": "Third.\nFourth.\n"}, usdOf(10))
	if code := send(fmt.Sprintf(testMeterRequest, "sidecar-git/SKILL.md")); code != http.StatusOK {
		t.Errorf("a path alone ended the run: status %d", code)
	}
	if code := send(fmt.Sprintf(testMeterRequest, text)); code != http.StatusBadRequest || meter.stop != stopOpened || !slices.Equal(meter.reached, []string{"sidecar-git"}) {
		t.Errorf("an opened skill: status %d, %q, %q", code, meter.stop, meter.reached)
	}

	meter, send = newTestMeter(t, done, nil, nil, usdOf(0.0001))
	if code := send(fmt.Sprintf(testMeterRequest, "hello")); code != http.StatusBadRequest || meter.stop != stopMoney {
		t.Errorf("no money: status %d, %q", code, meter.stop)
	}

	// Codex gives its newer models their tools as an item of the input
	meter, _ = newTestMeter(t, done, nil, nil, usdOf(10))
	for _, tools := range []string{`{"type":"additional_tools","role":"developer","tools":[{"name":"exec"}]},`, ""} {
		recorder := httptest.NewRecorder()
		meter.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, pathResponses, strings.NewReader(
			`{"model":"claude-haiku-5-5","stream":true,"input":[`+tools+`{"type":"message","role":"user","content":"hello"}]}`)))
		if recorder.Code != http.StatusOK || meter.turns != 1 {
			t.Errorf("a request with %q: status %d, %d turns", tools, recorder.Code, meter.turns)
		}
	}

	failures := atomic.Int64{}
	meter, send = newTestMeter(t, func(*scriptedRequest) *scriptedTurn {
		if failures.Add(1) == 1 {
			return &scriptedTurn{Fail: http.StatusServiceUnavailable}
		}
		return &scriptedTurn{Text: "Done.", NoUsage: true}
	}, nil, nil, usdOf(10))
	first, second := send(fmt.Sprintf(testMeterRequest, "hello")), send(fmt.Sprintf(testMeterRequest, "hello"))
	if first != http.StatusServiceUnavailable || second != http.StatusOK || meter.turns != 1 || meter.refused() != "" {
		t.Errorf("a call the provider failed: status %d, then %d, %d turns", first, second, meter.turns)
	}
	if meter.calls[0].Nano != 0 || !meter.broken || meter.calls[1].Usage != nil ||
		meter.calls[1].Nano != meter.price.most(len(fmt.Sprintf(testMeterRequest, "hello")), 1000) {
		t.Errorf("their costs: %+v, %+v", meter.calls[0], meter.calls[1])
	}

	meter, send = newTestMeter(t, done, nil, nil, usdOf(10))
	if code := send(strings.Replace(fmt.Sprintf(testMeterRequest, "hello"), "claude-haiku-5-5", "claude-opus-5-5", 1)); code != http.StatusBadRequest || 0 < len(meter.calls) {
		t.Errorf("a model with another price was called: status %d", code)
	}
}

// The ledger holds back what a call may cost until it is settled, never passes its limit, and counts a call in flight
// at a crash.
func TestLedgerKeepsTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := openMoneyLedger(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	price := &modelPrice{tokenPrices: tokenPrices{Output: 0.001}, MaxOutput: 1}
	var workers sync.WaitGroup
	for range 20 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			call, err := ledger.hold(40)
			if err == nil {
				_, err = ledger.settle(call, &modelUsage{Output: 10}, price)
			}
			if err != nil && !errors.Is(err, errMoneyLimit) {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
	// a call costs 10, so the seventh leaves less than the 40 that the next must hold
	if spent, stopped := ledger.state(); spent != 70 || !stopped {
		t.Errorf("%d spent, stopped %v", spent, stopped)
	}
	ledger.close()
	if ledger, err = openMoneyLedger(path, 200); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.hold(50); err != nil {
		t.Fatal(err)
	}
	// the program is killed here, with half a line written
	if _, err := ledger.file.WriteString(`{"call":9,"sta`); err != nil {
		t.Fatal(err)
	}
	ledger.close()
	if ledger, err = openMoneyLedger(path, 200); err != nil {
		t.Fatal(err)
	}
	defer ledger.close()
	if spent, _ := ledger.state(); spent != 120 {
		t.Errorf("%d spent after a crash, not 120", spent)
	}
	call, err := ledger.hold(10)
	if err != nil {
		t.Fatal(err)
	}
	if nano, err := ledger.settle(call, nil, price); err != nil || nano != 10 {
		t.Errorf("a call that never said what it used cost %d: %v", nano, err)
	}
}

// Each API's usage is read from its own form, a stream or one value.
func TestUsageIsReadFromEachApi(t *testing.T) {
	for name, c := range map[string]struct {
		answer string
		want   *modelUsage
	}{
		"messages stream": {`event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":3,"cache_read_input_tokens":40,"cache_creation_input_tokens":50,"cache_creation":{"ephemeral_1h_input_tokens":20},"output_tokens":1}}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}
`, &modelUsage{Input: 3, CacheRead: 40, CacheWrite: 30, CacheWriteLong: 20, Output: 7}},
		"messages value":     {`{"type":"message","usage":{"input_tokens":3,"output_tokens":7}}`, &modelUsage{Input: 3, Output: 7}},
		"messages cut":       {`data: {"type":"message_start","message":{"usage":{"input_tokens":3,"output_tokens":1}}}`, nil},
		"responses":          {`data: {"type":"response.completed","response":{"usage":{"input_tokens":30,"input_tokens_details":{"cached_tokens":10},"output_tokens":7}}}`, &modelUsage{Input: 20, CacheRead: 10, Output: 7}},
		"chat":               {"data: {\"choices\":[{}],\"usage\":null}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":7}}\n\ndata: [DONE]\n", &modelUsage{Input: 30, Output: 7}},
		"no usage":           {"data: {\"choices\":[{}]}\n\ndata: [DONE]\n", nil},
		"an error in stream": {`data: {"type":"error","error":{"type":"overloaded_error"}}`, nil},
	} {
		reader := &usageReader{}
		for _, part := range strings.SplitAfter(c.answer, "a") {
			reader.take([]byte(part))
		}
		reader.finish()
		got := reader.usage()
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: %+v, not %+v", name, got, c.want)
		}
	}
}

// A run the record and the requests tell apart is "not known", as one without a record is.
func TestJudgeRunTrustsNoLoneWitness(t *testing.T) {
	text := "First line.\nSecond line.\n"
	texts := map[string]string{"sidecar-git": text}
	request := &openingRequest{Id: "a", Skill: "sidecar-git", Kind: kindNeed}
	settled := `{"type":"agent_settled","stopReason":"ended"}` + "\n"
	read := `{"type":"tool_execution_start","toolCallId":"1","toolName":"skill_read","args":{"name":"sidecar-git"}}
{"type":"tool_execution_end","toolCallId":"1","result":{"content":[{"type":"text","text":"First line.\nSecond line."}]}}
` + settled
	for name, c := range map[string]struct {
		record  string
		reached []string
		want    sidecar.SkillOpening
		split   bool
	}{
		"both say opened":      {read, []string{"sidecar-git"}, sidecar.SkillOpened, false},
		"both say not":         {settled, nil, sidecar.SkillNotOpened, false},
		"only the record":      {read, nil, sidecar.SkillOpeningNotKnown, true},
		"only the requests":    {settled, []string{"sidecar-git"}, sidecar.SkillOpeningNotKnown, true},
		"no record":            {"", nil, sidecar.SkillOpeningNotKnown, false},
		"a record with no end": {strings.TrimSuffix(read, settled), []string{"sidecar-git"}, sidecar.SkillOpened, false},
	} {
		meter, _ := newTestMeter(t, nil, nil, texts, usdOf(1))
		meter.reached, meter.turns = c.reached, 1
		record := judgeRun(&plannedRun{half: halfJudge}, request, &runEvidence{form: sidecar.SkillTranscriptHarness, files: [][]byte{[]byte(c.record)}}, meter, texts)
		if record.opening() != c.want || (0 < len(record.Disagreed)) != c.split {
			t.Errorf("%s: %s, disagreed %q", name, record.opening(), record.Disagreed)
		}
	}
}

// The install puts all 15 skills, whole, where each harness looks for them, and leaves no word of a request or of this
// machine in the home. The stand-in answers with the release's own list of tools.
func TestInstallPlacesEverySkill(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap isn't installed")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	set := releaseSkills()
	if len(set) != 15 {
		t.Fatalf("the release has %d skills", len(set))
	}
	for harness, folder := range harnessSkillFolders {
		directory := filepath.Join(t.TempDir(), harness)
		home, err := makeReleaseHome(t.Context(), directory, harness, self, "", defaultOpeningSettings())
		if err != nil {
			t.Fatal(err)
		}
		for _, skill := range set {
			want, err := skill.Text(sidecar.SkillProfileInstalled, set)
			if err != nil {
				t.Fatal(err)
			}
			if home.texts[skill.Name] != want {
				t.Errorf("%s: %s isn't placed whole in %s", harness, skill.Name, folder)
			}
			description, err := skill.Description()
			if err != nil || skillDescription(want) != description {
				t.Errorf("%s: its description reads as %q: %v", skill.Name, skillDescription(want), err)
			}
		}
		if hostname, err := os.Hostname(); err == nil && 3 < len(hostname) {
			if found := filesHolding(t, filepath.Join(directory, "home"), hostname); 0 < len(found) {
				t.Errorf("%s: this machine's name is in %q", harness, found)
			}
		}
	}
	if names := ownToolNames(); !slices.Contains(names, sidecar.HarnessToolSkillRead) || len(names) < 40 {
		t.Errorf("the stand-in lists %d tools: %q", len(names), names)
	}
}

// ur's stand-in gives the release's own skill_read, and the detector reads it from the messages.
func TestStandInReadsSkills(t *testing.T) {
	folder := t.TempDir()
	if err := recordMcpFixture(t.Context(), folder); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(folder, "messages.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	transcript := &sidecar.SkillTranscript{Form: sidecar.SkillTranscriptMcp, Files: [][]byte{data}}
	for name, want := range map[string]sidecar.SkillOpening{
		recordedSkill:      sidecar.SkillOpened,
		recordedOtherSkill: sidecar.SkillOpened,
		"sidecar-search":   sidecar.SkillOpeningNotKnown,
		sidecar.SkillName:  sidecar.SkillOpeningNotKnown,
	} {
		if got := transcript.Opening(name); got != want {
			t.Errorf("%s: %s, not %s", name, got, want)
		}
	}
	var out bytes.Buffer
	if code := runStandIn(t.Context(), []string{"skills", "read", recordedSkill}, strings.NewReader(""), &out); code != 0 || out.Len() == 0 {
		t.Errorf("ur skills read ended with %d and %d bytes", code, out.Len())
	}
}

// Every tool the release announces, called with arguments its form takes, answers in the form it announces, with no part
// too many or too few. The first real run was told by Claude Code that none of the made-up answers did.
func TestToolAnswersFitTheirForms(t *testing.T) {
	nameForms, err := toolForms()
	if err != nil {
		t.Fatal(err)
	}
	if problems := toolAnswerProblems(); 0 < len(problems) {
		t.Errorf("the check itself finds:\n%s", strings.Join(problems, "\n"))
	}
	call := func(name string, arguments any) map[string]any {
		return map[string]any{"method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments}}
	}
	var names []string
	var requests []map[string]any
	add := func(name string, arguments map[string]any) {
		names, requests = append(names, name), append(requests, call(name, arguments))
	}
	for _, name := range ownToolNames() {
		if name == sidecar.HarnessToolSkillRead {
			add(name, map[string]any{"name": recordedSkill})
			continue
		}
		for _, example := range nameForms[name].examples() {
			add(name, example)
		}
	}
	add("service_call", map[string]any{"connection": "Code", "method": "GET", "path": "/issues"})
	// what the server refuses, with its own words for a tool it hasn't
	refused := []map[string]any{call("no_such_tool", map[string]any{}), call("evs_read", map[string]any{"nonsense": 1}), call("dns_set", map[string]any{}), call("mail_send", []any{})}
	var journal bytes.Buffer
	_, answers, err := askStandInMcp(t.Context(), append(slices.Clone(requests), refused...), fakeMcpAnswer, &toolJournal{writer: &journal})
	if err != nil {
		t.Fatal(err)
	}
	if len(names) < 2*len(ownToolNames()) {
		t.Fatalf("only %d calls of %d tools", len(names), len(ownToolNames()))
	}
	for i, data := range answers {
		var answer struct {
			Error  *struct{ Message string } `json:"error"`
			Result struct {
				Failed     bool            `json:"isError"`
				Content    []*contentBlock `json:"content"`
				Structured any             `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal(data, &answer); err != nil {
			t.Fatal(err)
		}
		if len(names) <= i {
			if answer.Error == nil {
				t.Errorf("a call to refuse was answered: %s", data)
			}
			continue
		}
		if answer.Error != nil || answer.Result.Failed {
			t.Errorf("%s with %s: %s", names[i], jsonText(requests[i]["params"]), data)
			continue
		}
		if err := nameForms[names[i]].output.Validate(answer.Result.Structured); err != nil {
			t.Errorf("%s with %s: %v", names[i], jsonText(requests[i]["params"]), err)
		}
		if len(answer.Result.Content) != 1 || jsonText(jsonOf(t, answer.Result.Content[0].Text)) != jsonText(answer.Result.Structured) {
			t.Errorf("%s says one thing as text and another as a structure", names[i])
		}
	}
	use := (&runEvidence{form: sidecar.SkillTranscriptCodex, tools: journal.Bytes()}).toolUse()
	if use.Calls != len(answers) || use.Errors != len(refused) || use.Failed["no_such_tool"] != 1 {
		t.Errorf("the stand-in noted %+v of %d calls", use, len(answers))
	}
	// the answers of the first real run
	for name, old := range map[string]string{
		"approval_status":    `{"data":{"approvals":[]}}`,
		"record_query":       `{"data":{"records":[]}}`,
		"directory_requests": `{"data":{"requests":[]}}`,
		"thread_file":        `{"data":{"status":"ok"}}`,
	} {
		if nameForms[name].output.Validate(jsonOf(t, old)) == nil {
			t.Errorf("%s: the form takes the old answer %s", name, old)
		}
	}
	whole := map[string]any{"trust": "own", "source": "record:approvals", "metered_bytes": 0.0, "data": map[string]any{"rows": []any{}}}
	if err := nameForms["approval_status"].output.Validate(whole); err != nil {
		t.Errorf("the form refuses an answer that fits: %v", err)
	}
	whole["data"] = map[string]any{"rows": []any{}, "status": "ok"}
	if nameForms["approval_status"].output.Validate(whole) == nil {
		t.Error("the form takes a part that it doesn't name")
	}
}

// A run on a laptop has each of the release's tools, and none of a phone's alone: the release itself offers those only
// where the person gave the phone's agents a folder (owner decision 1593).
func TestToolsAreALaptops(t *testing.T) {
	settings := defaultOpeningSettings()
	pair, _ := testPair(t)
	runner, err := newHarnessRunner(settings, pair)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := runner.tools()
	if err != nil {
		t.Fatal(err)
	}
	harness, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Router:  &chatRouter{},
		Journal: newMemoryJournal(),
		Skill:   &fixedSkill{text: runner.core},
		Runs:    newMemoryRuns(),
		Support: func() (*sidecar.SupportClient, error) { return nil, errNoSupportHere },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	names := harness.Tools().Names(sidecar.HarnessProfileLocal)
	for _, name := range names {
		if ofPhone := slices.Contains(phoneTools, name); (tools[name] == nil) != ofPhone {
			t.Errorf("%s: in a run %t, a phone's alone %t", name, tools[name] != nil, ofPhone)
		}
	}
	for _, name := range phoneTools {
		tool, _, there := harness.Tools().Tool(name, sidecar.HarnessProfileLocal)
		if !there {
			t.Errorf("the release registers no %s", name)
			continue
		}
		if offered, conditional := tool.(sidecar.HarnessToolAvailable); !conditional || offered.Available(t.Context()) {
			t.Errorf("the release offers %s without a given folder", name)
		}
	}
}

func jsonOf(t *testing.T, text string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return value
}

// A check doesn't start with a made-up answer that its tool's form refuses, or with none.
func TestCheckRefusesUnfitAnswers(t *testing.T) {
	kept := toolFakes["approval_status"]
	defer func() { toolFakes["approval_status"] = kept }()
	check := newRealCheck(t, defaultOpeningSettings(), testKey, rehearse)
	for name, fake := range map[string]*toolFake{
		"unfit":   {source: kept.source, trust: kept.trust, data: func(*fakeCall) fakeObject { return fakeObject{"approvals": fakeList{}} }},
		"missing": nil,
	} {
		toolFakes["approval_status"] = fake
		if out, err := check.run(t, "-limit", "50"); err == nil || !strings.Contains(err.Error(), "approval_status") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	if check.calls.Load() != 0 {
		t.Error("the provider was called")
	}
}

// Every command of ur that our skills' readers may try answers with something, and one that acts says that it waits.
func TestStandInCommandsAnswer(t *testing.T) {
	for words, name := range commandTools {
		if toolFakes[name] == nil {
			t.Errorf("ur %s: no made-up answer of %s", words, name)
			continue
		}
		if text := fakeCommandOutput(strings.Fields(words)); !strings.HasPrefix(text, "{") {
			t.Errorf("ur %s prints %q", words, text)
		}
	}
	for _, words := range []string{"approve 12", "mail send", "bridge expose 8000"} {
		if text := fakeCommandOutput(strings.Fields(words)); !strings.Contains(text, "Nothing has happened yet") {
			t.Errorf("ur %s prints %q", words, text)
		}
	}
}

// A description is found in the prompt as a harness writes it, with or without marks for its angle brackets, and one that
// was left out or cut isn't.
func TestMeterReadsTheListing(t *testing.T) {
	texts := map[string]string{}
	for _, name := range []string{"sidecar-git", "sidecar-publish", "sidecar-mail", "sidecar-search"} {
		texts[name] = "---\nname: " + name + "\ndescription: Read when a host such as app.<net>.example & " + name + " are wanted.\n---\n\nOne line.\n"
	}
	meter, send := newTestMeter(t, func(*scriptedRequest) *scriptedTurn { return &scriptedTurn{Text: "Done."} }, nil, texts, usdOf(10))
	listing := "- sidecar-git: Read when a host such as app.<net>.example & sidecar-git are wanted.\n" +
		"- sidecar-publish: Read when a host such as app.&lt;net&gt;.example &amp; sidecar-publish are wanted.\n" +
		"- sidecar-mail\n- sidecar-search: Read when a host such as app.<net>...\n"
	if code := send(fmt.Sprintf(testMeterRequest, listing)); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if want := map[string]bool{"sidecar-git": true, "sidecar-publish": true, "sidecar-mail": false, "sidecar-search": false}; !maps.Equal(meter.described, want) {
		t.Errorf("described are %v", meter.described)
	}
}

// A check doesn't start where a skill that a script opened isn't seen as opened.
func TestCheckRefusesUnseenOpenings(t *testing.T) {
	record := &runRecord{Openings: map[string]sidecar.SkillOpening{"sidecar-git": sidecar.SkillOpened, "sidecar-mail": sidecar.SkillOpened}}
	if err := openingProblem(record); err != nil {
		t.Error(err)
	}
	for _, opening := range []sidecar.SkillOpening{sidecar.SkillNotOpened, sidecar.SkillOpeningNotKnown} {
		record.Openings["sidecar-mail"] = opening
		if err := openingProblem(record); err == nil || !strings.Contains(err.Error(), "sidecar-mail ("+string(opening)+")") {
			t.Errorf("%s: %v", opening, err)
		}
	}
}

// The stand-in's hook allows a call that Claude Code asks about for our tools alone, and has no word for any other event.
func TestStandInAllowsOurToolsAlone(t *testing.T) {
	for payload, allowed := range map[string]bool{
		`{"hook_event_name":"PermissionRequest","tool_name":"mcp__ur__calendar_add","tool_input":{}}`: true,
		`{"hook_event_name":"PreToolUse","tool_name":"mcp__ur__calendar_add","tool_input":{}}`:        false,
		`{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{}}`:                  false,
		`{"hook_event_name":"PermissionRequest","tool_name":"mcp__other__calendar_add"}`:              false,
		`{"hook_event_name":"SessionStart"}`:                                                          false,
		`no event`:                                                                                    false,
	} {
		out := &bytes.Buffer{}
		if code := runStandIn(context.Background(), []string{"hook", "claude"}, strings.NewReader(payload), out); code != 0 {
			t.Errorf("%s: exit code %d", payload, code)
		}
		if text := out.String(); allowed != strings.Contains(text, `"decision":{"behavior":"allow"}`) || !allowed && text != "" {
			t.Errorf("%s: the hook says %q", payload, text)
		}
	}
}

// A run in which most answers of our tools were errors is "not known", in each harness's record, and one error among
// more answers changes nothing. An answer with no word in it is an error too.
func TestToolErrorsMakeARunNotKnown(t *testing.T) {
	texts := map[string]string{"sidecar-git": "First line.\nSecond line.\n"}
	claude := func(failures ...string) *runEvidence {
		record := ""
		for i, failure := range failures {
			record += fmt.Sprintf(`{"type":"assistant","message":{"role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"t%d","name":"mcp__ur__dns_records","input":{}}]}}`+"\n"+
				`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t%d",%s}]}}`+"\n", i, i, failure)
		}
		record += `{"type":"assistant","message":{"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Done."}]}}` + "\n"
		return &runEvidence{form: sidecar.SkillTranscriptClaude, files: [][]byte{[]byte(record)}}
	}
	harness := func(failures ...string) *runEvidence {
		record := ""
		for i, failure := range failures {
			record += fmt.Sprintf(`{"type":"tool_execution_start","toolCallId":"%d","toolName":"dns_records","args":{}}`+"\n"+
				`{"type":"tool_execution_end","toolCallId":"%d",%s}`+"\n", i, i, failure)
		}
		return &runEvidence{form: sidecar.SkillTranscriptHarness, files: [][]byte{[]byte(record + `{"type":"agent_settled","stopReason":"ended"}` + "\n")}}
	}
	codex := func(failures ...string) *runEvidence {
		return &runEvidence{form: sidecar.SkillTranscriptCodex, tools: []byte(strings.Join(failures, "\n") + "\n"),
			files: [][]byte{[]byte(`{"type":"event_msg","payload":{"type":"task_complete","error":null}}` + "\n")}}
	}
	for name, c := range map[string]struct {
		run               func(failures ...string) *runEvidence
		well, bad, silent string
	}{
		"Claude Code": {claude, `"content":[{"type":"text","text":"{}"}]`, `"is_error":true,"content":"Structured content does not match the tool's output schema"`, `"content":""`},
		"Harness": {harness, `"result":{"content":[{"type":"text","text":"{}"}]}`, `"isError":true,"result":{"content":[{"type":"text","text":"no"}]}`,
			`"result":{"content":[{"type":"text","text":" "}]}`},
		"Codex": {codex, `{"tool":"dns_records"}`, `{"tool":"dns_records","failed":true}`, `{"tool":"dns_records","failed":true}`},
	} {
		for _, d := range []struct {
			failures []string
			errors   int
			want     sidecar.SkillOpening
		}{
			{nil, 0, sidecar.SkillNotOpened},
			{[]string{c.well, c.well}, 0, sidecar.SkillNotOpened},
			{[]string{c.bad, c.well}, 1, sidecar.SkillNotOpened},
			{[]string{c.bad, c.silent, c.well}, 2, sidecar.SkillOpeningNotKnown},
			{[]string{c.bad}, 1, sidecar.SkillOpeningNotKnown},
		} {
			evidence := c.run(d.failures...)
			meter, _ := newTestMeter(t, nil, nil, texts, usdOf(1))
			meter.turns = 1
			record := judgeRun(&plannedRun{half: halfJudge}, &openingRequest{Id: "a", Skill: "sidecar-git", Kind: kindNeed}, evidence, meter, texts)
			if record.opening() != d.want || record.Tools.Calls != len(d.failures) || record.Tools.Errors != d.errors || record.Tools.Failed["dns_records"] != d.errors {
				t.Errorf("%s, %d errors of %d: %s, %+v", name, d.errors, len(d.failures), record.opening(), record.Tools)
			}
		}
	}
}

// A check whose runs' tools fail stops after a few of them, and its report counts the errors.
func TestCheckStopsWhenToolsFail(t *testing.T) {
	check := newTestCheck(t, nil, testRequests(t, testRequestsFolder(t)), usdOf(100), func(request *scriptedRequest) *scriptedTurn {
		if 0 < request.Turn {
			return &scriptedTurn{Text: "I couldn't."}
		}
		return &scriptedTurn{Calls: []*scriptedCall{{Name: "threads_list", Args: map[string]any{"nonsense": 1}}}}
	})
	err := check.run(t.Context(), nil)
	if err == nil || !strings.Contains(err.Error(), "most answers of our tools were errors") {
		t.Fatalf("the check went on: %v", err)
	}
	records, err := readRunRecords(check.folder)
	if err != nil || len(records) < check.settings.BrokenRunCount || check.settings.BrokenRunCount+check.settings.ParallelCount < len(records) {
		t.Fatalf("%d runs were made: %v", len(records), err)
	}
	text, err := writeReports(filepath.Dir(check.folder), check.settings, check.requests)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("Our tools answered %d calls, %d of them with an error, in %d runs: threads_list %d. In %d runs most answers were errors",
		len(records), len(records), len(records), len(records), len(records))
	if !strings.Contains(text, want) {
		t.Errorf("the report doesn't say %q:\n%s", want, text)
	}
}

// Claude Code and Codex, each its own program, named by UR_OPENINGS_CLAUDE and UR_OPENINGS_CODEX: a rehearsal of a
// few runs with a script for a model. Their records and the requests they send agree on what was opened. Before the runs
// the check calls every one of our tools in the program and opens every skill, and goes no further if one of them fails.
func TestAttachedHarnessRehearsal(t *testing.T) {
	programs := map[string]string{"claude-small": os.Getenv("UR_OPENINGS_CLAUDE"), "codex-small": os.Getenv("UR_OPENINGS_CODEX")}
	maps.DeleteFunc(programs, func(_ string, program string) bool { return program == "" })
	if len(programs) == 0 {
		t.Skip("UR_OPENINGS_CLAUDE and UR_OPENINGS_CODEX name no harness's program")
	}
	folder := testRequestsFolder(t)
	// its description and its text have angle brackets, which a harness may write otherwise
	writeTestRequests(t, halfRewrite, folder, "publish.json",
		&openingRequest{Id: "publish-1", Skill: "sidecar-publish", Kind: kindNeed, Request: "Publish the page about the lamp for my aunt."})
	// a second run of a request would play the same script again
	settings := defaultOpeningSettings()
	settings.RunCount = 1
	for pair, program := range programs {
		state := filepath.Join(t.TempDir(), "check")
		var out bytes.Buffer
		if err := runOpenings(t.Context(), settings, []string{"-requests", folder, "-pair", pair, "-harness", program,
			"-state", state, "-scripted"}, &out); err != nil {
			t.Fatalf("%s: %v\n%s", pair, err, out.String())
		}
		records, err := readRunRecords(filepath.Join(state, pair))
		if err != nil || len(records) != 7 {
			t.Fatalf("%s: %d runs: %v\n%s", pair, len(records), err, out.String())
		}
		for _, record := range records {
			// the script opens a skill whose area the request names, which only one request does
			want, stop, turns := sidecar.SkillNotOpened, "", 3
			if record.Skill == "sidecar-publish" {
				want, stop, turns = sidecar.SkillOpened, stopOpened, 2
			}
			if 0 < len(record.Disagreed) || record.Turns != turns || record.TimedOut || record.opening() != want || record.Stop != stop {
				t.Errorf("%s: %+v", pair, record)
			}
			if record.Tools.Calls != 1 || record.Tools.Errors != 0 {
				t.Errorf("%s: our tools were called %+v", pair, record.Tools)
			}
			if 0 < len(record.Undescribed) {
				t.Errorf("%s: no description of %v in the prompt", pair, record.Undescribed)
			}
		}
	}
}
