//go:build (ur_engine || darwin) && !ios && !ios_extension && !sidecar_http && !sdk_mobile_bind

package sidecar

// The openings of a real model: LiteRT-LM's library and a model as infer_manifest.json pins them, in this process as a Mac
// app has them. They run only where the files are at hand and named, and say so where they aren't.
//
//	UR_TEST_LOCAL_FILES  a folder with engine/<the manifest's library> and models/<the model file's SHA-256>.litertlm
//	UR_TEST_LOCAL_MODEL  the model's name in the manifest, gemma-4-e2b without it
//	UR_TEST_LOCAL_PAIRS  how many times a new agent's first word is timed both ways; none without it

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A real model, one engine of it, and what that keeps.
type testInferRealOpenings struct {
	host     *inferBundledHost
	handle   int64
	openings *inferEngineOpenings
	agents   int
}

func newTestInferRealOpenings(t *testing.T) *testInferRealOpenings {
	t.Helper()
	files, name := os.Getenv("UR_TEST_LOCAL_FILES"), os.Getenv("UR_TEST_LOCAL_MODEL")
	if files == "" {
		t.Skip("no real model was asked: UR_TEST_LOCAL_FILES names no folder")
	}
	if name == "" {
		name = "gemma-4-e2b"
	}
	settings := DefaultInferSettings()
	manifest, err := InferReleaseManifest(settings)
	if err != nil {
		t.Fatal(err)
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	library, model := manifest.Engine(platform).Libraries[0], manifest.Model(name)
	libraryPath := filepath.Join(files, "engine", library.Name)
	if err := inferEngineCheckFile(&inferEngineFile{Path: libraryPath, Sha256: library.Sha256}); err != nil {
		t.Fatal(err)
	}
	host, err := newInferBundledHost(&InferBundledHostArgs{LibraryPath: libraryPath, MemoryByteCount: 1 << 36, Settings: settings}, newInferEngineLiteRt(), platform)
	if err != nil {
		t.Fatal(err)
	}
	begun := time.Now()
	handle, err := host.Load(newInferModelFilePaths(filepath.Join(files, "models"), model.Files[0].Sha256).whole,
		fmt.Sprintf(`{"backend":"cpu","max_token_count":%d}`, model.ContextWindow))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.Unload(handle) })
	t.Logf("%s loaded in %.1f s", name, time.Since(begun).Seconds())
	openings := host.helper.pools[uint64(handle)].instances[0].openings
	// the test says what is kept, however busy the computer is
	openings.memoryShort = func() bool { return false }
	return &testInferRealOpenings{host: host, handle: handle, openings: openings}
}

// What an agent was answered.
type testInferRealTurn struct {
	text  string
	calls []*InferToolCall
	usage *InferUsage
	err   *InferError
	first time.Duration
	// called at the first word, nil for nothing
	begins func()
	begun  time.Time
}

// See SidecarLocalInferenceListener.
func (self *testInferRealTurn) OnEvent(eventJson string) {
	event := &InferEvent{}
	json.Unmarshal([]byte(eventJson), event)
	switch event.Kind {
	case InferEventText:
		if self.text == "" {
			self.first = time.Since(self.begun)
			if self.begins != nil {
				go self.begins()
			}
		}
		self.text += event.Text
	case InferEventToolCallEnd:
		self.calls = append(self.calls, event.ToolCall)
	case InferEventUsage:
		self.usage = event.Usage
	case InferEventError:
		self.err = event.Error
	}
}

// Runs params' call to its end.
func (self *testInferRealOpenings) run(t *testing.T, params *inferEngineGenerateParams, begins func()) *testInferRealTurn {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	turn := &testInferRealTurn{begins: begins, begun: time.Now()}
	if err := self.host.Generate(self.handle, string(encoded), turn); err != nil {
		t.Fatal(err)
	}
	return turn
}

// The answer to params' call by a new agent, which must end well.
func (self *testInferRealOpenings) ask(t *testing.T, name string, params *inferEngineGenerateParams) *testInferRealTurn {
	t.Helper()
	turn := self.run(t, params, nil)
	if turn.err != nil {
		t.Fatalf("%s: %+v", name, turn.err)
	}
	t.Logf("%-36s first word %7.2f s, %+v, %q", name, turn.first.Seconds(), *turn.usage, turn.text)
	return turn
}

// The same by a conversation that starts from no opening.
func (self *testInferRealOpenings) askPlain(t *testing.T, name string, params *inferEngineGenerateParams) *testInferRealTurn {
	t.Helper()
	count := self.openings.settings.OpeningMaxCount
	self.openings.settings.OpeningMaxCount = 0
	defer func() { self.openings.settings.OpeningMaxCount = count }()
	return self.ask(t, name, params)
}

// Some words that mean nothing, count of them.
func testInferRealWords(count int, from int) string {
	words := []string{"garden", "letter", "river", "copper", "window", "slow", "carries", "under", "seven", "market", "quiet", "lamp"}
	text := strings.Builder{}
	for i := range count {
		text.WriteString(" " + words[(i*7+i/12+from)%len(words)])
		if i%13 == 12 {
			text.WriteString(".")
		}
	}
	return text.String()
}

// A new agent's call: club's system text of count words, and what it is asked in the messages texts.
func (self *testInferRealOpenings) params(club string, word string, count int, maxOutput int, texts ...string) *inferEngineGenerateParams {
	self.agents += 1
	params := testInferOpeningParams(uint64(self.handle), fmt.Sprint("agent-", self.agents), "", texts...)
	params.Messages[0].Parts[0].Text = fmt.Sprintf("You help with a made-up %s club. The club's word is %s. Notes:%s", club, word, testInferRealWords(count, len(club)))
	params.MaxOutput = maxOutput
	return params
}

// params' next call, after the model answered it with answer.
func testInferRealNext(params *inferEngineGenerateParams, answer string, text string) *inferEngineGenerateParams {
	next := *params
	next.Messages = append(append([]*InferMessage{}, params.Messages...),
		&InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: answer}}}, testInferUserMessage(text))
	return &next
}

// An agent on a copy is answered as one that read everything itself, at its first call and its next. No agent sees
// another's words, and neither a canceled agent nor another opening changes what the next one is answered.
func TestLocalEngineRealCopiesAnswerAlike(t *testing.T) {
	engine := newTestInferRealOpenings(t)
	const count = 2200
	ask := func() *inferEngineGenerateParams {
		params := engine.params("garden", "heron", count, 32, "Answer in short sentences.\n", "  It is a made-up Monday. My cat is called Pim.",
			"Write two short sentences about my cat by its name, and then say the club's word.")
		params.RunMark = inferEngineRunMarkPrefix + "gkmpqrst" + inferEngineRunMarkSuffix
		return params
	}
	const secret = "4711"
	tell := "My secret number is " + secret + ". Text:" + testInferRealWords(900, 3) + " Say what my cat is called."

	alone := ask()
	first := engine.askPlain(t, "alone", alone)
	next := engine.askPlain(t, "alone, its next call", testInferRealNext(alone, first.text, tell))
	copied := ask()
	if turn := engine.ask(t, "a copy, and the opening read", copied); turn.text != first.text {
		t.Errorf("the copy answered %q", turn.text)
	}
	if turn := engine.ask(t, "the copy, its next call", testInferRealNext(copied, first.text, tell)); turn.text != next.text {
		t.Errorf("the copy's next answer was %q", turn.text)
	}
	recall := engine.ask(t, "another agent, asked for the secret", engine.params("garden", "heron", count, 24, "Which secret number did I tell you? Say none if I told you none."))
	if strings.Contains(recall.text, secret) {
		t.Errorf("an agent knows another's secret: %q", recall.text)
	}
	if recall.usage.CachedTokens < count {
		t.Errorf("the copy read its opening again: %+v", *recall.usage)
	}
	canceled := engine.run(t, engine.params("garden", "heron", count, 256, "Write a long story."), func() { engine.host.Cancel(engine.handle) })
	if canceled.err == nil || canceled.err.Code != InferErrorCanceled {
		t.Errorf("the canceled call ended %+v", canceled.err)
	}
	if turn := engine.ask(t, "a copy after a canceled agent", ask()); turn.text != first.text {
		t.Errorf("the copy after a canceled agent answered %q", turn.text)
	}
	other := engine.ask(t, "a copy of another opening", engine.params("rowing", "walnut", count, 16, "Say the club's word and nothing else."))
	if text := strings.ToLower(other.text); !strings.Contains(text, "walnut") || strings.Contains(text, "heron") {
		t.Errorf("the other club's word was %q", other.text)
	}
	turn := engine.ask(t, "a copy of the first opening again", ask())
	if turn.text != first.text || turn.usage.CachedTokens < count {
		t.Errorf("the first opening's copy answered %q with %+v", turn.text, *turn.usage)
	}
	answers := map[string]bool{}
	for i := range 4 {
		params := engine.params("garden", "heron", count, 32, "Make up the first sentence of a story about a lamp.")
		params.RunMark = inferEngineRunMark(fmt.Sprint("a salt ", i), params.Conversation)
		answers[engine.ask(t, "the same words in another run", params).text] = true
	}
	if len(answers) < 2 {
		t.Errorf("four runs with the same words got one answer: %v", answers)
	}
}

// An agent goes on with its conversation where the person's side has two messages since its last answer: it knows both, and
// reads nothing a second time.
func TestLocalEngineRealGoesOnWithTwoTurns(t *testing.T) {
	engine := newTestInferRealOpenings(t)
	const count = 600
	params := engine.params("garden", "heron", count, 32, "Say hello in one short sentence.")
	first := engine.ask(t, "a first call", params)
	params = testInferRealNext(params, first.text, "My cat is called Pim.")
	params.Messages = append(params.Messages, testInferUserMessage("Which animal of mine do you know, and what is its name? Answer in one short sentence."))
	next := engine.ask(t, "its next, with two messages", params)
	if held := first.usage.InputTokens + first.usage.OutputTokens; next.usage.CachedTokens < held-1 {
		t.Errorf("the conversation held %d tokens, and %d were not read again", held, next.usage.CachedTokens)
	}
	if text := strings.ToLower(next.text); !strings.Contains(text, "cat") || !strings.Contains(text, "pim") {
		t.Errorf("the answer to two messages is %q", next.text)
	}
}

// How busy the computer is, and on a Mac how much memory this process takes.
func testInferRealState() string {
	out, _ := exec.Command("uptime").Output()
	_, state, _ := strings.Cut(string(out), "average")
	state = "load " + strings.TrimSpace(strings.TrimLeft(state, "s: "))
	if runtime.GOOS == "darwin" {
		out, _ := exec.Command("/usr/bin/footprint", "-p", strconv.Itoa(os.Getpid())).Output()
		_, footprint, _ := strings.Cut(string(out), "phys_footprint: ")
		footprint, _, _ = strings.Cut(footprint, "\n")
		state += ", footprint " + footprint
	}
	return state
}

// How long a new agent waits for its first word: as it was, its run's salt before a system text of some 8,300 tokens, and
// on a copy, one right after the other, and what an opening takes of memory. It fails for no time, which says how busy the
// computer is as well.
func TestLocalEngineRealFirstWordTimes(t *testing.T) {
	pairs, _ := strconv.Atoi(os.Getenv("UR_TEST_LOCAL_PAIRS"))
	if pairs < 1 {
		t.Skip("nothing was timed: UR_TEST_LOCAL_PAIRS names no count")
	}
	engine := newTestInferRealOpenings(t)
	const count = 7400
	t.Log("loaded, ", testInferRealState())
	texts := []string{"Answer in short sentences.", "It is a made-up Monday.", "What is the capital of France?"}
	engine.ask(t, "the first agent, "+testInferRealState(), engine.params("garden", "heron", count, 8, texts...))
	t.Log("one opening is kept, ", testInferRealState())
	for range pairs {
		salted := engine.params("garden", "heron", count, 8, texts...)
		line, err := NewInferCacheSalt(nil)
		if err != nil {
			t.Fatal(err)
		}
		salted.Messages[0].Parts[0].Text = inferCacheSaltText(line, salted.Messages[0].Parts[0].Text)
		engine.askPlain(t, "as it was, "+testInferRealState(), salted)
		copied := engine.params("garden", "heron", count, 8, texts...)
		copied.RunMark = inferEngineRunMark(line, copied.Conversation)
		if turn := engine.ask(t, "on a copy, "+testInferRealState(), copied); turn.usage.CachedTokens < count {
			t.Errorf("the copy read its opening again: %+v", *turn.usage)
		}
	}
	t.Log("one conversation and one opening, ", testInferRealState())
	engine.openings.close()
	t.Log("no opening is kept, ", testInferRealState())
}
