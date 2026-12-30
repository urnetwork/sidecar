//go:build (ur_engine || darwin) && !ios && !ios_extension && !sidecar_http && !sdk_mobile_bind

package sidecar

// Whether a model answers from a kept opening what it answers on an engine of its own. A model with attention alone does. One
// that carries a running state from token to token, as Qwen3.5 does in three layers of four, needs that state put back
// when a copy starts, and LiteRT-LM v0.21.0 does that for a start at step 0 alone (its issue #3165). The test takes any
// model file, so that a model can be tried before a manifest lists it, and says how many answers were right each way.
//
//	UR_TEST_STATE_FILES   model files, with commas between them
//	UR_TEST_STATE_LIBRARY LiteRT-LM's library for this computer, as infer_manifest.json pins it
//	UR_TEST_STATE_WINDOW  the window they are opened with, 4096 without it
//	UR_TEST_STATE_TEMPLATE a chat template of infer_engine_template for them, in place of their own

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// A list that the opening holds: who has which locker.
var testInferStateNames = []string{"Ambrose", "Birgit", "Corwin", "Delphine", "Edgar", "Fenna", "Gideon", "Hedda", "Isolde", "Jarvis", "Katrin", "Lorcan",
	"Mirabel", "Nestor", "Odile", "Percival", "Quentin", "Rosalind", "Silvan", "Thea", "Ulric", "Verity", "Wendel", "Xenia"}

// Whose question asks for sentences.
var testInferStateSentences = map[int]bool{1: true, 7: true, 13: true, 21: true}

func testInferStateLocker(i int) string {
	return strconv.Itoa(113 + (i*37)%89*7)
}

// model's file at path on an engine of its own.
func newTestInferStateEngine(t *testing.T, path string, library string, window int) *testInferRealOpenings {
	t.Helper()
	settings := DefaultInferSettings()
	host, err := newInferBundledHost(&InferBundledHostArgs{LibraryPath: library, MemoryByteCount: 1 << 36, Settings: settings}, newInferEngineLiteRt(), runtime.GOOS+"/"+runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	load := &inferHostLoadSettings{Backend: "cpu", MaxTokenCount: int64(window)}
	if name := os.Getenv("UR_TEST_STATE_TEMPLATE"); name != "" {
		template, err := inferEngineTemplates.ReadFile("infer_engine_template/" + name)
		if err != nil {
			t.Fatal(err)
		}
		load.Template = string(template)
	}
	encoded, err := json.Marshal(load)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := host.Load(path, string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	openings := host.helper.pools[uint64(handle)].instances[0].openings
	openings.memoryShort = func() bool { return false }
	return &testInferRealOpenings{host: host, handle: handle, openings: openings}
}

// The files, the library and the window that the environment names. The test is skipped where it names none.
func testInferStateFiles(t *testing.T) (string, string, int) {
	t.Helper()
	files, library := os.Getenv("UR_TEST_STATE_FILES"), os.Getenv("UR_TEST_STATE_LIBRARY")
	if files == "" || library == "" {
		t.Skip("no model was asked: UR_TEST_STATE_FILES and UR_TEST_STATE_LIBRARY name no files")
	}
	window := 4096
	if value := os.Getenv("UR_TEST_STATE_WINDOW"); value != "" {
		var err error
		if window, err = strconv.Atoi(value); err != nil {
			t.Fatal(err)
		}
	}
	return files, library, window
}

// Whether a model reads a prompt of about 8,000 tokens and answers from its beginning, and calls a tool that it is given.
// Its window has to be longer than that.
func TestLocalEngineRealFileReadsALongPromptAndCallsATool(t *testing.T) {
	files, library, window := testInferStateFiles(t)
	if window < 16*1024 {
		t.Skip("UR_TEST_STATE_WINDOW is shorter than 16384")
	}
	greedy := 0.0
	for _, file := range strings.Split(files, ",") {
		engine := newTestInferStateEngine(t, file, library, window)
		long := engine.params("garden", "heron", 7000, 24, "What is the club's word? Answer with the word alone.")
		long.Sampling = &InferSampling{Temperature: &greedy}
		answer := engine.askPlain(t, "a long prompt", long)
		if answer.usage.InputTokens < 7000 || !strings.Contains(strings.ToLower(answer.text), "heron") {
			t.Errorf("%s: after %d tokens it answers %q", filepath.Base(file), answer.usage.InputTokens, answer.text)
		}
		call := engine.params("garden", "heron", 20, 200, "Use the tool read on the file lantern.txt.")
		call.Tools[0].Schema = json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"The file's name."}},"required":["path"]}`)
		call.Sampling = &InferSampling{Temperature: &greedy}
		turn := engine.askPlain(t, "a tool", call)
		if len(turn.calls) != 1 || !strings.Contains(turn.calls[0].Arguments, "lantern.txt") {
			t.Errorf("%s: it called %d tools, and wrote %q", filepath.Base(file), len(turn.calls), turn.text)
		}
		engine.host.Unload(engine.handle)
	}
}

func TestLocalEngineRealFileAnswersFromAKeptOpening(t *testing.T) {
	files, library, window := testInferStateFiles(t)
	lines := []string{}
	for i, name := range testInferStateNames {
		lines = append(lines, fmt.Sprintf("%s has locker %s.", name, testInferStateLocker(i)))
	}
	// longer than what an engine needs to keep an opening
	system := "You answer questions about a made-up rowing club from this list alone.\n" + strings.Join(lines, "\n") + "\nNotes:" + testInferRealWords(700, 5)
	greedy := 0.0
	for _, file := range strings.Split(files, ",") {
		t.Run(filepath.Base(file), func(t *testing.T) {
			// the questions of testInferStateSentences ask for sentences, where a wrong state shows sooner than in a number
			ask := func(engine *testInferRealOpenings, i int, plain bool) string {
				t.Helper()
				engine.agents += 1
				question, length := fmt.Sprintf("Which locker does %s have? Answer with the number alone.", testInferStateNames[i]), 16
				if testInferStateSentences[i] {
					question, length = fmt.Sprintf("Tell a short story about %s, the locker and the river. Name the locker's number.", testInferStateNames[i]), 96
				}
				params := testInferOpeningParams(uint64(engine.handle), fmt.Sprint("agent-", engine.agents), "", question)
				params.Messages[0].Parts[0].Text = system
				params.MaxOutput, params.Sampling = length, &InferSampling{Temperature: &greedy}
				run := engine.ask
				if plain {
					run = engine.askPlain
				}
				return strings.TrimSpace(run(t, fmt.Sprintf("%s, plain %t", testInferStateNames[i], plain), params).text)
			}
			asked := []int{0, 9, 18, 11, 1, 7, 13, 21}
			right := map[string]int{}
			count := func(way string, i int, answer string, reference string) {
				if strings.Contains(answer, testInferStateLocker(i)) {
					right[way] += 1
				}
				if way != "own" && answer != reference {
					right[way+", as on an engine of its own"] -= 1
				}
			}
			// a load takes minutes on a busy computer, so the engine is a new one three times, and not for every question
			own := map[int]string{}
			engine := newTestInferStateEngine(t, file, library, window)
			for n, i := range asked {
				if n == 1 || n == 4 {
					engine.host.Unload(engine.handle)
					engine = newTestInferStateEngine(t, file, library, window)
				}
				own[i] = ask(engine, i, true)
				count("own", i, own[i], "")
			}
			engine.host.Unload(engine.handle)
			for _, way := range []struct {
				name  string
				plain bool
			}{{name: "plain, one engine", plain: true}, {name: "kept opening, one engine"}} {
				engine := newTestInferStateEngine(t, file, library, window)
				for _, i := range asked {
					answer := ask(engine, i, way.plain)
					count(way.name, i, answer, own[i])
					fmt.Printf("%s | %s | %s has %s | on its own %q | here %q\n", filepath.Base(file), way.name, testInferStateNames[i], testInferStateLocker(i), own[i], answer)
				}
				engine.host.Unload(engine.handle)
			}
			fmt.Printf("%s: of %d questions, right on engines of their own %d, in new conversations of one engine %d (%d other than on its own), from a kept opening %d (%d other)\n", filepath.Base(file), len(asked),
				right["own"], right["plain, one engine"], -right["plain, one engine, as on an engine of its own"], right["kept opening, one engine"], -right["kept opening, one engine, as on an engine of its own"])
			if right["kept opening, one engine, as on an engine of its own"] != 0 {
				t.Errorf("the model answers otherwise from a kept opening")
			}
		})
	}
}
