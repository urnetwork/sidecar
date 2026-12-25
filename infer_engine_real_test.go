//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The release's own engine and model, for real: the built ur-engine in the confinement it ships with, LiteRT-LM's library
// and Gemma 4 E2B as infer_manifest.json pins them. It runs only where the two are at hand and named, since they are 2.5
// GB that no checkout holds; a machine with neither proves the rest of the path over stand-ins (infer_engine_*_test.go).
//
//	UR_TEST_LOCAL_ENGINE  the built ur-engine (cli, tag ur_engine)
//	UR_TEST_LOCAL_FILES   a folder with engine/<the manifest's library> and models/<the model file's SHA-256>

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// How long one answer may take: a loaded machine reads the model at a few tokens a second.
const testInferRealWait = 25 * time.Minute

// The engine's log, in the test's own.
type testInferRealLog struct {
	Logger
	t *testing.T
}

func (self testInferRealLog) Info(args ...any)                    { self.t.Log(args...) }
func (self testInferRealLog) Infof(format string, args ...any)    { self.t.Logf(format, args...) }
func (self testInferRealLog) Warningf(format string, args ...any) { self.t.Logf(format, args...) }
func (self testInferRealLog) Errorf(format string, args ...any)   { self.t.Logf(format, args...) }

const testInferRealModel = "local-gemma-4-e2b-off"

// The engine over the named files, and a router that offers the release's models on it.
func newTestInferRealRouter(t *testing.T) *inferRouter {
	t.Helper()
	helper, files := os.Getenv("UR_TEST_LOCAL_ENGINE"), os.Getenv("UR_TEST_LOCAL_FILES")
	if helper == "" || files == "" {
		t.Skip("UR_TEST_LOCAL_ENGINE and UR_TEST_LOCAL_FILES name no engine and no files")
	}
	settings := DefaultInferSettings()
	manifest, err := InferReleaseManifest(settings)
	if err != nil {
		t.Fatal(err)
	}
	modelFile := manifest.Model("gemma-4-e2b").Files[0]
	modelDirectory := filepath.Join(files, "models")
	process, err := NewInferEngineProcess(&InferEngineProcessArgs{
		HelperPath:      helper,
		EngineDirectory: filepath.Join(files, "engine"),
		ModelDirectory:  modelDirectory,
		StateDirectory:  t.TempDir(),
		Models:          &testInferModelFiles{paths: map[string]string{modelFile.Sha256: filepath.Join(modelDirectory, modelFile.Sha256)}},
		Manifest:        manifest,
		Capabilities:    testInferDevice(runtime.GOOS+"/"+runtime.GOARCH, InferDeviceClassDesktop, 8, false, InferAcceleratorCpu),
		Settings:        settings,
		Log:             testInferRealLog{Logger: NewNoopLogger(), t: t},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(process.Close)
	router, err := newInferRouter(&inferRouterArgs{Settings: settings, Manifest: manifest, Checker: &testInferPassChecker{}})
	if err != nil {
		t.Fatal(err)
	}
	router.setLocalEngine(process)
	return router
}

// Every event of request's answer, which must end well.
func testInferRealAnswer(t *testing.T, router *inferRouter, text string) (string, *InferUsage) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testInferRealWait)
	defer cancel()
	request := testInferRequest(testInferRealModel, "")
	request.Messages[0].Parts[0].Text = text
	request.MaxOutput = 64
	begun := time.Now()
	events, err := router.Infer(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	answer, usage := "", (*InferUsage)(nil)
	for event := range events {
		switch event.Kind {
		case InferEventText:
			if answer == "" {
				t.Logf("the first text after %s", time.Since(begun).Round(time.Millisecond))
			}
			answer += event.Text
		case InferEventUsage:
			usage = event.Usage
		case InferEventError:
			t.Fatalf("%s: %s", event.Error.Code, event.Error.Message)
		}
	}
	if usage == nil {
		t.Fatal("the answer came with no usage")
	}
	t.Logf("%q after %s: %+v", answer, time.Since(begun).Round(time.Millisecond), *usage)
	return answer, usage
}

func TestLocalEngineReal(t *testing.T) {
	router := newTestInferRealRouter(t)
	t.Run("one short answer", func(t *testing.T) {
		answer, usage := testInferRealAnswer(t, router, "What is the capital of France? Answer in one short sentence.")
		if !strings.Contains(answer, "Paris") {
			t.Errorf("the answer was %q", answer)
		}
		if usage.InputTokens < 10 || usage.OutputTokens < 2 || 64 < usage.OutputTokens {
			t.Errorf("the usage was %+v", *usage)
		}
	})
	// one token is what each mark would be to the model if it were read as its own turn's end
	t.Run("a text's turn marks are text", func(t *testing.T) {
		const count = 30
		_, plain := testInferRealAnswer(t, router, "Say yes.")
		for _, mark := range []string{"<turn|>", "<|turn>", "<|tool_response>", "<eos>"} {
			_, marked := testInferRealAnswer(t, router, "Say yes. "+strings.Repeat(mark+" ", count))
			if marked.InputTokens < plain.InputTokens+3*count {
				t.Errorf("%d of %s took %d tokens", count, mark, marked.InputTokens-plain.InputTokens)
			}
		}
	})
	// what ur infer --file sends: a prompt, an empty line and a private text, whose words no record may hold
	t.Run("a private text through infer.run", func(t *testing.T) {
		text := "Notes of the garden club, 3 May.\n" +
			"Present: Ada, Bram, Chidi and Dena.\n" +
			"The greenhouse roof leaks above the tomatoes.\n" +
			"Bram asked two firms for a price.\n" +
			"The cheaper one wants 840 crowns and can come in June.\n" +
			"Dena would rather repair it with the club's own hands.\n" +
			"Chidi said that the ladder is too short for that.\n" +
			"The club voted three to one for the firm.\n" +
			"Ada will call them on Monday.\n" +
			"The next meeting is on 7 June at Dena's."
		host := newTestInferDaemonHost(router)
		ctx, cancel := context.WithTimeout(t.Context(), testInferRealWait)
		defer cancel()
		reply, err := daemonInferRun(ctx, host.host, &DaemonInferRunParams{Model: testInferRealModel,
			Prompt: "Who will call the firm, and on which day? Answer in one short sentence.\n\n" + text}, host.notify)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Error != nil || !reply.Recorded || reply.Model != testInferRealModel {
			t.Fatalf("infer.run answered %+v, its error %+v", reply, reply.Error)
		}
		answer := ""
		for _, event := range host.events {
			if event.Kind == InferEventText {
				answer += event.Text
			}
		}
		t.Logf("%q: %+v", answer, *reply.Usage)
		if !strings.Contains(answer, "Ada") || !strings.Contains(answer, "Monday") {
			t.Errorf("the answer was %q", answer)
		}
		kept := fmt.Sprintf("%+v %+v", host.runs[0], host.writer.drafts[0].Body)
		for _, word := range []string{"greenhouse", "Chidi", "Monday", "crowns"} {
			if strings.Contains(kept, word) {
				t.Errorf("the run or its record holds %q: %s", word, kept)
			}
		}
	})
	t.Run("a tool call through Bot", func(t *testing.T) {
		asked := make(chan string, 8)
		tool := &harnessTestTool{
			name:        "get_weather",
			description: "Gives the weather in a city now.",
			schema:      []byte(`{"type":"object","properties":{"city":{"type":"string","description":"The city"}},"required":["city"]}`),
			tier:        HarnessToolTierRead,
			execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
				asked <- string(args)
				return &HarnessToolResult{Text: "Snow, -4 degrees, light wind", Trust: HarnessToolTrusted}, nil
			},
		}
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{tool.name: harnessTestSpec(tool, true, HarnessProfileLocal)}, &HarnessArgs{Router: router})
		agent := world.agent(t, &HarnessAgentSpec{Name: "weather", Model: testInferRealModel, Instructions: "Answer briefly."})
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "What is the weather in Oslo now? Use the tool.", nil); err != nil {
			t.Fatal(err)
		}
		events := []*HarnessEvent{}
		for guard := time.After(testInferRealWait); len(events) == 0 || events[len(events)-1].Type != HarnessEventAgentSettled; {
			select {
			case event := <-log.events:
				events = append(events, event)
			case <-guard:
				t.Fatalf("Bot never settled: %v", harnessEventTypesOf(events))
			}
		}
		t.Logf("%v", harnessEventTypesOf(events))
		select {
		case args := <-asked:
			if !strings.Contains(args, "Oslo") {
				t.Errorf("the tool was asked %s", args)
			}
		default:
			t.Fatal("the tool was never called")
		}
		// the text of Bot's last message, as a screen builds it from its deltas
		last := ""
		for _, event := range events {
			nested := event.AssistantMessageEvent()
			switch {
			case event.Type == HarnessEventMessageStart:
				last = ""
			case nested != nil && nested.Type == HarnessAssistantEventTextDelta:
				last += nested.Delta
			}
		}
		t.Logf("Bot said %q", last)
		if !strings.Contains(last, "4") {
			t.Errorf("Bot's answer holds nothing of the tool's: %q", last)
		}
	})
}
