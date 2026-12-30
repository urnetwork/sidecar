//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package cli

// What stands in for ur-engine where the session scenarios try a model that the release's engine can't run yet:
// llama.cpp's server, which this program starts, asks and ends. It takes the engine's place beneath the Harness, so the
// prompt, the tools, the guards and ur_bash are the release's, and each model reads what the engine would be given
// (sidecar.NewInferEngineTurnsForTest). It shows how well a model does our work. How fast it is, how much memory it takes
// and whether it runs at all are ur-engine's own to show.
//
// It is a local model in a test alone: this file is a test, and what it needs of the sidecar package is in a
// sidecar_testhooks build only. The server listens on 127.0.0.1, this program asks nobody else, and on a Mac the server
// is confined to the loopback and to its folder.
//
//	UR_SESSION_STANDIN   the folder with the server and the models, which bench/session/standin.sh fills
//	UR_SESSION_NAME      the model's name in bench/session/standin.json
//	UR_SESSION_THINKING  1 for a model that thinks before it answers
//
// Every model stands in the place of the release's gemma-4-e4b, so that the Harness treats all of them alike.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	testSessionStandInFile     = "standin.json"
	testSessionThinkingVar     = "UR_SESSION_THINKING"
	testSessionStandInCatalog  = "local-gemma-4-e4b-off"
	testSessionStandInAddress  = "127.0.0.1"
	testSessionStandInInterval = 200 * time.Millisecond
	// How long the server may take to end.
	testSessionStandInStopTimeout = time.Minute
	// An answer's line holds a whole tool call at most.
	testSessionStandInLineByteCount = 16 * 1024 * 1024
)

func init() {
	newTestSessionStandIn = func(t *testing.T, folder string, name string, settings *testSessionSettings) testSessionNoted {
		return startTestSessionStandIn(t, folder, name, settings)
	}
	useTestSessionManifest = func(t *testing.T, data []byte) {
		manifest, err := sidecar.ParseInferManifest(data, sidecar.DefaultInferSettings())
		if err != nil {
			t.Fatal(err)
		}
		sidecar.UseInferReleaseManifestForTest(t, manifest)
	}
}

// A file that standin.sh fetched, under the folder.
type testSessionStandInFetched struct {
	Path      string `json:"path"`
	Url       string `json:"url"`
	Sha256    string `json:"sha256"`
	ByteCount int64  `json:"byte_count"`
	License   string `json:"license"`
}

// bench/session/standin.json.
type testSessionStandInList struct {
	Server struct {
		testSessionStandInFetched
		Version string `json:"version"`
		// the program in the folder, once the archive is unpacked
		Program string `json:"program"`
	} `json:"server"`
	Models []*testSessionStandInModel `json:"models"`
}

// A model, and how its maker says that it is asked.
type testSessionStandInModel struct {
	Name    string                     `json:"name"`
	Weights *testSessionStandInFetched `json:"weights"`
	// The chat template of the model's maker; nil where the maker's own weights file has it.
	Template *testSessionStandInFetched `json:"template,omitempty"`
	// What is broken in every text that the model is sent, as a manifest would name it.
	ControlTokens []string `json:"control_tokens"`
	// The server's own names for the sampling, without thinking and with it.
	Sampling         json.RawMessage `json:"sampling"`
	ThinkingSampling json.RawMessage `json:"thinking_sampling"`
}

// The server with one model, for all runs of a program.
type testSessionStandIn struct {
	*testSessionNotes
	model    *testSessionStandInModel
	thinking bool
	client   *http.Client
	url      string
}

// path under folder, whose bytes are what the list says.
func testSessionStandInCheck(t *testing.T, folder string, file *testSessionStandInFetched) string {
	t.Helper()
	path := filepath.Join(folder, file.Path)
	opened, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, opened); err != nil {
		t.Fatal(err)
	}
	if said := hex.EncodeToString(sum.Sum(nil)); said != file.Sha256 {
		t.Fatalf("%s is %s, and %s says %s", path, said, testSessionStandInFile, file.Sha256)
	}
	return path
}

// Starts the server with the model name, and waits until it has read it.
func startTestSessionStandIn(t *testing.T, folder string, name string, settings *testSessionSettings) *testSessionStandIn {
	t.Helper()
	folder, err := filepath.EvalSymlinks(folder)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "bench", "session", testSessionStandInFile))
	if err != nil {
		t.Fatal(err)
	}
	list := &testSessionStandInList{}
	if err := json.Unmarshal(data, list); err != nil {
		t.Fatal(err)
	}
	model := (*testSessionStandInModel)(nil)
	for _, listed := range list.Models {
		if listed.Name == name {
			model = listed
		}
	}
	if model == nil {
		t.Fatalf("%s has no model %s", testSessionStandInFile, name)
	}
	testSessionStandInCheck(t, folder, &list.Server.testSessionStandInFetched)
	program := filepath.Join(folder, list.Server.Program)
	weights := testSessionStandInCheck(t, folder, model.Weights)
	catalog, err := sidecar.InferReleaseManifest(sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	place := catalog.Model(strings.TrimSuffix(strings.TrimPrefix(testSessionStandInCatalog, "local-"), "-off"))
	if place == nil {
		t.Fatalf("the release has no %s", testSessionStandInCatalog)
	}

	self := &testSessionStandIn{model: model, thinking: os.Getenv(testSessionThinkingVar) == "1"}
	sampling, thinking := model.Sampling, "off"
	if self.thinking {
		sampling, thinking = model.ThinkingSampling, "on"
	}
	compact := &bytes.Buffer{}
	if err := json.Compact(compact, sampling); err != nil {
		t.Fatal(err)
	}
	self.testSessionNotes = &testSessionNotes{tokenCount: settings.TokenCount, spent: make(chan struct{}), name: testSessionStandInCatalog,
		modelSha256: model.Weights.Sha256, engineSha256: list.Server.Sha256, helper: program,
		standIn: fmt.Sprintf("llama.cpp %s in the engine's place, thinking %s, sampling %s", list.Server.Version, thinking, compact)}

	// a port that is free now: another program may take it first, and then the server ends at once
	listener, err := net.Listen("tcp", net.JoinHostPort(testSessionStandInAddress, "0"))
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	address := net.JoinHostPort(testSessionStandInAddress, port)
	self.url = "http://" + address
	self.client = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network string, asked string) (net.Conn, error) {
		if asked != address {
			return nil, fmt.Errorf("a run asks its own server alone, and was to ask %s", asked)
		}
		return (&net.Dialer{}).DialContext(ctx, network, asked)
	}}}

	log, err := os.Create(filepath.Join(t.TempDir(), "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{program, "--model", weights, "--host", testSessionStandInAddress, "--port", port,
		"--ctx-size", strconv.FormatInt(place.ContextWindow, 10), "--parallel", "1", "--gpu-layers", "99", "--threads", "3",
		// one conversation at a time, held in its slot alone
		"--cache-ram", "0", "--offline", "--no-ui"}
	if model.Template != nil {
		args = append(args, "--chat-template-file", testSessionStandInCheck(t, folder, model.Template))
	}
	if runtime.GOOS == "darwin" {
		args = append([]string{"/usr/bin/sandbox-exec", "-p", testSessionStandInConfinement(folder)}, args...)
	}
	server := exec.Command(args[0], args[1:]...)
	server.Stdout, server.Stderr, server.Dir = log, log, folder
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- server.Wait() }()
	t.Cleanup(func() {
		server.Process.Signal(os.Interrupt)
		select {
		case <-ended:
		case <-time.After(testSessionStandInStopTimeout):
			server.Process.Kill()
			<-ended
		}
		log.Close()
	})
	fmt.Printf("%s on %s of llama.cpp %s, process %d\n", name, self.url, list.Server.Version, server.Process.Pid)

	said := func() string {
		data, _ := os.ReadFile(log.Name())
		return string(data[max(0, len(data)-4000):])
	}
	loading := time.After(settings.LoadTimeout)
	for {
		answer, err := self.client.Get(self.url + "/health")
		if err == nil {
			answer.Body.Close()
			if answer.StatusCode == http.StatusOK {
				return self
			}
		}
		select {
		case err := <-ended:
			ended <- err
			t.Fatalf("the server ended: %v\n%s", err, said())
		case <-loading:
			t.Fatalf("the server doesn't answer\n%s", said())
		case <-time.After(testSessionStandInInterval):
		}
	}
}

// What the server may do on a Mac: everything but the network beyond the loopback, writing among the person's files, and
// reading any of them outside its folder.
func testSessionStandInConfinement(folder string) string {
	return fmt.Sprintf(`(version 1)
(allow default)
(deny network*)
(allow network-bind (local ip "localhost:*"))
(allow network-inbound (local ip "localhost:*"))
(deny file-write* (subpath "/Users"))
(deny file-read-data (subpath "/Users"))
(allow file-read-data (subpath %q))
`, folder)
}

// See sidecar.InferLocalEngine: a computer that every model of the release runs on.
func (self *testSessionStandIn) Capabilities(ctx context.Context) (*sidecar.InferDeviceCapabilities, error) {
	return (&testSessionScript{}).Capabilities(ctx)
}

// See sidecar.InferLocalEngine.
func (self *testSessionStandIn) Generate(ctx context.Context, call *sidecar.InferCall, emit sidecar.InferEmit) error {
	return self.note(call, emit, func(noted *testSessionCall, emit sidecar.InferEmit) error {
		return self.generate(ctx, call, noted, emit)
	})
}

// A turn as the engine is given it.
type testSessionStandInTurn struct {
	Role    string `json:"role"`
	Content []struct {
		Type     string  `json:"type"`
		Text     string  `json:"text"`
		Name     string  `json:"name"`
		Response *string `json:"response"`
	} `json:"content"`
	ToolCalls []struct {
		Id       string `json:"id"`
		Function struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

// The engine's turns as the server's messages: the same words, one message for each tool's result.
func testSessionStandInMessages(system string, encoded json.RawMessage) ([]map[string]any, error) {
	turns := []*testSessionStandInTurn{}
	if err := json.Unmarshal(encoded, &turns); err != nil {
		return nil, err
	}
	messages := []map[string]any{}
	if system != "" {
		messages = append(messages, map[string]any{"role": "system", "content": system})
	}
	called := (*testSessionStandInTurn)(nil)
	for _, turn := range turns {
		if turn.Role == string(sidecar.InferRoleTool) {
			// a result names its tool alone, and the results come in the calls' order
			if called == nil || len(called.ToolCalls) != len(turn.Content) {
				return nil, errors.New("the results aren't those of the calls before them")
			}
			for i, part := range turn.Content {
				if part.Response == nil || part.Name != called.ToolCalls[i].Function.Name {
					return nil, fmt.Errorf("a result of %s after a call of %s", part.Name, called.ToolCalls[i].Function.Name)
				}
				messages = append(messages, map[string]any{"role": "tool", "tool_call_id": called.ToolCalls[i].Id, "name": part.Name, "content": *part.Response})
			}
			continue
		}
		text := strings.Builder{}
		for _, part := range turn.Content {
			if part.Type != "text" {
				return nil, fmt.Errorf("a part of kind %q", part.Type)
			}
			text.WriteString(part.Text)
		}
		message := map[string]any{"role": turn.Role, "content": text.String()}
		if turn.Role == string(sidecar.InferRoleAssistant) {
			called = turn
			calls := []map[string]any{}
			for _, call := range turn.ToolCalls {
				calls = append(calls, map[string]any{"id": call.Id, "type": "function", "function": map[string]any{"name": call.Function.Name, "arguments": string(call.Function.Arguments)}})
			}
			if len(calls) != 0 {
				message["tool_calls"] = calls
			}
		}
		messages = append(messages, message)
	}
	return messages, nil
}

// The server's request for call.
func (self *testSessionStandIn) body(call *sidecar.InferCall) (map[string]any, error) {
	request := call.Request
	if request.Schema != nil {
		return nil, errors.New("nothing here answers by a schema")
	}
	taken, err := sidecar.NewInferEngineTurnsForTest(request, self.model.ControlTokens)
	if err != nil {
		return nil, err
	}
	messages, err := testSessionStandInMessages(taken.System, taken.Turns)
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	sampling := self.model.Sampling
	if self.thinking {
		sampling = self.model.ThinkingSampling
	}
	if err := json.Unmarshal(sampling, &body); err != nil {
		return nil, err
	}
	body["messages"] = messages
	body["stream"], body["stream_options"] = true, map[string]any{"include_usage": true}
	body["chat_template_kwargs"] = map[string]any{"enable_thinking": self.thinking}
	if 0 < len(taken.Tools) {
		// the engine lets a model make several calls in one answer
		body["tools"], body["parallel_tool_calls"] = taken.Tools, true
		if request.ToolChoice != "" {
			body["tool_choice"] = request.ToolChoice
		}
	}
	if 0 < request.MaxOutput {
		body["max_tokens"] = request.MaxOutput
	}
	if given := request.Sampling; given != nil {
		if given.Temperature != nil {
			body["temperature"] = *given.Temperature
		}
		if given.TopP != nil {
			body["top_p"] = *given.TopP
		}
	}
	return body, nil
}

// One line of the server's stream.
type testSessionStandInChunk struct {
	Choices []struct {
		Delta struct {
			Content   string `json:"content"`
			Reasoning string `json:"reasoning_content"`
			ToolCalls []struct {
				Index    int    `json:"index"`
				Id       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     uint64 `json:"prompt_tokens"`
		CompletionTokens uint64 `json:"completion_tokens"`
		Details          struct {
			CachedTokens uint64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
	Timings json.RawMessage           `json:"timings"`
	Error   *testSessionStandInFailed `json:"error"`
}

type testSessionStandInFailed struct {
	Message string `json:"message"`
	Type    string `json:"type"`
}

// The server's failure as the engine would say it.
func (self *testSessionStandInFailed) inferError() error {
	if self.Type == "exceed_context_size_error" {
		return &sidecar.InferError{Code: sidecar.InferErrorContextLength, Message: "the conversation is past the model's window"}
	}
	return &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: self.Message}
}

// Asks the server, and gives its answer's events to emit as the engine does: text as it comes, each tool call whole.
func (self *testSessionStandIn) generate(ctx context.Context, call *sidecar.InferCall, noted *testSessionCall, emit sidecar.InferEmit) error {
	body, err := self.body(call)
	if err != nil {
		return &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: err.Error()}
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.url+"/v1/chat/completions", bytes.NewReader(data))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	begin := time.Now()
	answer, err := self.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: err.Error()}
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		said, _ := io.ReadAll(answer.Body)
		failed := &struct {
			Error testSessionStandInFailed `json:"error"`
		}{}
		if json.Unmarshal(said, failed) != nil || failed.Error.Message == "" {
			failed.Error.Message = fmt.Sprintf("%s: %s", answer.Status, said)
		}
		return failed.Error.inferError()
	}
	emit(&sidecar.InferEvent{Kind: sidecar.InferEventStart})
	calls := []*sidecar.InferToolCall{}
	usage := (*sidecar.InferUsage)(nil)
	ended := false
	lines := bufio.NewScanner(answer.Body)
	lines.Buffer(nil, testSessionStandInLineByteCount)
	for lines.Scan() {
		line, ok := strings.CutPrefix(lines.Text(), "data: ")
		if !ok {
			continue
		}
		if line == "[DONE]" {
			ended = true
			break
		}
		chunk := &testSessionStandInChunk{}
		if err := json.Unmarshal([]byte(line), chunk); err != nil {
			return &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: "the server's answer does not read"}
		}
		if chunk.Error != nil {
			return chunk.Error.inferError()
		}
		if chunk.Timings != nil {
			noted.timings = chunk.Timings
		}
		if chunk.Usage != nil {
			usage = &sidecar.InferUsage{InputTokens: chunk.Usage.PromptTokens, OutputTokens: chunk.Usage.CompletionTokens, CachedTokens: chunk.Usage.Details.CachedTokens}
		}
		for _, choice := range chunk.Choices {
			delta := &choice.Delta
			if noted.first == 0 && (delta.Content != "" || delta.Reasoning != "" || len(delta.ToolCalls) != 0) {
				noted.first = time.Since(begin)
			}
			if delta.Reasoning != "" {
				emit(&sidecar.InferEvent{Kind: sidecar.InferEventReasoning, Text: delta.Reasoning})
			}
			if delta.Content != "" {
				emit(&sidecar.InferEvent{Kind: sidecar.InferEventText, Text: delta.Content})
			}
			for _, part := range delta.ToolCalls {
				for len(calls) <= part.Index {
					calls = append(calls, &sidecar.InferToolCall{Id: "call-" + sidecar.NewId().String()})
				}
				calls[part.Index].Name += part.Function.Name
				calls[part.Index].Arguments += part.Function.Arguments
			}
		}
	}
	if err := lines.Err(); err != nil || !ended {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: fmt.Sprintf("the server's answer broke off: %v", err)}
	}
	for _, made := range calls {
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallStart, ToolCall: &sidecar.InferToolCall{Id: made.Id, Name: made.Name}})
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallArgs, ToolCall: &sidecar.InferToolCall{Id: made.Id, Arguments: made.Arguments}})
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallEnd, ToolCall: made})
	}
	if usage != nil {
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: usage})
	}
	return nil
}

// The prompt that the server makes of call by the model's template.
func (self *testSessionStandIn) rendered(ctx context.Context, call *sidecar.InferCall) (string, error) {
	body, err := self.body(call)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.url+"/apply-template", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	answer, err := self.client.Do(request)
	if err != nil {
		return "", err
	}
	defer answer.Body.Close()
	said := &struct {
		Prompt string `json:"prompt"`
	}{}
	if err := json.NewDecoder(answer.Body).Decode(said); err != nil {
		return "", err
	}
	if said.Prompt == "" {
		return "", fmt.Errorf("no prompt: %s", answer.Status)
	}
	return said.Prompt, nil
}

// The model's calls arrive as calls and it reads their results: a word that only a result says is in its answer. The prompts
// are printed, as the model's own template writes them. Whether it looks at the right notes is the model's to do well or
// not, and nothing that this asks.
func TestSessionStandInUsesTools(t *testing.T) {
	folder, name := os.Getenv(testSessionStandInVariable), os.Getenv(testSessionNameVariable)
	if folder == "" || name == "" {
		t.Skipf("no model was asked: %s and %s name no folder and no model", testSessionStandInVariable, testSessionNameVariable)
	}
	model := startTestSessionStandIn(t, folder, name, defaultTestSessionSettings())
	message := func(role sidecar.InferRole, text string) *sidecar.InferMessage {
		return &sidecar.InferMessage{Role: role, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: text}}}
	}
	request := &sidecar.InferRequest{
		Model: testSessionStandInCatalog, MaxOutput: 2048,
		Messages: []*sidecar.InferMessage{message(sidecar.InferRoleSystem, "You look things up with the tools you have."),
			message(sidecar.InferRoleUser, "Read my note named harbor with read_note, and tell me the word that it holds.")},
		Tools: []*sidecar.InferTool{{Name: "read_note", Description: "Reads one of the person's notes.",
			Schema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"The note's name."}},"required":["name"]}`)}},
	}
	words := map[string]string{"harbor": "quennel"}
	ask := func() (string, []*sidecar.InferToolCall) {
		t.Helper()
		call := &sidecar.InferCall{Request: request}
		prompt, err := model.rendered(t.Context(), call)
		if err != nil {
			t.Fatal(err)
		}
		text, calls := "", []*sidecar.InferToolCall{}
		if err := model.Generate(t.Context(), call, func(event *sidecar.InferEvent) {
			switch event.Kind {
			case sidecar.InferEventText:
				text += event.Text
			case sidecar.InferEventToolCallEnd:
				calls = append(calls, event.ToolCall)
			}
		}); err != nil {
			t.Fatal(err)
		}
		made := model.taken()
		fmt.Printf("---- %s reads\n%s\n---- and answers %q, calls %d, times %s\n", name, prompt, text, len(calls), made[0].timings)
		return text, calls
	}
	read := []string{}
	for range 4 {
		text, calls := ask()
		if len(calls) == 0 {
			if len(read) == 0 {
				t.Errorf("no word was read before %q", text)
			}
			for _, word := range read {
				if !strings.Contains(strings.ToLower(text), word) {
					t.Errorf("a result said %s, and the answer is %q", word, text)
				}
			}
			return
		}
		answered := &sidecar.InferMessage{Role: sidecar.InferRoleAssistant, ToolCalls: calls}
		if text != "" {
			answered.Parts = []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: text}}
		}
		request.Messages = append(request.Messages, answered)
		for _, call := range calls {
			arguments := struct {
				Name string `json:"name"`
			}{}
			if err := json.Unmarshal([]byte(call.Arguments), &arguments); err != nil || call.Name != "read_note" {
				t.Fatalf("the call is %s %s", call.Name, call.Arguments)
			}
			said := "There is no note of that name. There is one named harbor."
			if word := words[arguments.Name]; word != "" {
				said = "The word is " + word + "."
				read = append(read, word)
			}
			result := message(sidecar.InferRoleTool, said)
			result.ToolCallId = call.Id
			request.Messages = append(request.Messages, result)
		}
	}
	t.Error("it calls and calls")
}
