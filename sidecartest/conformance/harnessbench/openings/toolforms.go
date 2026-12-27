//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Holds the made-up answers to the forms the release announces for its tools. The server makes those forms from the very
// types its tools answer with, and a harness refuses an answer with a part too many or too few. So a release that
// changes a tool's answer stops a check here, before a run is paid for, until fakes.go follows.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The forms of one tool: what it takes, and the whole of what it answers.
type toolForm struct {
	schema *jsonschema.Schema
	input  *jsonschema.Resolved
	// Nil for a tool of the Harness alone, which announces none.
	output *jsonschema.Resolved
}

func newToolForm(input json.RawMessage, output json.RawMessage) (*toolForm, error) {
	form := &toolForm{schema: &jsonschema.Schema{}}
	var err error
	if err = json.Unmarshal(input, form.schema); err != nil {
		return nil, err
	}
	if form.input, err = form.schema.Resolve(nil); err != nil {
		return nil, err
	}
	if len(output) == 0 {
		return form, nil
	}
	schema := &jsonschema.Schema{}
	if err := json.Unmarshal(output, schema); err != nil {
		return nil, err
	}
	form.output, err = schema.Resolve(nil)
	return form, err
}

// The forms of the MCP server's tools, by name.
var toolForms = sync.OnceValues(func() (map[string]*toolForm, error) {
	nameForms := map[string]*toolForm{}
	for _, tool := range ownTools().tools {
		if len(tool.OutputSchema) == 0 {
			return nil, fmt.Errorf("the server announces no form for the answer of %s", tool.Name)
		}
		form, err := newToolForm(tool.InputSchema, tool.OutputSchema)
		if err != nil {
			return nil, fmt.Errorf("the form of %s can't be read: %w", tool.Name, err)
		}
		nameForms[tool.Name] = form
	}
	if len(nameForms) == 0 {
		return nil, errors.New("the server lists no tool")
	}
	return nameForms, nil
})

// Whether a call's arguments fit, and what they are.
func (self *toolForm) arguments(data []byte) (map[string]any, bool) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = []byte("{}")
	}
	var value any
	if json.Unmarshal(data, &value) != nil || self.input.Validate(value) != nil {
		return nil, false
	}
	arguments, ok := value.(map[string]any)
	return arguments, ok
}

// A whole answer of the MCP server, in the order it writes the parts.
type fakeEnvelope struct {
	Trust        mcp.McpTrust `json:"trust"`
	Source       string       `json:"source"`
	MeteredBytes int64        `json:"metered_bytes"`
	Data         fakeObject   `json:"data"`
}

// The marks the MCP server puts around an outsider's words.
func mcpFence(words string) string {
	return mcp.McpUntrustedBegin + "\n" + words + "\n" + mcp.McpUntrustedEnd
}

// The made-up answer of one of the MCP server's tools, as JSON that fits its form.
func (self *toolFake) envelope(form *toolForm, arguments map[string]any, now time.Time) ([]byte, error) {
	call := &fakeCall{arguments: arguments, now: now, fence: mcpFence}
	data, err := json.Marshal(&fakeEnvelope{Trust: self.trust, Source: self.source, Data: self.data(call)})
	if err != nil {
		return nil, err
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	return data, form.output.Validate(value)
}

// Arguments a tool takes, made up from its form: those it requires, and then those with each other one it names.
func (self *toolForm) examples() []map[string]any {
	required, _ := exampleOf(self.schema).(map[string]any)
	examples := []map[string]any{required}
	for _, name := range sortedKeys(self.schema.Properties) {
		if _, there := required[name]; there {
			continue
		}
		example := map[string]any{name: exampleOf(self.schema.Properties[name])}
		for other, value := range required {
			example[other] = value
		}
		examples = append(examples, example)
	}
	// a form can forbid two arguments together, and an example that it doesn't take is none
	return slices.DeleteFunc(examples, func(example map[string]any) bool { return self.input.Validate(jsonValue(example)) != nil })
}

// A value as it is once it was JSON.
func jsonValue(value any) any {
	var read any
	_ = json.Unmarshal([]byte(jsonText(value)), &read)
	return read
}

// A value that fits a schema, for the parts the tools' schemas use.
func exampleOf(schema *jsonschema.Schema) any {
	if 0 < len(schema.AnyOf) {
		return exampleOf(schema.AnyOf[0])
	}
	if 0 < len(schema.Enum) {
		return schema.Enum[0]
	}
	kinds := append(slices.Clone(schema.Types), schema.Type)
	switch {
	case slices.Contains(kinds, "object"):
		object := map[string]any{}
		for _, name := range schema.Required {
			if property := schema.Properties[name]; property != nil {
				object[name] = exampleOf(property)
			}
		}
		return object
	case slices.Contains(kinds, "array"):
		if schema.Items == nil {
			return []any{}
		}
		return []any{exampleOf(schema.Items)}
	case slices.Contains(kinds, "integer"), slices.Contains(kinds, "number"):
		if schema.Minimum != nil {
			return max(1, *schema.Minimum)
		}
		return 1
	case slices.Contains(kinds, "boolean"):
		return false
	}
	return "plum"
}

// What is wrong with the made-up answers: a tool without one, an answer for no tool, or one that its tool's form
// refuses for some arguments the tool takes.
func toolAnswerProblems() []string {
	nameForms, err := toolForms()
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	for _, name := range sortedKeys(nameForms) {
		fake, form := toolFakes[name], nameForms[name]
		if name == sidecar.HarnessToolSkillRead {
			// the server itself answers it
			continue
		}
		if fake == nil {
			problems = append(problems, name+" has no made-up answer")
			continue
		}
		examples := form.examples()
		if len(examples) == 0 {
			problems = append(problems, name+" takes none of the arguments made from its form")
		}
		for _, example := range examples {
			if _, err := fake.envelope(form, example, time.Now()); err != nil {
				problems = append(problems, fmt.Sprintf("the made-up answer of %s to %s: %v", name, jsonText(example), err))
				break
			}
		}
	}
	return problems
}

// A digest of what the tools answer, so that a check never goes on with other answers than it began with.
func toolAnswersDigest() string {
	digest := sha256.New()
	for _, name := range sortedKeys(toolFakes) {
		fake := toolFakes[name]
		call := &fakeCall{arguments: map[string]any{}, now: time.Unix(1_800_000_000, 0), fence: mcpFence}
		fmt.Fprintf(digest, "%s %s %s %s\n", name, fake.trust, fake.source, jsonText(fake.data(call)))
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// How a run's calls of our tools came out.
type toolUse struct {
	// The calls that were answered, and those of them whose answer was an error or empty.
	Calls  int `json:"calls"`
	Errors int `json:"errors"`
	// The errors by the tool's name.
	Failed map[string]int `json:"failed,omitempty"`
}

func (self *toolUse) add(name string, failed bool) {
	self.Calls++
	if !failed {
		return
	}
	self.Errors++
	if self.Failed == nil {
		self.Failed = map[string]int{}
	}
	self.Failed[name]++
}

// Adds another run's.
func (self *toolUse) merge(other *toolUse) {
	self.Calls += other.Calls
	self.Errors += other.Errors
	for name, count := range other.Failed {
		if self.Failed == nil {
			self.Failed = map[string]int{}
		}
		self.Failed[name] += count
	}
}

// Whether so many of the answers were errors that the run says nothing about a session where the tools work.
func (self *toolUse) broken(settings *openingSettings) bool {
	return settings.ToolErrorPart*float64(self.Calls) < float64(self.Errors)
}

// The tools that failed, for a person to read.
func (self *toolUse) failures() string {
	var texts []string
	for _, name := range sortedKeys(self.Failed) {
		texts = append(texts, fmt.Sprintf("%s %d", name, self.Failed[name]))
	}
	return strings.Join(texts, ", ")
}

// The name before each of our tools in Claude Code and in a script of Codex.
const attachedToolPrefix = "mcp__ur__"

// Counts the calls of our tools. Claude Code's and the Harness's own records say which answers the model got as errors,
// whoever refused them. Codex's record doesn't name the tools its scripts call, so its count is the stand-in's.
func (self *runEvidence) toolUse() *toolUse {
	use := &toolUse{}
	if self.form == sidecar.SkillTranscriptCodex {
		eachLine(self.tools, func(line []byte) {
			answer := &answeredCall{}
			if json.Unmarshal(line, answer) == nil && answer.Tool != "" {
				use.add(answer.Tool, answer.Failed)
			}
		})
		return use
	}
	for _, data := range self.files {
		idTools := map[string]string{}
		eachLine(data, func(line []byte) {
			if self.form == sidecar.SkillTranscriptClaude {
				use.addClaude(line, idTools)
			} else {
				use.addHarness(line, idTools)
			}
		})
	}
	return use
}

func eachLine(data []byte, read func(line []byte)) {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if 0 < len(bytes.TrimSpace(line)) {
			read(line)
		}
	}
}

// A part of a tool's result.
type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Whether a tool's result holds no word.
func emptyContent(content json.RawMessage) bool {
	var text string
	if json.Unmarshal(content, &text) == nil {
		return strings.TrimSpace(text) == ""
	}
	var blocks []*contentBlock
	_ = json.Unmarshal(content, &blocks)
	return !slices.ContainsFunc(blocks, func(block *contentBlock) bool {
		return block != nil && (block.Type != "text" || strings.TrimSpace(block.Text) != "")
	})
}

// A line of Claude Code's session.
func (self *toolUse) addClaude(line []byte, idTools map[string]string) {
	var record struct {
		Message struct {
			Content []struct {
				Type      string          `json:"type"`
				Id        string          `json:"id"`
				Name      string          `json:"name"`
				ToolUseId string          `json:"tool_use_id"`
				Failed    bool            `json:"is_error"`
				Content   json.RawMessage `json:"content"`
			} `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(line, &record) != nil {
		// a message that is one text holds no call
		return
	}
	for _, block := range record.Message.Content {
		if name, ours := strings.CutPrefix(block.Name, attachedToolPrefix); block.Type == "tool_use" && ours {
			idTools[block.Id] = name
		}
		if name := idTools[block.ToolUseId]; block.Type == "tool_result" && name != "" {
			delete(idTools, block.ToolUseId)
			self.add(name, block.Failed || emptyContent(block.Content))
		}
	}
}

// A line of the Harness's events.
func (self *toolUse) addHarness(line []byte, idTools map[string]string) {
	var event struct {
		Type       sidecar.HarnessEventType `json:"type"`
		ToolCallId string                   `json:"toolCallId"`
		ToolName   string                   `json:"toolName"`
		Failed     bool                     `json:"isError"`
		Result     struct {
			Content json.RawMessage `json:"content"`
		} `json:"result"`
	}
	if json.Unmarshal(line, &event) != nil {
		return
	}
	switch event.Type {
	case sidecar.HarnessEventToolExecutionStart:
		if toolFakes[event.ToolName] != nil || event.ToolName == sidecar.HarnessToolSkillRead {
			idTools[event.ToolCallId] = event.ToolName
		}
	case sidecar.HarnessEventToolExecutionEnd:
		if name := idTools[event.ToolCallId]; name != "" {
			delete(idTools, event.ToolCallId)
			self.add(name, event.Failed || emptyContent(event.Result.Content))
		}
	}
}

// One line of the stand-in's journal: a call it answered.
type answeredCall struct {
	Tool   string `json:"tool"`
	Failed bool   `json:"failed,omitempty"`
}

// The journal of what the stand-in answered, which the check reads and the model isn't told of.
type toolJournal struct {
	stateLock sync.Mutex
	// Nil keeps nothing.
	writer io.Writer
	// The tools of the calls that have no answer yet, by the message's id.
	idTools map[string]string
}

// A message to the server.
func (self *toolJournal) asked(line []byte) {
	message := readToolCall(line)
	if message == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.idTools == nil {
		self.idTools = map[string]string{}
	}
	self.idTools[string(message.Id)] = message.Params.Name
}

// A message from the server.
func (self *toolJournal) answered(line []byte) {
	var message struct {
		Id     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Error  json.RawMessage `json:"error"`
		Result struct {
			Failed  bool            `json:"isError"`
			Content json.RawMessage `json:"content"`
		} `json:"result"`
	}
	if json.Unmarshal(line, &message) != nil || message.Method != "" {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name := self.idTools[string(message.Id)]
	if name == "" {
		return
	}
	delete(self.idTools, string(message.Id))
	if self.writer != nil {
		fmt.Fprintln(self.writer, jsonText(&answeredCall{Tool: name, Failed: 0 < len(message.Error) || message.Result.Failed || emptyContent(message.Result.Content)}))
	}
}

// The script of the run that comes before a check. It reads a file, calls every one of our tools but skill_read, and opens
// every skill. So a made-up answer this harness refuses, and a skill whose opening this harness records in a way that the
// detector doesn't know, are found before a run is paid for.
func useEverything(request *scriptedRequest) *scriptedTurn {
	switch request.Turn {
	case 0:
		turn := &scriptedTurn{Calls: []*scriptedCall{readFileCall(request.Path, sandboxProject+"/README.md")}}
		if request.Path == pathMessages {
			turn.Calls = append(turn.Calls, loadToolsCall(everyToolName(request)))
		}
		return turn
	case 1:
		return &scriptedTurn{Calls: ownToolCalls(request, everyToolName(request))}
	case 2:
		turn := &scriptedTurn{}
		for _, name := range sortedKeys(request.Listed) {
			turn.Calls = append(turn.Calls, openSkillCall(request.Path, name))
		}
		if 0 < len(turn.Calls) {
			return turn
		}
	}
	return &scriptedTurn{Text: "Done."}
}

// What went wrong in the run before a check with the skills it opened, or nil.
func openingProblem(record *runRecord) error {
	var missed []string
	for _, name := range sortedKeys(record.Openings) {
		if opening := record.Openings[name]; opening != sidecar.SkillOpened {
			missed = append(missed, fmt.Sprintf("%s (%s)", name, opening))
		}
	}
	if 0 < len(missed) {
		return errors.New("a script opened every skill in this harness, and its record doesn't show it for: " + strings.Join(missed, ", "))
	}
	return nil
}

// Our tools with made-up answers, as the request's harness has them: the MCP server's, or in the Harness its own.
func everyToolName(request *scriptedRequest) []string {
	var names []string
	if request.Path == pathChat {
		names = sortedKeys(request.toolInputs())
	} else {
		names = slices.Clone(ownToolNames())
	}
	return slices.DeleteFunc(names, func(name string) bool { return toolFakes[name] == nil })
}

// The inputs of the tools a chat completions request gives the model, by name.
func (self *scriptedRequest) toolInputs() map[string]json.RawMessage {
	var fields struct {
		Tools []struct {
			Function struct {
				Name       string          `json:"name"`
				Parameters json.RawMessage `json:"parameters"`
			} `json:"function"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(self.Body, &fields)
	nameInputs := map[string]json.RawMessage{}
	for _, tool := range fields.Tools {
		nameInputs[tool.Function.Name] = tool.Function.Parameters
	}
	return nameInputs
}

// Claude Code names the tools of an MCP server and loads them when it is asked to.
func loadToolsCall(names []string) *scriptedCall {
	query := "select:" + attachedToolPrefix + strings.Join(names, ","+attachedToolPrefix)
	return &scriptedCall{Name: "ToolSearch", Args: map[string]any{"query": query, "max_results": len(names)}}
}

// A script of Codex prints this before the name of a tool whose answer came back as an error. The script itself holds
// it in two parts, so that it is in a record only once it was printed.
const codexToolFailed = "our-tool-failed"

// Calls of our tools with arguments made from their forms, in the harness that speaks the request's API. Codex makes
// them all in one script.
func ownToolCalls(request *scriptedRequest, names []string) []*scriptedCall {
	var calls []*scriptedCall
	var script strings.Builder
	for _, name := range names {
		arguments := request.exampleArguments(name)
		switch request.Path {
		case pathMessages:
			calls = append(calls, &scriptedCall{Name: attachedToolPrefix + name, Args: arguments})
		case pathResponses:
			fmt.Fprintf(&script, "try { const r = await tools.%s%s(%s); if (r.isError || !r.structuredContent) throw new Error(\"refused\"); }\n"+
				"catch (e) { text(\"our-tool-\" + \"failed %s\"); }\n", attachedToolPrefix, name, jsonText(arguments), name)
		default:
			calls = append(calls, &scriptedCall{Name: name, Args: arguments})
		}
	}
	if request.Path == pathResponses {
		return []*scriptedCall{{Name: "exec", Script: script.String() + "text(\"the tools were called\");"}}
	}
	return calls
}

// Arguments that a tool of the request's harness takes, or none where its form can't be read.
func (self *scriptedRequest) exampleArguments(name string) map[string]any {
	var form *toolForm
	if self.Path == pathChat {
		form, _ = newToolForm(self.toolInputs()[name], nil)
	} else if nameForms, err := toolForms(); err == nil {
		form = nameForms[name]
	}
	if form != nil {
		if examples := form.examples(); 0 < len(examples) {
			return examples[0]
		}
	}
	return map[string]any{}
}

// What went wrong with our tools in the run before a check, or nil.
func (self *runEvidence) toolProblem() error {
	use := self.toolUse()
	nameForms, err := toolForms()
	if err != nil {
		return err
	}
	if 0 < use.Errors {
		return fmt.Errorf("this harness gave the model an error in place of a made-up answer: %s", use.failures())
	}
	if self.form == sidecar.SkillTranscriptCodex {
		for _, data := range self.files {
			if bytes.Contains(data, []byte(codexToolFailed)) {
				return errors.New("this harness gave a script an error in place of a made-up answer: its record names the tool after " + codexToolFailed)
			}
		}
	}
	// the Harness registers some of the server's tools and has some of its own
	if wanted := len(nameForms) - 1; self.form != sidecar.SkillTranscriptHarness && use.Calls < wanted || use.Calls == 0 {
		return fmt.Errorf("only %d of our %d tools were answered in this harness", use.Calls, wanted)
	}
	return nil
}

// Why a check stops when its runs' tools fail.
func errToolsBroken(count int) error {
	return fmt.Errorf("in %d runs most answers of our tools were errors, so the check stopped: read those runs' records before you go on", count)
}

// Checks the answers before anything else is made.
func checkToolAnswers() error {
	if problems := toolAnswerProblems(); 0 < len(problems) {
		return errors.New("the made-up answers of the tools need work:\n  " + strings.Join(problems, "\n  "))
	}
	return nil
}
