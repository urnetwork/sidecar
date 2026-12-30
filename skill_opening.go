//go:build !ios_extension && !sidecar_http

// Whether a run opened a skill (DESIGN-THIRD-PASS entry 3, §54.2), read from the record its own harness wrote. A model
// decides for itself whether to open a skill, so a skill that seems useless may only have gone unread. The bench gives
// this the record of a run it started in a home it made, and the eval suite that of a test run inside the test's own
// guest (§54.3). No person's session is read with it.
//
// A skill is opened when its text reached the model as a tool's answer:
//
//	Claude Code            a Skill call naming it completed, or any tool's answer holds its text
//	Codex                  any tool's answer holds its text, also when a script of its exec tool printed it
//	sidecar's Harness      skill_read naming it answered, or any tool's answer holds its text, as `ur skills read` prints
//	                       it in a weak harness
//	through ur's MCP       skill_read naming it answered, in either of the first two or in the messages themselves
//
// The answers' words decide, never the path in a command. A failed `cat`, a search that lists the file, a file of a
// skill with a longer name and an answer cut before the text all name the path, and `cat` of two files fails although
// one of them was read. A text read in pieces is put together. A message is never an answer, so a skill's text that a
// person pasted opens nothing.
package sidecar

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// What a run's record says about one skill.
type SkillOpening string

const (
	SkillOpened    SkillOpening = "opened"
	SkillNotOpened SkillOpening = "not opened"
	// The record is missing, cut off or unreadable, or the run broke before it ended. It is left out of a rate, beside
	// which the number of such runs is shown.
	SkillOpeningNotKnown SkillOpening = "not known"
)

// Whether a run may say this of itself: one of the three where it had a skill to open, and nothing where it had none.
func (self SkillOpening) fits(skill string) bool {
	switch self {
	case SkillOpened, SkillNotOpened, SkillOpeningNotKnown:
		return skill != ""
	}
	return self == "" && skill == ""
}

// Which program wrote a record, and so how it is read.
type SkillTranscriptForm string

const (
	// Claude Code's session file, projects/<folder>/<session>.jsonl, then those of its subagents.
	SkillTranscriptClaude SkillTranscriptForm = "claude"
	// Codex's rollout file, sessions/<year>/<month>/<day>/rollout-*.jsonl, then those of its subagents. What `codex exec
	// --json` prints isn't a record: it holds a command's whole output even when the model was given a cut one.
	SkillTranscriptCodex SkillTranscriptForm = "codex"
	// The events of sidecar's Harness, one a line, as `ur harness --json` prints them.
	SkillTranscriptHarness SkillTranscriptForm = "harness"
	// The JSON-RPC messages between any harness and ur's MCP server, one a line, both ways. They can show an opening and
	// never its absence, since a harness may also read a skill's file.
	SkillTranscriptMcp SkillTranscriptForm = "mcp"
)

// How much of a text an answer must hold.
type SkillOpeningSettings struct {
	// The part of a skill's lines, from 0 to 1, that the answers must hold to have given its text. The areas' skills
	// share a paragraph of about a quarter of their lines, and a harness cuts a long answer in its middle, so the default
	// is half: the other skills' texts stay under it, and a text with some lines missing stays over it.
	TextLinePart float64
}

// The settings where a transcript names none.
func DefaultSkillOpeningSettings() *SkillOpeningSettings {
	return &SkillOpeningSettings{TextLinePart: 0.5}
}

// One run's record.
type SkillTranscript struct {
	Form SkillTranscriptForm
	// The files the harness wrote, the session's own first and then its subagents'. None, or an empty first one, is a
	// missing record.
	Files [][]byte
	// Each skill's SKILL.md as it was placed for the run, by name. A skill that isn't here is known by its front matter,
	// which must have arrived with something below it.
	SkillTexts map[string]string
	// Whether whoever started the run ended it on purpose between two turns, at its limit of turns or once it had seen
	// enough. The record then needs no ending of its own. A run stopped by a clock or a fault isn't one of these.
	Stopped  bool
	Settings *SkillOpeningSettings
}

// One tool call and what came of it, from any form of record.
type skillTranscriptCall struct {
	id string
	// The skill a call names, for the tools that open one by its name: Claude Code's Skill and ur's skill_read.
	skill    string
	answered bool
	failed   bool
	answer   string
}

// What one record file holds.
type skillTranscriptFile struct {
	calls []*skillTranscriptCall
	// Whether every line was read.
	whole bool
	// Whether the record ends as a finished run's does.
	ended bool
}

// Whether the run opened the skill of this exact name.
func (self *SkillTranscript) Opening(name string) SkillOpening {
	if name == "" || len(self.Files) == 0 || len(bytes.TrimSpace(self.Files[0])) == 0 {
		return SkillOpeningNotKnown
	}
	known := true
	for i, data := range self.Files {
		file := self.read(data)
		if file == nil {
			return SkillOpeningNotKnown
		}
		if self.opens(file, name) {
			return SkillOpened
		}
		// a subagent's record has the ending its harness gives it, and the session goes on past a subagent that broke
		if !file.whole || i == 0 && !self.Stopped && !file.ended {
			known = false
		}
		if !self.Stopped && slices.ContainsFunc(file.calls, func(call *skillTranscriptCall) bool { return !call.answered }) {
			known = false
		}
	}
	if !known {
		return SkillOpeningNotKnown
	}
	return SkillNotOpened
}

// The skills the run opened by their names, whoever's they are, in the order of the calls. A harness has skills of its
// own, which are told apart from ours by this and never count for them.
func (self *SkillTranscript) NamedOpenings() []string {
	var names []string
	for _, data := range self.Files {
		file := self.read(data)
		if file == nil {
			continue
		}
		for _, call := range file.calls {
			if call.skill != "" && call.answered && !call.failed && strings.TrimSpace(call.answer) != "" && !slices.Contains(names, call.skill) {
				names = append(names, call.skill)
			}
		}
	}
	return names
}

// One file read as the transcript's form says, or nil for a form this can't read.
func (self *SkillTranscript) read(data []byte) *skillTranscriptFile {
	switch self.Form {
	case SkillTranscriptClaude:
		return skillTranscriptClaudeFile(data)
	case SkillTranscriptCodex:
		return skillTranscriptCodexFile(data)
	case SkillTranscriptHarness:
		return skillTranscriptHarnessFile(data)
	case SkillTranscriptMcp:
		return skillTranscriptMcpFile(data)
	}
	return nil
}

// Whether one of a file's calls gave the model the skill's text, or several did together.
func (self *SkillTranscript) opens(file *skillTranscriptFile, name string) bool {
	var answers []string
	for _, call := range file.calls {
		if !call.answered || call.skill != "" && call.skill != name {
			// another skill's answer never counts for this one
			continue
		}
		if call.skill == name && !call.failed && strings.TrimSpace(call.answer) != "" {
			return true
		}
		// a failed command may still have printed the text, as `cat` of this file and a missing one does
		answers = append(answers, call.answer)
	}
	if text := self.SkillTexts[name]; strings.TrimSpace(text) != "" {
		settings := self.Settings
		if settings == nil {
			settings = DefaultSkillOpeningSettings()
		}
		return skillTextIn(skillPassageLines(strings.Join(answers, "\n")), text, settings)
	}
	return slices.ContainsFunc(answers, func(answer string) bool { return skillFrontMatterHeld(answer, name) })
}

// The skills whose text a passage holds, by name and in order: enough of the lines below each one's front matter, each
// whole, with whatever numbering a reading tool puts before them, and also inside a JSON answer. The check asks this of
// a request, to know which texts have reached the model.
func SkillTextsHeld(passage string, texts map[string]string, settings *SkillOpeningSettings) []string {
	lines := skillPassageLines(passage)
	var names []string
	for name, text := range texts {
		if skillTextIn(lines, text, settings) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Whether a passage's lines hold a skill's text.
func skillTextIn(lines []string, text string, settings *SkillOpeningSettings) bool {
	wanted := map[string]bool{}
	for _, line := range strings.Split(skillTextBody(text), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			wanted[line] = true
		}
	}
	if len(wanted) == 0 {
		return false
	}
	held := map[string]bool{}
	for _, line := range lines {
		if wanted[line] {
			held[line] = true
		}
	}
	return settings.TextLinePart*float64(len(wanted)) <= float64(len(held))
}

// A skill file's text below its front matter, or all of it when it has none.
func skillTextBody(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if rest, opens := strings.CutPrefix(text, "---\n"); opens {
		if _, body, closes := strings.Cut(rest, "\n---\n"); closes {
			return body
		}
	}
	return text
}

// What a file reader puts before each line: its number, then a tab, an arrow or a bar.
var skillLineNumber = &lazyRegexp{expression: `^\d+(\t|→|\| ?)`}

// How deep a passage's JSON is read: a request holds an answer, which holds what a script printed, which holds a tool's
// result, whose text is ur's JSON answer.
const skillPassageDepth = 5

// What a JSON text's escapes stand for, where the text can't be read as JSON.
var skillUnescaped = strings.NewReplacer(`\n`, "\n", `\"`, `"`, `\\`, `\`)

// A passage's lines, trimmed, each also without its number, then those of every string in the JSON it holds, to any
// depth a harness wraps an answer. JSON that was cut, or has words before it, is read by its escaped line ends.
func skillPassageLines(passage string) []string {
	var lines []string
	var add func(text string, depth int)
	add = func(text string, depth int) {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			lines = append(lines, line)
			if line == "" {
				continue
			}
			if '0' <= line[0] && line[0] <= '9' {
				if bare := skillLineNumber.ReplaceAllString(line, ""); bare != line {
					lines = append(lines, strings.TrimSpace(bare))
				}
			}
			if depth == 0 {
				continue
			}
			var value any
			if (line[0] == '{' || line[0] == '[') && json.Unmarshal([]byte(line), &value) == nil {
				skillJsonStrings(value, func(text string) { add(text, depth-1) })
			} else if strings.Contains(line, `\n`) {
				add(skillUnescaped.Replace(line), depth-1)
			}
		}
	}
	add(passage, skillPassageDepth)
	return lines
}

// Gives each string inside a JSON value.
func skillJsonStrings(value any, give func(string)) {
	switch value := value.(type) {
	case string:
		give(value)
	case []any:
		for _, item := range value {
			skillJsonStrings(item, give)
		}
	case map[string]any:
		for _, item := range value {
			skillJsonStrings(item, give)
		}
	}
}

// Whether a passage holds the start of the file of the skill with this name and something below its front matter.
func skillFrontMatterHeld(passage string, name string) bool {
	// 0 outside, 1 inside a front matter, 2 inside this skill's, 3 below it
	place := 0
	for _, line := range skillPassageLines(passage) {
		switch {
		case place == 3 && line != "" && line != "---":
			return true
		case place == 3:
		case line == "---":
			switch place {
			case 0:
				place = 1
			case 1:
				// this line closed another skill's, or opens the next
				place = 0
			case 2:
				place = 3
			}
		case place == 1 && (line == "name: "+name || line == `name: "`+name+`"`):
			place = 2
		}
	}
	return false
}

// The content of a message or a tool's result, a string or blocks, as one text.
func skillContentText(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var blocks []struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return ""
	}
	texts := make([]string, len(blocks))
	for i, block := range blocks {
		texts[i] = block.Text
	}
	return strings.Join(texts, "\n")
}

// The name in the arguments of a call that opens a skill by it.
func skillNameArgument(arguments []byte, field string) string {
	var fields map[string]json.RawMessage
	var name string
	if json.Unmarshal(arguments, &fields) != nil || json.Unmarshal(fields[field], &name) != nil {
		return ""
	}
	return strings.TrimSpace(name)
}

// Gives each line's JSON to read, and answers whether every line was some. A record's last line is cut when its writer
// was killed, which ends the reading as a broken line does.
func skillTranscriptLines(data []byte, read func(line []byte) bool) bool {
	whole := true
	for _, line := range bytes.Split(data, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		if !read(line) {
			whole = false
		}
	}
	return whole
}

// The call with this id, the newest of them, or nil.
func (self *skillTranscriptFile) call(id string) *skillTranscriptCall {
	for i := len(self.calls) - 1; 0 <= i; i-- {
		if self.calls[i].id == id {
			return self.calls[i]
		}
	}
	return nil
}

// Notes a call's result. A result of no call is a record with its start missing.
func (self *skillTranscriptFile) answer(id string, text string, failed bool) bool {
	call := self.call(id)
	if call == nil {
		return false
	}
	if call.answered {
		// Codex's exec gives the model a note at once and the rest when its script is done
		text = call.answer + "\n" + text
	}
	call.answered = true
	call.failed = failed
	call.answer = text
	return true
}

const (
	// ur's MCP server as Claude Code and Codex name it, and its skill_read in the flat form of that name.
	skillReadMcpServer = "mcp__ur"
	skillReadMcpTool   = skillReadMcpServer + "__" + HarnessToolSkillRead
	// Claude Code's own tool that opens a skill.
	skillClaudeTool = "Skill"
	// Claude Code's records of the model's messages and of what the model was given.
	skillClaudeModel = "assistant"
	skillClaudeGiven = "user"
)

// Claude Code's session file: assistant records hold tool_use blocks, user records hold their tool_result blocks. Its
// other records repeat the requests it sent, instructions included, so nothing in them is an answer. It ends when the
// model's last message has the reason of an answer that is done.
func skillTranscriptClaudeFile(data []byte) *skillTranscriptFile {
	file := &skillTranscriptFile{}
	file.whole = skillTranscriptLines(data, func(line []byte) bool {
		var record struct {
			Type     string `json:"type"`
			ApiError bool   `json:"isApiErrorMessage"`
			Message  *struct {
				Content    json.RawMessage `json:"content"`
				StopReason string          `json:"stop_reason"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &record) != nil {
			return false
		}
		if record.Type != skillClaudeModel && record.Type != skillClaudeGiven {
			return true
		}
		if record.Message == nil {
			return false
		}
		var blocks []struct {
			Type      string          `json:"type"`
			Id        string          `json:"id"`
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			ToolUseId string          `json:"tool_use_id"`
			Failed    bool            `json:"is_error"`
			Content   json.RawMessage `json:"content"`
		}
		// a message that is one string has no blocks, and holds no call
		_ = json.Unmarshal(record.Message.Content, &blocks)
		// a message has a record for each of its blocks, so a text may still have its message's calls after it
		file.ended = record.Type == skillClaudeModel && !record.ApiError && record.Message.StopReason != "" &&
			record.Message.StopReason != "tool_use" && record.Message.StopReason != "pause_turn"
		whole := true
		for _, block := range blocks {
			switch {
			case block.Type == "tool_use" && record.Type == skillClaudeModel:
				file.ended = false
				call := &skillTranscriptCall{id: block.Id}
				switch block.Name {
				case skillClaudeTool:
					call.skill = strings.TrimPrefix(skillNameArgument(block.Input, "skill"), "/")
				case skillReadMcpTool:
					call.skill = skillNameArgument(block.Input, "name")
				}
				file.calls = append(file.calls, call)
			case block.Type == "tool_result" && record.Type == skillClaudeGiven:
				whole = file.answer(block.ToolUseId, skillContentText(block.Content), block.Failed) && whole
			}
		}
		return whole
	})
	return file
}

// Codex's rollout file: response items hold the calls and what the model was given back, cut as it was given. The newer
// models have one tool, exec, whose script runs commands and ur's tools, so its answer alone says what it read. An answer
// has no mark of failure, so a skill_read's is told by its form: ur answers with JSON and refuses in words. It ends with
// a completed task that carries no error.
func skillTranscriptCodexFile(data []byte) *skillTranscriptFile {
	file := &skillTranscriptFile{}
	file.whole = skillTranscriptLines(data, func(line []byte) bool {
		var record struct {
			Type    string `json:"type"`
			Payload struct {
				Type      string          `json:"type"`
				Name      string          `json:"name"`
				Namespace string          `json:"namespace"`
				CallId    string          `json:"call_id"`
				Arguments string          `json:"arguments"`
				Output    json.RawMessage `json:"output"`
				Error     json.RawMessage `json:"error"`
			} `json:"payload"`
		}
		if json.Unmarshal(line, &record) != nil {
			return false
		}
		item := &record.Payload
		switch {
		case record.Type == "event_msg" && item.Type == "task_complete":
			file.ended = len(item.Error) == 0 || string(item.Error) == "null"
		case record.Type != "response_item":
		case item.Type == "function_call" || item.Type == "custom_tool_call":
			file.ended = false
			call := &skillTranscriptCall{id: item.CallId}
			if item.Name == skillReadMcpTool || item.Namespace == skillReadMcpServer && item.Name == HarnessToolSkillRead {
				call.skill = skillNameArgument([]byte(item.Arguments), "name")
			}
			file.calls = append(file.calls, call)
		case item.Type == "function_call_output" || item.Type == "custom_tool_call_output":
			file.ended = false
			text := skillContentText(item.Output)
			call := file.call(item.CallId)
			return file.answer(item.CallId, text, call != nil && call.skill != "" && !skillReadAnswered(text))
		}
		return true
	})
	return file
}

// Whether what a skill_read gave holds its JSON answer with a text.
func skillReadAnswered(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		var answer struct {
			Data struct {
				Text string `json:"text"`
			} `json:"data"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &answer) == nil && strings.TrimSpace(answer.Data.Text) != "" {
			return true
		}
	}
	return false
}

// The ends of a Harness's prompt that leave a whole record: the model was done, or a limit of the Harness's own ended
// it. A failed model, an abort or a wait leaves a run that broke.
var skillHarnessEnds = []string{HarnessStopEnded, HarnessStopMaxTurns, HarnessStopLoop, HarnessStopNoProgress,
	HarnessStopCost, HarnessStopCheckFailed}

// The command that reads a skill where a weak harness has no skill_read. One with anything more in it, a pipe or a
// second command, is judged by the text it printed.
var skillReadCommand = []string{"ur", "skills", "read"}

// How a command ended, as the bash tool says it to a model (harness_shell_text.go): at the start where it printed nothing.
var skillCommandEnd = &lazyRegexp{expression: `(?m)^\[sidecar\] (?:exit (\d+)|stopped at its time limit)`}

// Whether a command's result, the bash tool's text or its JSON, says it failed or printed nothing.
func skillCommandFailed(text string) bool {
	if end := skillCommandEnd.get().FindStringSubmatchIndex(text); end != nil {
		return end[0] == 0 || end[2] != -1 && text[end[2]:end[3]] != "0"
	}
	var result struct {
		ExitCode *int   `json:"exit_code"`
		Stdout   string `json:"stdout"`
	}
	return json.Unmarshal([]byte(text), &result) == nil && result.ExitCode != nil &&
		(*result.ExitCode != 0 || strings.TrimSpace(result.Stdout) == "")
}

// The events of sidecar's Harness: a tool's start holds its arguments, and its end the result. It ends when the agent
// settled for a reason that isn't a fault.
func skillTranscriptHarnessFile(data []byte) *skillTranscriptFile {
	file := &skillTranscriptFile{}
	file.whole = skillTranscriptLines(data, func(line []byte) bool {
		var event struct {
			Type       HarnessEventType `json:"type"`
			ToolCallId string           `json:"toolCallId"`
			ToolName   string           `json:"toolName"`
			Args       json.RawMessage  `json:"args"`
			Failed     bool             `json:"isError"`
			Result     struct {
				Content json.RawMessage `json:"content"`
			} `json:"result"`
			Aborted    bool   `json:"aborted"`
			StopReason string `json:"stopReason"`
		}
		if json.Unmarshal(line, &event) != nil {
			return false
		}
		switch event.Type {
		case HarnessEventAgentSettled:
			file.ended = !event.Aborted && slices.Contains(skillHarnessEnds, event.StopReason)
		case HarnessEventToolExecutionStart:
			file.ended = false
			call := &skillTranscriptCall{id: event.ToolCallId}
			if event.ToolName == HarnessToolSkillRead {
				call.skill = skillNameArgument(event.Args, "name")
			} else if words := strings.Fields(skillNameArgument(event.Args, "command")); len(words) == len(skillReadCommand)+1 &&
				slices.Equal(words[:len(skillReadCommand)], skillReadCommand) {
				call.skill = words[len(skillReadCommand)]
			}
			file.calls = append(file.calls, call)
		case HarnessEventToolExecutionEnd:
			file.ended = false
			text := skillContentText(event.Result.Content)
			return file.answer(event.ToolCallId, text, event.Failed || skillCommandFailed(text))
		}
		return true
	})
	return file
}

// The messages of ur's MCP server: a tools/call holds the arguments, and the response with its id the result. They
// never show that a run ended.
func skillTranscriptMcpFile(data []byte) *skillTranscriptFile {
	file := &skillTranscriptFile{}
	file.whole = skillTranscriptLines(data, func(line []byte) bool {
		var message struct {
			Id     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
			Result *struct {
				Failed  bool            `json:"isError"`
				Content json.RawMessage `json:"content"`
			} `json:"result"`
		}
		if json.Unmarshal(line, &message) != nil {
			return false
		}
		switch {
		case message.Method == "tools/call" && message.Params.Name == HarnessToolSkillRead:
			file.calls = append(file.calls, &skillTranscriptCall{
				id:    string(message.Id),
				skill: skillNameArgument(message.Params.Arguments, "name"),
			})
		case message.Method == "" && message.Result != nil && file.call(string(message.Id)) != nil:
			file.answer(string(message.Id), skillContentText(message.Result.Content), message.Result.Failed)
		}
		return true
	})
	return file
}
