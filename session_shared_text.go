//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// What was said in a session of another harness, as text for the copy that goes on with it (session_shared.go). Each maker
// writes its own record: one JSON object a line, or one document with a list of messages. What is read of any of them is a
// message with who wrote it, a tool's call and what a tool answered. Anything else is left out: a file that is no such
// record gives no word, whatever a hook said of its path.
//
//	left out  system and developer messages, a model's thinking, a helper's own messages, pictures
//	cut       a tool's arguments and answers, since the files they were about are beside the text
//	secrets   each message without this device's, as a guest's answer (redactedGuestAnswer)
//	length    the newest messages, up to sharedSessionTextByteCount

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

const (
	// The most of a harness's own record that is read, from its end, and the most text that a copy gets.
	SharedSessionRecordByteCount = 32 * 1024 * 1024
	sharedSessionTextByteCount   = 1024 * 1024
	// what is kept of a tool's text, and how much of it is read for secrets first
	sharedSessionToolByteCount     = 2 * 1024
	sharedSessionToolReadByteCount = 64 * 1024
	// the pages of a run whose model calls went through the gateway, newest first
	sharedSessionPageMaxCount = 50
)

// Reads the newest part of what a harness wrote of the session of run, at most byteCount of whole lines; nil for none.
type SharedSessionReader func(ctx context.Context, sidecar *Sidecar, run *RunFile, byteCount int64) ([]byte, error)

// The hooks' own, which know where a harness keeps it (mcp/session_shared.go). Set while the package that has them starts.
var sharedSessionReader SharedSessionReader

// Sets how the record of another harness's session is read into text.
func RegisterSharedSessionReader(read SharedSessionReader) {
	sharedSessionReader = read
}

// One thing that was said or done.
type sharedSessionPart struct {
	who  string
	text string
	// a tool's call or answer, which is cut
	tool bool
}

// The messages of the session as its harness wrote them, else as this device's gateway saw them. read is nil for none.
func sharedSessionRecord(ctx context.Context, sidecar *Sidecar, read SharedSessionReader, run *RunFile) ([]json.RawMessage, error) {
	if read != nil {
		content, err := read(ctx, sidecar, run, SharedSessionRecordByteCount)
		if err != nil {
			return nil, err
		}
		if lines := sharedSessionLines(content); len(lines) != 0 {
			return lines, nil
		}
	}
	if !sidecar.SessionGatewayRecorded(run.RunId) {
		return nil, nil
	}
	items := []json.RawMessage{}
	args := &SessionPageArgs{RunId: run.RunId, LocalOnly: true}
	for range sharedSessionPageMaxCount {
		page, err := sidecar.SessionPage(ctx, args)
		if err != nil {
			return nil, err
		}
		older := []json.RawMessage{}
		for _, node := range page.Nodes {
			if len(node.Item) != 0 && node.Invalid == "" && !node.Copied {
				older = append(older, node.Item)
			}
		}
		items = append(older, items...)
		if !page.HasOlder || len(page.Nodes) == 0 {
			break
		}
		args.From = &page.Nodes[0].SessionPagePosition
	}
	return items, nil
}

// The JSON objects of content: one a line, or a document's list of messages.
func sharedSessionLines(content []byte) []json.RawMessage {
	document := struct {
		Messages []json.RawMessage `json:"messages"`
		History  []json.RawMessage `json:"history"`
	}{}
	if json.Unmarshal(content, &document) == nil {
		if messages := append(document.Messages, document.History...); len(messages) != 0 {
			return messages
		}
	}
	lines := []json.RawMessage{}
	for line := range bytes.Lines(content) {
		if line = bytes.TrimSpace(line); len(line) != 0 && line[0] == '{' && json.Valid(line) {
			lines = append(lines, json.RawMessage(line))
		}
	}
	return lines
}

// A message in any of the forms that harnesses write. A field of another type than is read here leaves the rest readable.
type sharedSessionItem struct {
	fields map[string]json.RawMessage
}

// One entry of another harness's record as its fields, or nil where it isn't a JSON object.
func sharedSessionItemOf(raw json.RawMessage) *sharedSessionItem {
	item := &sharedSessionItem{}
	if json.Unmarshal(raw, &item.fields) != nil {
		return nil
	}
	return item
}

// The first of names that is a text, "" for none.
func (self *sharedSessionItem) text(names ...string) string {
	for _, name := range names {
		text := ""
		if json.Unmarshal(self.fields[name], &text) == nil && text != "" {
			return text
		}
	}
	return ""
}

// Whether the entry has this field and it is true.
func (self *sharedSessionItem) isSet(name string) bool {
	set := false
	return json.Unmarshal(self.fields[name], &set) == nil && set
}

// The first of names that is there, as text: a text itself, else its JSON.
func (self *sharedSessionItem) shown(names ...string) string {
	for _, name := range names {
		if raw := self.fields[name]; len(raw) != 0 && string(raw) != "null" {
			if text := self.text(name); text != "" {
				return text
			}
			parts := []string{}
			for _, part := range sharedSessionContent(raw, "") {
				parts = append(parts, part.text)
			}
			if len(parts) != 0 {
				return strings.Join(parts, "\n")
			}
			return string(raw)
		}
	}
	return ""
}

const (
	sharedSessionPerson = "The person"
	sharedSessionModel  = "The model"
	sharedSessionTool   = "A tool"
)

// Who a role is, "" for one whose words aren't part of the conversation.
func sharedSessionWho(role string) string {
	switch strings.TrimSuffix(strings.ToLower(role), ".message") {
	case "user", "human":
		return sharedSessionPerson
	case "assistant", "model", "gemini", "agent":
		return sharedSessionModel
	case "tool", "function", "toolresult":
		return sharedSessionTool
	}
	return ""
}

// What was said and done, in order.
func sharedSessionParts(record []json.RawMessage) []sharedSessionPart {
	parts := []sharedSessionPart{}
	for _, raw := range record {
		item := sharedSessionItemOf(raw)
		if item == nil || item.isSet("isSidechain") || item.isSet("isMeta") {
			continue
		}
		for _, name := range []string{"message", "payload", "data"} {
			if inner := sharedSessionItemOf(item.fields[name]); inner != nil && len(inner.fields) != 0 {
				if inner.text("role") == "" && inner.text("type") == "" {
					inner.fields["role"] = item.fields["type"]
				}
				item = inner
				break
			}
		}
		parts = append(parts, item.parts()...)
	}
	return parts
}

// The messages, tool calls and tool answers that one entry holds, in whichever maker's shape.
func (self *sharedSessionItem) parts() []sharedSessionPart {
	switch self.text("type") {
	case "function_call", "custom_tool_call", "local_shell_call", "tool_use", "toolCall":
		return []sharedSessionPart{self.called()}
	case "function_call_output", "custom_tool_call_output", "tool_result":
		return []sharedSessionPart{{who: sharedSessionTool, text: self.shown("output", "content"), tool: true}}
	case "reasoning", "thinking":
		return nil
	}
	who := sharedSessionWho(self.text("role"))
	if who == "" && self.text("role") == "" {
		who = sharedSessionWho(self.text("type"))
	}
	if who == "" {
		return nil
	}
	for _, name := range []string{"content", "parts", "text"} {
		if parts := sharedSessionContent(self.fields[name], who); len(parts) != 0 {
			return parts
		}
	}
	return nil
}

// A tool call as a line that names the tool and shows what it was given.
func (self *sharedSessionItem) called() sharedSessionPart {
	return sharedSessionPart{who: sharedSessionModel, text: "[" + self.text("name", "type") + "] " + self.shown("input", "arguments", "action"), tool: true}
}

// A message's content: a text, or a list of parts.
func sharedSessionContent(raw json.RawMessage, who string) []sharedSessionPart {
	text := ""
	if json.Unmarshal(raw, &text) == nil {
		if strings.TrimSpace(text) == "" {
			return nil
		}
		return []sharedSessionPart{{who: who, text: text, tool: who == sharedSessionTool}}
	}
	list := []json.RawMessage{}
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	parts := []sharedSessionPart{}
	for _, each := range list {
		item := sharedSessionItemOf(each)
		if item == nil {
			continue
		}
		switch item.text("type") {
		case "", "text", "input_text", "output_text":
			if text := item.text("text"); strings.TrimSpace(text) != "" {
				parts = append(parts, sharedSessionPart{who: who, text: text, tool: who == sharedSessionTool})
			}
		case "tool_use", "toolCall":
			parts = append(parts, item.called())
		case "tool_result":
			parts = append(parts, sharedSessionPart{who: sharedSessionTool, text: item.shown("content", "output"), tool: true})
		}
	}
	return parts
}

var errSharedSessionSecrets = errors.New("this session can't be copied while this device can't tell its own secrets")

// The copy's text of parts, the newest that fit.
func sharedSessionDocument(parts []sharedSessionPart, redact func(text string) (string, error)) (string, error) {
	kept := []string{}
	left, last := sharedSessionTextByteCount, ""
	for i := len(parts) - 1; 0 <= i; i -= 1 {
		text := strings.ToValidUTF8(parts[i].text, "")
		long := parts[i].tool && sharedSessionToolReadByteCount < len(text)
		if long {
			text = directoryCutText(text, sharedSessionToolReadByteCount)
		}
		clean, err := redact(text)
		if err != nil {
			return "", errors.Join(errSharedSessionSecrets, err)
		}
		if parts[i].tool && sharedSessionToolByteCount < len(clean) {
			clean = directoryCutText(clean, sharedSessionToolByteCount) + " [cut]"
		} else if long {
			// half a secret may stand where the text was cut before, and little stands before it
			clean = "[cut]"
		}
		if clean = strings.TrimSpace(harnessShownText(clean)); clean == "" {
			continue
		}
		section := parts[i].who + ":\n\n" + clean + "\n\n"
		if left < len(section) {
			last = "Earlier messages aren't in this copy.\n\n"
			break
		}
		left -= len(section)
		kept = append(kept, section)
	}
	if len(kept) == 0 {
		return "Nothing is known of what was said in the session that this is a copy of.\n", nil
	}
	slices.Reverse(kept)
	return "What was said in the session that this is a copy of, the oldest first.\n\n" + last + strings.Join(kept, ""), nil
}
