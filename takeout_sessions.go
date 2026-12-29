//go:build !sidecar_http && !ios_extension

// The sessions of a takeout, those in the person's own vault: Sessions/<time> <agent> <id>.md to read, and .jsonl beside
// it with everything the vault has of it, a line for each entry in the session's order.
//
//	.jsonl   the entry as recorded, and after it each large part of it (a long output, a picture) as a line of its own in
//	         base64
//	.md      what was said, and what each tool was asked and answered, large texts in full
//	erased   an entry whose text was erased or has expired has a line that says so and nothing else
//
// Addresses stand as the app shows them, with a hash where the vault itself has one (owner decision 1502). A page of
// entries is in memory at a time.

package sidecar

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// The most of a large part that one read asks for.
const takeoutPartByteCount = 1024 * 1024

// The sessions' part of a takeout.
type takeoutSessionsSection struct {
	sidecar *Sidecar
}

// Says that this section is the sessions.
func (self *takeoutSessionsSection) partKind() TakeoutPartKind {
	return TakeoutPartSessions
}

// Visits each session of the person's own vault as a text to read and as a file with every entry.
func (self *takeoutSessionsSection) walk(ctx context.Context, walk takeoutWalk) error {
	storage, err := self.sidecar.SessionStorage()
	if errors.Is(err, ErrComputeComponentUnavailable) {
		return takeoutNoComponent(walk, TakeoutPartSessions, err)
	}
	if err != nil {
		return err
	}
	reader := storage.record.SessionReader()
	sizes, err := storage.Sizes(ctx, &SessionSizesFilter{})
	if err != nil {
		return err
	}
	if len(sizes.Runs) == 0 {
		return nil
	}
	if err := walk.visit(takeoutPartReadme(TakeoutPartSessions)); err != nil {
		return err
	}
	runs := slices.Clone(sizes.Runs)
	slices.SortFunc(runs, func(a *SessionRunSize, b *SessionRunSize) int {
		return cmp.Or(cmp.Compare(a.FirstMillis, b.FirstMillis), slices.Compare(a.RunId[:], b.RunId[:]))
	})
	for _, run := range runs {
		base := fmt.Sprintf(
			"%s/%s %s %s", takeoutPartFolder(TakeoutPartSessions), time.UnixMilli(run.FirstMillis).UTC().Format("2006-01-02 15.04"),
			takeoutPlainName(promptLine(cmp.Or(run.AgentLabel, run.Model, "session"))), takeoutShortId(run.RunId),
		)
		for index, ending := range []string{".jsonl", ".md"} {
			names := newTakeoutNames()
			item := &takeoutItem{
				key: takeoutKey(TakeoutPartSessions, fmt.Sprintf("%016x%x/%d", uint64(run.FirstMillis), run.RunId[:], index)), name: names.path(base + ending),
				// a name of the agent's that changes gives the file another name, and the rest is what the session has
				stamp: fmt.Sprintf("%d %d %d %d", run.NodeCount, run.BlobCount, run.LastMillis, run.WithheldCount), erased: fmt.Sprintf("%d %d", run.ErasedCount, run.DroppedCount),
				byteCount: run.NodeByteCount + run.BlobByteCount, time: time.UnixMilli(run.LastMillis), aside: index == 1,
			}
			if ending == ".jsonl" {
				item.write = func(ctx context.Context, out io.Writer) error {
					return takeoutSessionLines(ctx, reader, run.RunId, out)
				}
			} else {
				item.write = func(ctx context.Context, out io.Writer) error { return takeoutSessionWrite(ctx, reader, run, out) }
			}
			if err := walk.visit(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// Each entry of a session in its order.
func takeoutSessionEach(ctx context.Context, reader *SessionReader, runId Id, visit func(node *SessionPageNode) error) error {
	args := &SessionPageArgs{RunId: runId, Newer: true}
	for {
		page, err := reader.Page(ctx, args)
		if err != nil {
			return err
		}
		for _, node := range page.Nodes {
			if err := visit(node); err != nil {
				return err
			}
		}
		if !page.HasNewer || len(page.Nodes) == 0 {
			return nil
		}
		args.From = &page.Nodes[len(page.Nodes)-1].SessionPagePosition
	}
}

// Writes a large part of an entry. gone is true where nothing of it is left, and then nothing was written.
func takeoutSessionPart(ctx context.Context, reader *SessionReader, runId Id, node *SessionPageNode, part *SessionPagePart, out io.Writer) (gone bool, err error) {
	position := node.SessionPagePosition
	if node.PartsFrom != nil {
		position = *node.PartsFrom
	}
	if part.Omitted {
		return true, nil
	}
	for offset := int64(0); offset < int64(part.Size); {
		read, err := reader.Part(ctx, &SessionPartArgs{RunId: runId, SessionPagePosition: position, Pointer: part.Pointer, Offset: offset, Count: takeoutPartByteCount})
		if errors.Is(err, ErrSessionPartGone) && offset == 0 {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if len(read.Data) == 0 {
			return false, io.ErrUnexpectedEOF
		}
		if _, err := out.Write(read.Data); err != nil {
			return false, err
		}
		offset += int64(len(read.Data))
	}
	return false, nil
}

// One line of the .jsonl file.
type takeoutSessionLine struct {
	Seq    uint64          `json:"seq"`
	Time   string          `json:"time"`
	Id     string          `json:"id,omitempty"`
	Parent string          `json:"parent,omitempty"`
	Item   json.RawMessage `json:"item,omitempty"`
	// erased, or why there is nothing of it
	Missing string `json:"missing,omitempty"`
	// text from outside was in the session by then
	Untrusted bool `json:"untrusted,omitempty"`
}

// Writes the .jsonl file.
func takeoutSessionLines(ctx context.Context, reader *SessionReader, runId Id, out io.Writer) error {
	return takeoutSessionEach(ctx, reader, runId, func(node *SessionPageNode) error {
		line := &takeoutSessionLine{Seq: node.Seq, Time: time.UnixMilli(node.TimeMillis).UTC().Format(time.RFC3339Nano), Untrusted: node.Untrusted}
		if node.NodeId != (Id{}) {
			line.Id = node.NodeId.String()
		}
		if node.ParentNodeId != nil {
			line.Parent = node.ParentNodeId.String()
		}
		line.Missing = takeoutSessionMissing(node)
		if line.Missing == "" {
			line.Item = node.Item
		}
		if err := json.NewEncoder(out).Encode(line); err != nil || line.Missing != "" {
			return err
		}
		for _, part := range node.Parts {
			head, err := json.Marshal(map[string]any{"part_of": node.Seq, "pointer": part.Pointer, "media_type": part.MediaType, "bytes": part.Size})
			if err != nil {
				return err
			}
			// the content last, so it is written as it is read
			if _, err := fmt.Fprintf(out, `%s,"base64":"`, head[:len(head)-1]); err != nil {
				return err
			}
			encoder := base64.NewEncoder(base64.StdEncoding, out)
			gone, err := takeoutSessionPart(ctx, reader, runId, node, part, encoder)
			if err != nil {
				return err
			}
			if err := encoder.Close(); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(out, `","missing":%t}`+"\n", gone); err != nil {
				return err
			}
		}
		return nil
	})
}

// Why there is nothing of an entry, "" where there is.
func takeoutSessionMissing(node *SessionPageNode) string {
	switch {
	case node.State.TextGone():
		return "erased"
	case node.Invalid != "":
		return "not valid: " + node.Invalid
	case len(node.Item) == 0:
		return "not on this device"
	}
	return ""
}

// Longer than any run of tildes that a text is likely to have.
const takeoutSessionFence = "~~~~~~~~~~~~"

// Writes the .md file.
func takeoutSessionWrite(ctx context.Context, reader *SessionReader, run *SessionRunSize, out io.Writer) error {
	title := cmp.Or(promptLine(run.AgentLabel), "Session")
	if _, err := fmt.Fprintf(out, "# %s\n\n%s to %s\n", title, takeoutSessionTime(run.FirstMillis), takeoutSessionTime(run.LastMillis)); err != nil {
		return err
	}
	return takeoutSessionEach(ctx, reader, run.RunId, func(node *SessionPageNode) error {
		if node.Copied {
			// the session's own repeat of what stands above
			return nil
		}
		if missing := takeoutSessionMissing(node); missing != "" {
			_, err := fmt.Fprintf(out, "\n*%s: %s*\n", takeoutSessionTime(node.TimeMillis), missing)
			return err
		}
		for _, said := range takeoutSessionSaid(node.Item) {
			if said.fenced {
				if _, err := fmt.Fprintf(out, "\n### %s, %s\n\n%s\n%s\n%s\n", said.who, takeoutSessionTime(node.TimeMillis), takeoutSessionFence, said.text, takeoutSessionFence); err != nil {
					return err
				}
				continue
			}
			if _, err := fmt.Fprintf(out, "\n## %s, %s\n\n%s\n", said.who, takeoutSessionTime(node.TimeMillis), said.text); err != nil {
				return err
			}
		}
		for _, part := range node.Parts {
			if part.MediaType != "" && !strings.HasPrefix(part.MediaType, "text/") && !strings.HasPrefix(part.MediaType, "application/json") {
				if _, err := fmt.Fprintf(out, "\n*%s, %s: in the .jsonl file*\n", promptLine(part.MediaType), takeoutSizeText(int64(part.Size))); err != nil {
					return err
				}
				continue
			}
			if _, err := fmt.Fprintf(out, "\n%s\n", takeoutSessionFence); err != nil {
				return err
			}
			if _, err := takeoutSessionPart(ctx, reader, run.RunId, node, part, out); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(out, "\n%s\n", takeoutSessionFence); err != nil {
				return err
			}
		}
		return nil
	})
}

// A time in UTC as the sessions' files show it.
func takeoutSessionTime(millis int64) string {
	return time.UnixMilli(millis).UTC().Format("2006-01-02 15:04:05 UTC")
}

// One thing that was said, by whom.
type takeoutSaid struct {
	who  string
	text string
	// a tool's words, or the agent's to a tool
	fenced bool
}

// The members of an item that hold text, of the Harness's entries and of the model APIs' items alike.
type takeoutSessionItem struct {
	Type      string          `json:"type"`
	Role      string          `json:"role"`
	Message   json.RawMessage `json:"message"`
	Content   json.RawMessage `json:"content"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	Name      string          `json:"name"`
	ToolName  string          `json:"toolName"`
	Arguments json.RawMessage `json:"arguments"`
	Input     json.RawMessage `json:"input"`
	Output    json.RawMessage `json:"output"`
	Summary   json.RawMessage `json:"summary"`
	ModelId   string          `json:"modelId"`
}

// What an item says, in order. An item of a kind that this version doesn't know says nothing here: the .jsonl has it.
func takeoutSessionSaid(raw json.RawMessage) []*takeoutSaid {
	item := &takeoutSessionItem{}
	if json.Unmarshal(raw, item) != nil {
		return nil
	}
	if len(item.Message) != 0 {
		return takeoutSessionSaid(item.Message)
	}
	who := "Agent"
	switch item.Role {
	case "user":
		who = "You"
	case "system", "developer":
		who = "Instructions"
	case "toolResult", "tool":
		who = strings.TrimSpace("Answer of " + cmp.Or(promptLine(item.ToolName), promptLine(item.Name), "a tool"))
	}
	fenced := strings.HasPrefix(who, "Answer of ")
	switch item.Type {
	case "model_change":
		return []*takeoutSaid{{who: "Model", text: promptLine(item.ModelId)}}
	case "compaction", "branch_summary":
		return []*takeoutSaid{{who: "Summary", text: takeoutSessionText(item.Summary)}}
	case "toolCall", "function_call", "tool_use", "custom_tool_call":
		arguments := takeoutSessionText(item.Arguments)
		if len(item.Arguments) == 0 {
			arguments = takeoutSessionText(item.Input)
		}
		return []*takeoutSaid{{who: "Asked " + cmp.Or(promptLine(item.Name), "a tool"), text: arguments, fenced: true}}
	case "function_call_output", "custom_tool_call_output":
		return []*takeoutSaid{{who: "Answer of a tool", text: takeoutSessionText(item.Output), fenced: true}}
	}
	content := []json.RawMessage{}
	if json.Unmarshal(item.Content, &content) != nil {
		if text := takeoutSessionText(item.Content); text != "" {
			return []*takeoutSaid{{who: who, text: text, fenced: fenced}}
		}
		return nil
	}
	said := []*takeoutSaid{}
	for _, raw := range content {
		block := &takeoutSessionItem{}
		if json.Unmarshal(raw, block) != nil {
			continue
		}
		switch block.Type {
		case "text", "input_text", "output_text", "refusal":
			if block.Text != "" {
				said = append(said, &takeoutSaid{who: who, text: block.Text, fenced: fenced})
			}
		case "thinking":
			if block.Thinking != "" {
				said = append(said, &takeoutSaid{who: "Agent, thinking", text: block.Thinking})
			}
		case "tool_result":
			said = append(said, &takeoutSaid{who: "Answer of a tool", text: takeoutSessionText(block.Content), fenced: true})
		case "toolCall", "function_call", "tool_use":
			said = append(said, takeoutSessionSaid(raw)...)
		case "image", "input_image":
			said = append(said, &takeoutSaid{who: who, text: "*a picture: in the .jsonl file*"})
		}
	}
	return said
}

// A JSON value as text: a string as it is, blocks by their texts, anything else as JSON.
func takeoutSessionText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	text := ""
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	blocks := []*takeoutSessionItem{}
	if json.Unmarshal(raw, &blocks) == nil {
		texts := []string{}
		for _, block := range blocks {
			if block != nil && block.Text != "" {
				texts = append(texts, block.Text)
			}
		}
		if 0 < len(texts) {
			return strings.Join(texts, "\n")
		}
	}
	return string(raw)
}
