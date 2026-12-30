//go:build !ios_extension && !sidecar_http

// Result caps and result_read (DESIGN-COMPUTE §31.5's Result caps, D-AMP-7, §7.5's result_read row; DESIGN-SECOND-PASS.md
// entry 25 §50.4 rule 6, D-CACHE-28): a tool result past the model's result cap reaches the model as its head, its
// tail and a trusted notice with the result's record id, and result_read reads the rest back.
//
//	cap     the lesser of HarnessSettings.ResultCapByteCount and ResultCapFraction of the model's working budget
//	        (§7.4's threshold until the bench sets one, §31.8), in bytes at TokenEstimateByteCount a token
//	record  the whole result stays in the record: the tool result entry keeps its whole text, with a resultCap member
//	        naming where the turn's view cuts it, so the record, `ur harness show` and every rebuild read it whole
//	check   a result past the cap passes the live check whole before it is cut, and is kept as the check left it; so does
//	        what result_read reads a part of (§37.8)
//	view    the renderer (session_render_harness.go) sends the text's first lines up to ResultCapHeadFraction of the
//	        cap, a line saying how much is left out, and its last lines in the rest, fenced as the result's trust has
//	        it; then the notice, the Harness's own text, before the meter: the lines left out, the entry's id, and
//	        result_read's call that reads them. Each turn so appends the view, not the whole result, which slows
//	        compaction and raises the cache's share (§50.4 rule 6); the cut is the member's, so a later model change
//	        or release never moves bytes already sent
//	lines   a line ends at a newline; a result that is one JSON line, as a command's is with its whole output in it,
//	        ends its lines at the escaped newlines of its strings, so the view and result_read cut it where the
//	        output's own lines end and no part of a long log is out of reach
//	read    result_read(id, from?, lines?): an R tool of both profiles and modes, in the small set, reading a tool
//	        result of the calling agent's own run by its entry id, from a line, up to the model's result cap; what it
//	        returns keeps the trust of the result it reads
//
// A result whose tool keeps no record of it (keep: false) is cut the same way, its notice saying to narrow the call,
// since the record holds no text for result_read to read.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// The tool's name.
const HarnessToolResultRead = "result_read"

// The member of a tool result message naming where the turn's view cuts its text.
const harnessResultCapMember = "resultCap"

// The result's member that says why a call never reached its tool. The model reads the refusal's words, and the bench
// counts the reasons (§31.4).
const harnessRefusedCallMember = "refusedCall"

const (
	// The turn did not offer the tool.
	HarnessRefusedCallTool = "tool"
	// The arguments do not fit the tool's declaration.
	HarnessRefusedCallArguments = "arguments"
)

// The model's instructions for result_read, fixed by the build.
const harnessResultReadDescription = "Returns text from this run’s tool result or a message the person wrote, by the id its notice " +
	"names: from a line (1 is the first, the default) and up to lines lines (as many as fit, the default). The text keeps " +
	"the trust of the result it reads."

var (
	// A result_read call outside an agent's own loop.
	errHarnessResultReadCaller = errors.New("result_read reads results of the calling agent's own run")
	// A result_read call whose arguments are not an id with a line and a count.
	errHarnessResultReadArgs = errors.New("result_read takes id, then from and lines as positive whole numbers")
	// An id that names no tool result of the agent's run.
	errHarnessResultReadUnknown = errors.New("no tool result of this run has that id")
	// A text or a command where the id belongs.
	errHarnessResultReadText = errors.New("that is a text and not an id, which stands in the notice of a result that was cut. A command runs in " + HarnessToolUrBash)
)

// Where the turn's view cuts a result's text, in bytes of the whole: its head ends at HeadByteCount, its tail starts
// TailByteCount before its end, and the lines FromLine to ToLine, one-based, hold what is left out.
type harnessResultCap struct {
	ByteCount     int `json:"byteCount"`
	HeadByteCount int `json:"headByteCount"`
	TailByteCount int `json:"tailByteCount"`
	LineCount     int `json:"lineCount"`
	FromLine      int `json:"fromLine"`
	ToLine        int `json:"toLine"`
	// Whether the record keeps the text for result_read; false for a keep: false result.
	Readable bool `json:"readable"`
}

// The model's result cap in bytes (the file header's cap row), under workingBudget tokens; 0 for none.
func harnessResultCapByteCount(settings *HarnessSettings, workingBudget int64) int {
	capByteCount := max(settings.ResultCapByteCount, 0)
	if 0 < workingBudget && 0 < settings.ResultCapFraction {
		share := int(float64(workingBudget) * settings.ResultCapFraction * float64(max(settings.TokenEstimateByteCount, 1)))
		if capByteCount == 0 || share < capByteCount {
			capByteCount = share
		}
	}
	return capByteCount
}

// Where each line of text ends, in bytes from its start (the file header's lines row): one line at least where text
// holds any byte, the last line's end being text's.
func harnessResultLineEnds(text string) []int {
	ends := []int{}
	for i := 0; i < len(text); i += 1 {
		if text[i] == '\n' {
			ends = append(ends, i+1)
		}
	}
	if (len(ends) == 0 || ends[0] == len(text)) && json.Valid([]byte(text)) {
		// one line of JSON: a backslash is only ever the start of an escape, two bytes of which are read here
		ends = ends[:0]
		for i := 0; i+1 < len(text); i += 1 {
			if text[i] == '\\' {
				i += 1
				if text[i] == 'n' {
					ends = append(ends, i+1)
				}
			}
		}
	}
	if text != "" && (len(ends) == 0 || ends[len(ends)-1] < len(text)) {
		ends = append(ends, len(text))
	}
	return ends
}

// How many of ends are at or before byteCount.
func harnessResultLinesWithin(ends []int, byteCount int) int {
	index, _ := slices.BinarySearch(ends, byteCount+1)
	return index
}

// The cut of text under capByteCount (the file header's view row), nil where it fits whole or no cap applies.
func harnessResultCapOf(settings *HarnessSettings, text string, capByteCount int, readable bool) *harnessResultCap {
	if capByteCount <= 0 || len(text) <= capByteCount {
		return nil
	}
	headShare := min(max(settings.ResultCapHeadFraction, 0), 1)
	headBudget := int(float64(capByteCount) * headShare)
	tailBudget := capByteCount - headBudget
	ends := harnessResultLineEnds(text)
	// the head: whole lines within its budget, else the first line's bytes up to it, cut at a character
	head := 0
	if count := harnessResultLinesWithin(ends, headBudget); 0 < count {
		head = ends[count-1]
	} else {
		head = harnessCutAtRune(text, headBudget)
	}
	// the tail: whole lines within its budget, else the last line's bytes up to it, starting at a character
	tail := 0
	for _, start := range ends {
		if head < start && start < len(text) && len(text)-start <= tailBudget {
			tail = len(text) - start
			break
		}
	}
	if tail == 0 {
		start := max(len(text)-tailBudget, head+1)
		for start < len(text) && !utf8.RuneStart(text[start]) {
			start += 1
		}
		tail = len(text) - start
	}
	if len(text) <= head+tail {
		return nil
	}
	return &harnessResultCap{ByteCount: len(text), HeadByteCount: head, TailByteCount: tail, LineCount: len(ends),
		FromLine: harnessResultLinesWithin(ends, head) + 1, ToLine: harnessResultLinesWithin(ends, len(text)-tail-1) + 1, Readable: readable}
}

// The first bytes of text up to byteCount, cut where a character starts.
func harnessCutAtRune(text string, byteCount int) int {
	end := min(max(byteCount, 0), len(text))
	for 0 < end && end < len(text) && !utf8.RuneStart(text[end]) {
		end -= 1
	}
	return end
}

// Why the result's call never reached its tool, empty where it did, and for a result written before the harness said.
func (self *HarnessPiMessage) RefusedCall() string {
	return self.object.str(harnessRefusedCallMember)
}

// Whether the model reads the result cut to its cap.
func (self *HarnessPiMessage) ResultCapped() bool {
	return harnessResultCapRead(self) != nil
}

// The cut message's member names, nil where it has none or none that fits its text.
func harnessResultCapRead(message *HarnessPiMessage) *harnessResultCap {
	if message == nil || message.Role() != HarnessPiRoleToolResult {
		return nil
	}
	raw := message.Field(harnessResultCapMember)
	if raw == nil {
		return nil
	}
	cut := &harnessResultCap{}
	if err := json.Unmarshal(raw, cut); err != nil {
		return nil
	}
	return cut
}

// The view of text the cut gives (the file header's view row): the head, a line naming what is left out, the tail;
// and the notice, the Harness's own text, naming entryId where the result reads back. ok false where the cut does not
// fit text, as for a result an edit replaced, which renders whole.
func (self *harnessResultCap) view(text string, entryId string) (string, string, bool) {
	if self == nil || self.ByteCount != len(text) || self.HeadByteCount <= 0 || self.TailByteCount <= 0 ||
		len(text) <= self.HeadByteCount+self.TailByteCount || self.FromLine < 1 || self.ToLine < self.FromLine {
		return "", "", false
	}
	head, tail := text[:self.HeadByteCount], text[len(text)-self.TailByteCount:]
	if !strings.HasSuffix(head, "\n") {
		head += "\n"
	}
	if text[len(text)-self.TailByteCount-1] != '\n' && harnessBeginsAsOurs(tail) {
		// it begins in the middle of a line, which the tool's answer didn't quote there
		tail = harnessOwnLineQuote + tail
	}
	left := len(text) - self.HeadByteCount - self.TailByteCount
	shown := fmt.Sprintf("%s[... lines %d to %d, %d bytes, left out ...]\n%s", head, self.FromLine, self.ToLine, left, tail)
	notice := fmt.Sprintf("[sidecar] This result has %d lines, and lines %d to %d were left out.", self.LineCount, self.FromLine, self.ToLine)
	if self.Readable && entryId != "" {
		notice += fmt.Sprintf(` result_read with id "%s" and from %d reads them, or make a narrower call.`, entryId, self.FromLine)
	} else {
		notice += " The record keeps no copy to read back: make a narrower call."
	}
	return shown, notice, true
}

// The cut a settled call's result takes under the agent's current model (the file header's cap and record rows), nil
// for a result that fits.
func (self *harnessAgent) resultCapOf(ctx context.Context, result *harnessCallResult) *harnessResultCap {
	if result == nil || result.text == "" {
		return nil
	}
	workingBudget := int64(0)
	if resolution, err := self.harness.modelEntry(ctx, self.currentModel()); err == nil && resolution != nil && resolution.Entry != nil {
		workingBudget, _ = harnessWorkingBudget(self.harness.settings, resolution.Entry)
	}
	capByteCount := harnessResultCapByteCount(self.harness.settings, workingBudget)
	return harnessResultCapOf(self.harness.settings, result.text, capByteCount, result.keep)
}

// Registers result_read, a built-in tool of both profiles.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     HarnessToolResultRead,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		New:      newHarnessResultReadTool,
	})
}

// The result_read tool of one Harness.
type harnessResultReadTool struct {
	harness *Harness
}

// The tool for harness.
func newHarnessResultReadTool(harness *Harness) (HarnessTool, error) {
	if harness == nil || harness.settings == nil {
		return nil, ErrHarnessToolOff
	}
	return &harnessResultReadTool{harness: harness}, nil
}

// See HarnessTool.
func (self *harnessResultReadTool) Name() string { return HarnessToolResultRead }

// See HarnessTool.
func (self *harnessResultReadTool) Description() string { return harnessResultReadDescription }

// The argument schema: an id, a line to start from and a count of lines.
func (self *harnessResultReadTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"id":{"type":"string","minLength":1},` +
		`"from":{"type":"integer","minimum":1},"lines":{"type":"integer","minimum":1}},"required":["id"],"additionalProperties":false}`)
}

// Parallel: it reads the record and changes nothing.
func (self *harnessResultReadTool) Mode() string { return HarnessToolParallel }

// R.
func (self *harnessResultReadTool) Tier() string { return HarnessToolTierRead }

// result_read's arguments.
type harnessResultReadArgs struct {
	Id    string `json:"id"`
	From  *int64 `json:"from,omitempty"`
	Lines *int64 `json:"lines,omitempty"`
}

// Reads the lines the call asks for of a tool result of the calling agent's own run (the file header's read row).
func (self *harnessResultReadTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil, errHarnessResultReadCaller
	}
	agent, ok := self.harness.agentOf(call.AgentId())
	if !ok || agent.isClosed() || agent.run != call.Run() {
		return nil, errHarnessResultReadCaller
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	parsed := &harnessResultReadArgs{}
	if err := decoder.Decode(parsed); err != nil {
		return nil, harnessArgumentsRefused(errHarnessResultReadArgs, err, parsed)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: more after the arguments", errHarnessResultReadArgs)
	}
	from, lines := int64(1), int64(0)
	if parsed.From != nil {
		from = *parsed.From
	}
	if parsed.Lines != nil {
		lines = *parsed.Lines
	}
	if parsed.Id == "" || from < 1 || (parsed.Lines != nil && lines < 1) {
		return nil, errHarnessResultReadArgs
	}
	text, untrusted, err := agent.recordedResult(ctx, parsed.Id)
	if errors.Is(err, errHarnessResultReadUnknown) && strings.ContainsAny(strings.TrimSpace(parsed.Id), " /\n") {
		return nil, errHarnessResultReadText
	}
	if err != nil {
		return nil, err
	}
	capByteCount := 0
	if resolution, err := self.harness.modelEntry(ctx, agent.currentModel()); err == nil && resolution != nil && resolution.Entry != nil {
		workingBudget, _ := harnessWorkingBudget(self.harness.settings, resolution.Entry)
		capByteCount = harnessResultCapByteCount(self.harness.settings, workingBudget)
	} else {
		capByteCount = harnessResultCapByteCount(self.harness.settings, 0)
	}
	read := harnessResultLines(agent.run.checkedText(text), from, lines, capByteCount)
	trust := HarnessToolTrusted
	if untrusted {
		trust = HarnessToolUntrusted
	}
	return &HarnessToolResult{Text: read, Trust: trust}, nil
}

// The lines of text from line from, at most lines of them (0 for as many as fit) and at most capByteCount bytes (0 for
// no cap), whole lines where any fits; and, where the cap stops it short, a last line saying where to read on.
func harnessResultLines(text string, from int64, lines int64, capByteCount int) string {
	ends := harnessResultLineEnds(text)
	lineCount := len(ends)
	if int64(lineCount) < from {
		return fmt.Sprintf("[the result has %d lines, none from line %d]", lineCount, from)
	}
	start := 0
	if 1 < from {
		start = ends[from-2]
	}
	end, taken, partial := start, int64(0), false
	for end < len(text) && (lines == 0 || taken < lines) {
		lineEnd := ends[from-1+taken]
		if 0 < capByteCount && capByteCount < lineEnd-start {
			if end == start {
				// one line past the cap: its first bytes
				end, partial = start+harnessCutAtRune(text[start:], capByteCount), true
			}
			break
		}
		end, taken = lineEnd, taken+1
	}
	read := text[start:end]
	if end == len(text) || (0 < lines && taken == lines) {
		return read
	}
	if !strings.HasSuffix(read, "\n") {
		read += "\n"
	}
	if partial {
		return read + fmt.Sprintf("[... line %d is longer than the cap; a narrower call reads the rest of it ...]", from)
	}
	return read + fmt.Sprintf("[... the result has %d lines; from %d reads on ...]", lineCount, from+taken)
}

// The text and trust of the tool result entry id of the agent's run, as its record keeps it.
func (self *harnessAgent) recordedResult(ctx context.Context, id string) (string, bool, error) {
	journal, ok := self.harness.journal.(harnessContextEditJournal)
	if !ok {
		return "", false, errHarnessResultReadUnknown
	}
	path, err := journal.branchPath(self.run.Id(), id)
	if err != nil || len(path) == 0 {
		return "", false, errHarnessResultReadUnknown
	}
	node := path[len(path)-1]
	if node == nil || node.Entry == nil || node.Entry.Id() != id || node.RunId != self.run.Id() || node.AgentId != self.id {
		return "", false, errHarnessResultReadUnknown
	}
	if source, ok := harnessPersonMessageOf(node.Entry); ok && !node.Untrusted && !node.untrustedAccounting {
		return source.text, false, nil
	}
	entry := node.Entry
	if node.released {
		// no call carries it now, so its text is the session's to answer
		texts, ok := journal.(harnessTextJournal)
		if !ok {
			return "", false, errHarnessResultReadUnknown
		}
		if entry, err = texts.nodeEntry(ctx, node.RunId, id); err != nil {
			return "", false, err
		}
	}
	message := entry.Message()
	if message == nil || message.Role() != HarnessPiRoleToolResult || (node.Tool != nil && node.Tool.KeepFalse) {
		return "", false, errHarnessResultReadUnknown
	}
	return message.Text(), node.Untrusted, nil
}
