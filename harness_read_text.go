//go:build !ios_extension && !sidecar_http

// What a model's own call gives it as text (DESIGN-COMPUTE §61.7): a file or a folder of the network, by evs_read and
// evs_list or by read and ls, with the file's own lines or the folder's names first and then what we say of it, and a
// command of bash in an enclave as ur_bash answers one (harness_shell_text.go).
//
//	# The shed
//
//	- one lamp
//	[sidecar] /evs/shed/list.md, 3 lines, version 5 of 2026-11-12. Version 4 took out 6 lines, from "Spare lamps:" on. ...
//
//	a.md
//	old/
//	[sidecar] /evs/shed holds 1 file and 1 folder
//
// The details keep the whole answer, and so does what a script, an edit or a program gets, which reads it by its members. An
// answer that has more to say than this, as that a file waits to be dropped, stays as it is.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Which of them a result is, "" for one whose text is already what the model reads.
const (
	harnessAnswerFile    = "file"
	harnessAnswerFolder  = "folder"
	harnessAnswerHistory = "history"
	harnessAnswerCommand = "command"
	// A write or an edit on a path of /evs.
	harnessAnswerChange = "change"
)

// A result for the model that called for it, after everything that a result goes through.
func (self *harnessAgent) answerText(ctx context.Context, call *HarnessCall, result *HarnessToolResult) string {
	if result.answerKind == "" && result.Trust == HarnessToolUntrusted && call.ToolName() != HarnessToolUrBash {
		self.runMemory(call.run.runId).noteText(harnessTextRead(call.ToolName(), nil, result.Text, true))
	}
	at := strings.IndexByte(result.Text, '{')
	if result.answerKind == "" || at < 0 {
		return result.shownText()
	}
	if result.answerKind == harnessAnswerCommand {
		out := &harnessBashResult{}
		if json.Unmarshal([]byte(result.Text[at:]), out) != nil {
			return result.shownText()
		}
		return result.Text[:at] + out.text()
	}
	if result.answerKind == harnessAnswerHistory {
		if text := self.historyText(ctx, call, result.Text[at:]); text != "" {
			return harnessQuoteOwnLines(result.Text[:at] + text)
		}
		return result.shownText()
	}
	envelope := &harnessDesignEnvelope{}
	if json.Unmarshal([]byte(result.Text[at:]), envelope) != nil || envelope.MarkerBroken {
		return result.shownText()
	}
	if result.answerKind == harnessAnswerChange {
		out := &harnessEvsWriteOut{}
		if json.Unmarshal(envelope.Data, out) != nil {
			return result.shownText()
		}
		if text := out.changeText(); text != "" {
			return result.Text[:at] + harnessOwnLines(text)
		}
		return result.shownText()
	}
	text, notes, guidance := "", "", ""
	if result.answerKind == harnessAnswerFolder {
		out := &harnessEvsListOut{}
		if json.Unmarshal(envelope.Data, out) != nil || slices.ContainsFunc(out.Entries, func(entry *harnessEvsEntryOut) bool { return entry.Held }) {
			return result.shownText()
		}
		text, notes, guidance = out.names(), out.holds(), out.Guidance
	} else {
		out := &harnessEvsReadOut{}
		if json.Unmarshal(envelope.Data, out) != nil || out.Held || out.Encoding != "utf-8" || out.State != "kept" {
			return result.shownText()
		}
		text, guidance = out.Content, out.Guidance
		if result.Trust == HarnessToolUntrusted {
			// the loop's own marks are around the whole of it, and leave none standing inside
			text = harnessWithoutMarks(text)
		}
		notes = self.fileNotes(ctx, call, out, text)
		self.runMemory(call.run.runId).noteText(&harnessReadText{name: out.Path, text: text})
	}
	parts := []string{}
	for _, part := range []string{harnessQuoteOwnLines(text), harnessOwnLines(notes)} {
		if part != "" {
			parts = append(parts, strings.TrimSuffix(part, "\n"))
		}
	}
	if guidance != "" {
		parts = append(parts, harnessOwnLinePrefix+" What its repository says to whoever works in it:", harnessQuoteBelowOwnLine(guidance))
	}
	return result.Text[:at] + strings.Join(parts, "\n")
}

// What there is to say of a file that was read: which it is and at what version, and what a script that reads it is told
// (harness_shell_notes.go). text is what the answer gives of it, without marks. Of a file that the run itself wrote after it
// had read something from outside no line is said, only numbers.
func (self *harnessAgent) fileNotes(ctx context.Context, call *HarnessCall, out *harnessEvsReadOut, text string) string {
	network, settings := self.harness.network, DefaultHarnessShellNoteSettings()
	newest := &harnessFileVersion{version: out.Version, time: out.Time}
	if uint64(len(text)) == out.Size {
		newest.text = &text
	}
	first := harnessVersionText(out.Path, newest)
	places := harnessPlacesOf(ctx, network, self.harness.clock.Now())
	file, err := places.Place("", out.Path)
	if err != nil || out.Version == 0 {
		return first
	}
	ctx, cancel := context.WithTimeout(ctx, settings.Time)
	defer cancel()
	// it takes nothing untrusted, and so nothing of a file whose text is fenced, since what is said here isn't
	look := newHarnessQuietLook(network, self.harness.clock, &harnessShellGuard{network: network, call: call})
	memory := self.runMemory(call.run.runId)
	held := memory.file(places.Path(file.RepoId, file.Path))
	isEdited := held != nil && held.isEdited
	read := look.readOwn(ctx, harnessShellPlace{repoId: file.RepoId, ref: file.Ref, path: file.Path}, out.Version, isEdited)
	if read == nil {
		return first
	}
	seen := &harnessShellSeen{settings: settings, check: call.run.checkedText, reads: []*harnessShellRead{read}}
	if newest := look.readOwn(ctx, read.place, 0, isEdited); newest != nil && !newest.version.Copied && out.Version < newest.version.Version {
		// an older one says what it is
		seen.reads, seen.olderReads = nil, []*harnessOlderRead{{name: out.Path, version: out.Version}}
	}
	noter := &harnessShellNoter{look: look, places: places, seen: seen, stdout: text, agentId: call.AgentId(), memory: memory, isOpened: true}
	files := noter.notes(ctx).files
	if text := seen.check(string(read.content)); newest.text == nil {
		newest.text = &text
		first = harnessVersionText(out.Path, newest)
	}
	if matcher, err := network.ResultMatcher(); err != nil || matcher([]byte(files)) {
		return first
	}
	if strings.Contains(files, first) {
		return files
	}
	return strings.TrimSuffix(first+"\n"+files, "\n")
}

// What a write or an edit did, "" where that isn't known.
func (self *harnessEvsWriteOut) changeText() string {
	switch name := HarnessSanitizeLine(self.Path); {
	case name == "":
		return ""
	case self.QueueId != "":
		return cmp.Or(self.Changed, "changed "+name) + "\nit waits on this device until the network can be reached, with base_queue_id " + self.QueueId + " for your next change of it" +
			map[bool]string{true: ". " + strconv.Itoa(self.QueueCount) + " changes wait in all"}[1 < self.QueueCount]
	case self.Status == harnessEvsUnpushedState && self.Changed != "":
		return self.Changed + "\nit is in your copy of the repository, and not pushed yet"
	case self.Status == harnessEvsUnpushedState:
		return "saved " + name + " in your copy of the repository, and not pushed yet"
	case self.Status != "written" || self.Version == 0:
		return ""
	case self.Changed == "":
		return "saved " + name + ", version " + strconv.FormatUint(self.Version, 10)
	default:
		return self.Changed + "\nit is version " + strconv.FormatUint(self.Version, 10) + " now"
	}
}

// Sets what a write of one file changed apart from the answer's members, as a line of ours: a member's text has its line
// breaks written out. write and edit on a path of the network answer with that line alone. evs_write and evs_delete keep
// their members, by which a signed record of theirs shows who wrote a version (harness_release_writer.go).
func (self *HarnessToolResult) tellChange(toolName string) {
	switch {
	case self.answerKind != "":
		return
	case toolName == "write" || toolName == "edit":
		// one in the workspace has said it in lines already
		if strings.HasPrefix(self.Text, "{") {
			self.answerKind = harnessAnswerChange
		}
		return
	case toolName != HarnessToolEvsWrite && toolName != HarnessToolEvsDelete:
		return
	}
	text, changed, ok := harnessScriptWritten(self, self.Text)
	envelope := &harnessDesignEnvelope{}
	if !ok || json.Unmarshal([]byte(text), envelope) != nil {
		return
	}
	self.Text, self.Details = strings.TrimSuffix(text, "\n"), envelope.Data
	self.note = strings.TrimSpace(strings.TrimPrefix(harnessOwnLines(changed+"\n"+self.note), harnessOwnLinePrefix))
}

func (self *harnessBashResult) text() string {
	end, notes := "stopped at its time limit", []string{}
	if self.ExitCode != nil {
		end = "exit " + strconv.Itoa(*self.ExitCode)
	}
	for _, stream := range []struct {
		name  string
		isCut bool
	}{{"its output", self.StdoutTruncated}, {"what it wrote to standard error", self.StderrTruncated}} {
		if stream.isCut {
			notes = append(notes, "Of "+stream.name+" only the first part stands here")
		}
	}
	return (&harnessPrintedText{Stdout: self.Stdout, Stderr: self.Stderr, End: end, IsEndTold: self.ExitCode == nil || *self.ExitCode != 0, Notes: notes}).text()
}

// The names in a folder, one on a line, a folder's with / at its end.
func (self *harnessEvsListOut) names() string {
	lines := []string{}
	for _, entry := range self.Entries {
		line := HarnessSanitizeLine(entry.Name)
		switch entry.Kind {
		case "file":
		case "directory", "repo":
			line += "/"
		default:
			line += "  (" + entry.Kind + ")"
		}
		if entry.Versioning == EvsVersioningOff {
			line += "  (its older versions aren't kept)"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func (self *harnessEvsListOut) holds() string {
	name, what := HarnessSanitizeLine(self.Path), ""
	switch {
	case self.Path == evsPlaceRoot:
		what = name + " holds " + harnessCounted(len(self.Entries)+self.More, "repository", "repositories")
	case len(self.Entries) == 0 && self.More == 0:
		what = name + " is empty"
	case self.More != 0:
		// whether those are files or folders isn't told
		what = name + " holds " + harnessCounted(len(self.Entries)+self.More, "name", "names")
	default:
		names := []string{}
		for _, entry := range self.Entries {
			name := entry.Name
			if entry.Kind == "directory" {
				name += "/"
			}
			names = append(names, name)
		}
		what = name + " holds " + harnessHolds(names)
	}
	if self.More != 0 {
		what += fmt.Sprintf(", of which %d aren't shown here", self.More)
	}
	if self.Note != "" {
		what += ". It is " + self.Note
	}
	return what
}
