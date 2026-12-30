// Draw and navigate the session’s model choices without admitting prompt text.
package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The immutable CN18 view sent to the frame renderer. Input replaces the
// snapshot, so a later key cannot move a highlight already being painted.
type urHarnessConsolePicker struct {
	view      *sidecar.InferPicker
	all       bool
	index     int
	confirm   string
	presented bool
}

// Install a host reply only in the lifetime and pill that requested it.
func (self *urHarnessConsoleInputView) installPicker(view *sidecar.InferPicker, all bool) {
	self.takeover = urHarnessConsoleTakeover{pill: self.activePill}
	// A recommendation repeats a real row with a distinct selection identity.
	// Keep the source view intact for other clients of the listing.
	display := *view
	display.Rows = nil
	selected := -1
	add := func(row *sidecar.InferPickerRow, subject string) {
		id := urHarnessConsoleChoiceId{subject: subject, choice: row.Id}
		if row.Id == view.Pick && selected < 0 {
			selected = len(display.Rows)
		}
		display.Rows = append(display.Rows, row)
		self.takeover.rows = append(self.takeover.rows, urHarnessConsoleChoice{id: id, text: urPickerRowLine(row), disabled: row.Disabled != ""})
	}
	for _, id := range view.Recommendations {
		if original := view.Entry(id); original != nil && original.Disabled == "" {
			row := *original
			row.Group = "Recommended"
			add(&row, "recommended:"+string(view.Task))
		}
	}
	// the same rows as ur models lists, under the same headings (DESIGN-COMPUTE 59.3)
	for _, original := range urPickerRows(view) {
		row := *original
		row.Group = urPickerGroup(original)
		add(&row, string(view.Task))
	}
	selected = max(0, selected)
	self.takeover.rows = append(self.takeover.rows, urHarnessConsoleChoice{id: urHarnessConsoleChoiceId{subject: "filter", choice: "show_all"}, text: "Show all"})
	self.takeover.initial = self.takeover.rows[selected].id
	self.selection = self.takeover.initial
	self.frame.picker = &urHarnessConsolePicker{view: &display, all: all, index: selected}
}

// Horizontal navigation changes the displayed type. No choice is persisted on movement.
func (self *urHarnessConsoleInputView) pickerTask(direction int) urHarnessConsoleIntent {
	if len(self.activeTakeoverRows()) == 0 {
		return urHarnessConsoleIntent{}
	}
	tasks := sidecar.PickerTasks()
	index := slices.Index(tasks, self.frame.picker.view.Task)
	if index < 0 {
		return urHarnessConsoleIntent{}
	}
	intent := self.request(urHarnessIntentChoose)
	intent.target = urHarnessConsoleChoiceId{subject: "model-task", choice: string(tasks[(index+direction+len(tasks))%len(tasks)])}
	return intent
}

// Handle Model-pill intents on the session owner's daemon connection. Enter can
// only save a choice. Sending a prompt remains a separate gesture in prompt focus.
func (self *urHarnessConsoleInputView) pickerIntent(ctx context.Context, cli *urCli, network string, task sidecar.PickerTask, intent urHarnessConsoleIntent) error {
	if self.lifetime == nil || self.lifetime.closed || self.lifetime != intent.lifetime || self.focus != urHarnessFocusTakeover {
		return nil
	}
	all := false
	if intent.kind == urHarnessIntentOpenPill {
		if intent.target != self.activePill {
			return nil
		}
		if task == "" {
			task = sidecar.PickerChat
		}
	} else {
		current := self.frame.picker
		if intent.kind != urHarnessIntentChoose || current == nil || len(self.activeTakeoverRows()) == 0 {
			return nil
		}
		task = current.view.Task
		all = current.all
		switch {
		case intent.target.subject == "model-task":
			task = sidecar.PickerTask(intent.target.choice)
		case intent.target != self.selection:
			return nil
		case intent.target.subject == "filter" && intent.target.choice == "show_all":
			all = !all
		case intent.target.subject != string(task) && intent.target.subject != "recommended:"+string(task):
			return nil
		default:
			row := current.view.Entry(intent.target.choice)
			if row == nil || row.Disabled != "" {
				return nil
			}
			if row.Acknowledge && current.confirm != row.Id {
				copy := *current
				copy.confirm = row.Id
				copy.presented = false
				self.frame.picker = &copy
				return nil
			}
			if row.Acknowledge && !current.presented {
				return nil
			}
			params := &sidecar.DaemonModelsSetParams{Network: network, InferModelsChange: sidecar.InferModelsChange{Picks: map[string]string{string(task): row.Id}, AcknowledgePair: row.Acknowledge}}
			if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsSet, params, true, &sidecar.InferModelsSettings{}); err != nil {
				return err
			}
			self.prompt()
			return nil
		}
	}
	if task.Label() == "" {
		return sidecar.ErrModelsKeyInvalid
	}
	request := &sidecar.DaemonModelsListParams{Network: network, InferModelsFilter: sidecar.InferModelsFilter{Task: string(task), All: all}}
	listing := &sidecar.InferModelsListing{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsList, request, false, listing); err != nil {
		return err
	}
	if listing.Picker == nil || listing.Picker.Task != task {
		return sidecar.ErrInferPickRequired
	}
	self.installPicker(listing.Picker, all)
	return nil
}

// Keep a projected multiple together with its qualifier when the price or
// the two model names would push it off the edge. At very small widths show
// the qualifier alone. An unavailable row never advertises a multiple: past the
// edge its reason comes right after its name, ahead of what no longer matters.
func urHarnessPickerLine(row *sidecar.InferPickerRow, columns int) string {
	line := urPickerRowLine(row)
	prefix := row.Group + " · "
	if row.Group == urModelTierWords(row.Tier) {
		// the heading is the pill, which stands on the row once
		line = strings.Replace(line, " · "+row.Group, "", 1)
	}
	tag := row.Tag.Display
	if urHarnessConsoleColumns(prefix+line) <= columns {
		return prefix + line
	}
	if row.Disabled != "" {
		at := strings.LastIndex(line, " · "+sidecar.HarnessSanitizeLine(row.Disabled))
		if at < 0 {
			return prefix + line
		}
		name, others, found := strings.Cut(line[:at], " · ")
		if !found {
			return prefix + line
		}
		return prefix + name + line[at:] + " · " + others
	}
	if tag == "" {
		return prefix + line
	}
	line = strings.TrimSuffix(line, " · "+tag)
	if row.Free {
		prefix = "Local · free · "
		line = strings.Replace(line, " · Local · free", "", 1)
	} else if urHarnessConsoleColumns(prefix+tag) >= columns {
		prefix = ""
	}
	if urHarnessConsoleColumns(prefix+tag) > columns {
		if row.Tag.Projected {
			return prefix + "projected · " + line
		}
		return prefix + line
	}
	return prefix + tag + " · " + line
}

// What the picker says of the highlighted row under the list: its detail, what was measured and what the check of its
// machines leaves unproven, or why it can't be picked.
func urHarnessPickerFoot(row *sidecar.InferPickerRow) string {
	if row.Disabled != "" {
		return row.Disabled
	}
	lines := slices.DeleteFunc([]string{row.Tag.Detail, row.Tag.Evidence, urPickerGpuNotes(row)}, func(line string) bool { return line == "" })
	return strings.Join(lines, "\n")
}

// The rows the longest of these needs at that width, one at least and most at most, so that a narrow window still says how
// much a row finishes and the list keeps its height as the highlight moves.
func (self *urHarnessConsolePicker) footRows(columns int, most int) int {
	rows := 1
	for _, row := range self.view.Rows {
		rows = max(rows, len(urHarnessConsoleWrap(urHarnessPickerFoot(row), max(1, columns-1))))
	}
	return max(1, min(rows, most))
}

// Reserve space for the current row's check and strength. A clipped list
// follows the highlight, with Show all as the last selectable row.
func (self *urHarnessConsolePicker) layout(size urHarnessConsoleSize) urHarnessConsoleLayout {
	result := urHarnessConsoleLayout{rows: make([]string, max(0, size.rows)), cursorRow: 1, cursorColumn: 1}
	if size.rows < 1 || size.columns < 1 {
		return result
	}
	write := func(index int, line string, highlight bool) {
		if index < 0 || index >= len(result.rows) {
			return
		}
		line = urHarnessConsoleClip(sidecar.HarnessSanitizeLine(line), max(1, size.columns-1))
		if highlight {
			line = "\x1b[1;36m" + line + "\x1b[0m"
		}
		result.rows[index] = line
	}
	view := self.view
	write(0, "For  ‹ "+view.Task.Label()+" ›  ·  ← → type  ↑ ↓ select  Esc prompt", false)
	if size.rows >= 4 {
		title := view.Title
		if view.Baseline != "" {
			title += " · " + view.Baseline
		}
		if view.RemoteUnavailable != "" {
			title += " · no remote model: " + view.RemoteUnavailable
		}
		write(1, title, false)
	}
	top := 1
	if size.rows >= 4 {
		top = 2
	}
	bottom := size.rows
	if size.rows >= 5 {
		bottom -= self.footRows(size.columns, (size.rows-top-1)/3) + 1
	}
	selected := min(max(self.index, 0), len(view.Rows))
	offset := max(0, selected-(bottom-top)+1)
	for i := offset; i <= len(view.Rows) && top+i-offset < bottom; i++ {
		line := fmt.Sprintf("Show all · %t", self.all)
		local := false
		if i < len(view.Rows) {
			row := view.Rows[i]
			line = urHarnessPickerLine(row, max(0, size.columns-3))
			if row.Group == "Recommended" && row.Why != "" {
				line += " · " + row.Why
			}
			local = row.Local
		}
		marker := "  "
		if i == selected {
			marker = "› "
			result.cursorRow = top + i - offset + 1
		}
		write(top+i-offset, marker+line, local)
	}
	if bottom < size.rows && selected < len(view.Rows) {
		row := view.Rows[selected]
		detail := urHarnessPickerFoot(row)
		if self.confirm != "" {
			detail = "Enter again to accept · " + row.Privacy
			if notes := urPickerGpuNotes(row); notes != "" {
				detail += "\n" + notes
			}
		}
		foot := urHarnessConsoleWrap(detail, max(1, size.columns-1))
		for i := range min(len(foot), size.rows-1-bottom) {
			write(bottom+i, foot[i], false)
		}
		var sleeves []string
		for _, member := range []*sidecar.InferModelsEntry{row.Worker, row.Mentor} {
			if member == nil {
				continue
			}
			source := "by default"
			if member.Measured {
				source = "measured " + member.MeasuredOn
			}
			sleeves = append(sleeves, string(member.HarnessStrength)+" harness · "+source)
		}
		write(size.rows-1, strings.Join(sleeves, " | "), false)
	}
	return result
}

// Approve only after the complete disclosure has been presented in the live
// takeover. A pasted second Enter or a clipped frame cannot approve a pair.
func (self *urHarnessConsoleInputView) pickerLayout(size urHarnessConsoleSize) urHarnessConsoleLayout {
	current := self.frame.picker
	if current.confirm == "" {
		return current.layout(size)
	}
	frame := urHarnessConsoleLayout{rows: make([]string, max(0, size.rows)), cursorRow: 1, cursorColumn: 1}
	width := max(1, size.columns-1)
	row := current.view.Entry(current.confirm)
	var lines []string
	if row != nil {
		lines = append(lines, urPickerRowLine(row))
		for _, member := range []*sidecar.InferModelsEntry{row.Worker, row.Mentor} {
			if member == nil {
				continue
			}
			line := member.Name + " · " + string(member.Label)
			if member.DisclosureLine != "" {
				line += " · " + member.DisclosureLine
			}
			lines = append(lines, sidecar.HarnessSanitizeLine(line))
		}
		if notes := urPickerGpuNotes(row); notes != "" {
			lines = append(lines, notes)
		}
		lines = append(lines, "Enter to accept · Esc to cancel")
	}
	wrapped := urHarnessConsoleWrap(strings.Join(lines, "\n"), width)
	next := *current
	next.presented = row != nil && size.columns > 2 && len(wrapped) <= size.rows
	if next.presented {
		copy(frame.rows, wrapped)
		frame.cursorRow = len(wrapped)
	} else if size.rows > 0 {
		frame.rows[0] = urHarnessConsoleClip("Enlarge the window for the full disclosure or press Esc.", width)
	}
	self.frame.picker = &next
	return frame
}
