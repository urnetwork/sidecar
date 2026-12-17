package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/picker"
)

// Every displayed id, route and disclosure is terminal-safe, including remote names.
func urPickerRowLine(row *sidecar.InferPickerRow) string {
	signed := row.Worker != nil && row.Worker.Signed && (row.Mentor == nil || row.Mentor.Signed)
	name := urModelsName(row.Name, signed)
	tag := row.Tag.Display
	if tag == "" {
		tag = row.Tag.Status
	}
	if row.Disabled != "" {
		tag = row.Disabled
	}
	parts := []string{name, row.Price, row.Privacy}
	if tag != "" {
		parts = append(parts, tag)
	}
	return sidecar.HarnessSanitizeLine(strings.Join(parts, " · "))
}

// The line view and console share the picker rows and their order.
func urPickerLines(view *sidecar.InferPicker) []string {
	lines := []string{view.Title}
	if view.Baseline != "" {
		lines = append(lines, view.Baseline)
	}
	for _, id := range view.Recommendations {
		if row := view.Entry(id); row != nil {
			lines = append(lines, urPickerRowLine(row), "  "+sidecar.HarnessSanitizeLine(row.Why))
		}
	}
	group := ""
	for _, row := range view.Rows {
		if group != row.Group {
			group = row.Group
			lines = append(lines, sidecar.HarnessSanitizeLine(group))
		}
		mark := "  "
		if row.Id == view.Pick {
			mark = "✓ "
		}
		lines = append(lines, mark+urPickerRowLine(row))
	}
	return lines
}

// A detail is always derived from the row's published figures. Show all evidence
// even when the capability gate has removed its multiple from the list.
func urPickerDetail(row *sidecar.InferPickerRow) []string {
	lines := []string{urPickerRowLine(row)}
	tag := row.Tag
	if tag.Detail != "" {
		lines = append(lines, sidecar.HarnessSanitizeLine(tag.Detail))
	}
	if tag.Measured != "" {
		lines = append(lines, fmt.Sprintf("Measured %s · %d tasks, %d rounds each", sidecar.HarnessSanitizeLine(tag.Measured), picker.TaskCount, picker.RoundCount))
		if tag.Stale {
			lines = append(lines, "Measured before a serving or task change. Measuring again.")
		}
	} else if tag.Projected {
		lines = append(lines, fmt.Sprintf("Projected · %s to %s", picker.Multiple(tag.Low), picker.Multiple(tag.High)))
	}
	if tag.Source != "" {
		lines = append(lines, "Source "+sidecar.HarnessSanitizeLine(tag.Source)+" · prices "+sidecar.HarnessSanitizeLine(tag.PriceDate),
			fmt.Sprintf("Finishes %.0f%% against %.0f%% · %.2f minutes per finished task", tag.Worker.Success*100, tag.Reference.Success*100, tag.Worker.MinutesPerPass))
	}
	for _, member := range []*sidecar.InferModelsEntry{row.Worker, row.Mentor} {
		if member != nil {
			lines = append(lines, urModelsListingLines(&sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{member}})...)
		}
	}
	return lines
}

// Explicit task flags and combination details select this view. The normal
// model catalog remains available to callers that request raw entries.
func printUrPicker(cli *urCli, view *sidecar.InferPicker, id string, asJson bool) error {
	var data any = view
	var lines []string
	if id != "" {
		row := view.Entry(id)
		if row == nil {
			return sidecar.ErrInferModelUnknown
		}
		data = row
		lines = urPickerDetail(row)
	} else {
		lines = urPickerLines(view)
	}
	if asJson {
		encoded, err := json.Marshal(data)
		if err != nil {
			return err
		}
		_, err = cli.stdout.Write(sidecar.HarnessJsonTerminalSafe(append(encoded, '\n')))
		return err
	}
	for _, line := range lines {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
	}
	return nil
}
