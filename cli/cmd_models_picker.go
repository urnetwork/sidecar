// Render per-task recommendations and require consent before changing a saved choice.
package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Every displayed id, route and disclosure is terminal-safe, including remote names.
func urPickerRowLine(row *sidecar.InferPickerRow) string {
	if row.Worker != nil && row.Worker.Kind == sidecar.InferCatalogKindAttached && row.Worker.Attached != nil {
		// An offer id opens a task review. Printing it as a combination would suggest it can be saved as a pick.
		parts := urModelsListingLines(&sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{row.Worker}})
		parts = append(parts, row.Price, row.Privacy)
		if row.Tier != row.Worker.Tier {
			parts = append(parts, urModelTierWords(row.Tier))
		}
		if row.Disabled != "" {
			parts = append(parts, row.Disabled)
		}
		return sidecar.HarnessSanitizeLine(strings.Join(parts, " · "))
	}
	signed := row.Worker != nil && row.Worker.Signed && (row.Mentor == nil || row.Mentor.Signed)
	name := urModelsName(row.Name, signed)
	tag := row.Tag.Display
	if tag == "" {
		tag = row.Tag.Status
	}
	if row.Disabled != "" {
		tag = row.Disabled
	}
	parts := []string{name}
	if tier := urModelTierWords(row.Tier); tier != "" {
		parts = append(parts, tier)
	}
	parts = append(parts, row.Price, row.Privacy)
	if row.Id != row.Name {
		parts = append(parts, urModelsName(row.Id, signed))
	}
	if tag != "" {
		parts = append(parts, tag)
	}
	if row.Connect != "" {
		parts = append(parts, "ur plan connect "+row.Connect)
	}
	return sidecar.HarnessSanitizeLine(strings.Join(parts, " · "))
}

// What the check of the row's machines leaves unproven or open (AttestGpuNote), printable; empty for nothing.
func urPickerGpuNotes(row *sidecar.InferPickerRow) string {
	return sidecar.HarnessSanitizeLine(sidecar.AttestGpuNotesText(row.GpuNotes()))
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
	if reviewer := view.Reviewer; reviewer != nil {
		parts := []string{reviewer.Text}
		for _, part := range []string{reviewer.Figure, reviewer.Cost} {
			if part != "" {
				parts = append(parts, part)
			}
		}
		lines = append(lines, sidecar.HarnessSanitizeLine(strings.Join(parts, " · ")))
	}
	group := ""
	for _, row := range urPickerRows(view) {
		if named := urPickerGroup(row); group != named {
			group = named
			lines = append(lines, sidecar.HarnessSanitizeLine(group))
		}
		mark := "  "
		if row.Id == view.Pick {
			mark = "✓ "
		}
		lines = append(lines, mark+urPickerRowLine(row))
		if notes := urPickerGpuNotes(row); notes != "" {
			lines = append(lines, "    "+notes)
		}
	}
	return lines
}

// The rows listed: by their privacy tier, in each as the daemon has them, and none that its tier being off refuses but
// the pick. A daemon that says no tier keeps its own order.
func urPickerRows(view *sidecar.InferPicker) []*sidecar.InferPickerRow {
	rows := slices.DeleteFunc(slices.Clone(view.Rows), func(row *sidecar.InferPickerRow) bool {
		return row.Id != view.Pick && slices.ContainsFunc([]*sidecar.InferModelsEntry{row.Worker, row.Mentor}, func(entry *sidecar.InferModelsEntry) bool {
			return entry != nil && entry.RefusedBy == sidecar.ComputeModelRuleTier
		})
	})
	if !slices.ContainsFunc(rows, func(row *sidecar.InferPickerRow) bool { return row.Tier.Valid() }) {
		return rows
	}
	rank := func(row *sidecar.InferPickerRow) int {
		if i := slices.Index(sidecar.ModelTiersAll(), row.Tier); 0 <= i {
			return i
		}
		return len(sidecar.ModelTiersAll())
	}
	slices.SortStableFunc(rows, func(a *sidecar.InferPickerRow, b *sidecar.InferPickerRow) int { return cmp.Compare(rank(a), rank(b)) })
	return rows
}

// The heading a row stands under: its tier, or for a row with none where it runs.
func urPickerGroup(row *sidecar.InferPickerRow) string {
	if tier := urModelTierWords(row.Tier); tier != "" {
		return tier
	}
	return row.Group
}

// A detail is always derived from the row's published figures. Show all evidence
// even when the capability gate has removed its multiple from the list.
func urPickerDetail(row *sidecar.InferPickerRow) []string {
	lines := []string{urPickerRowLine(row)}
	if row.Worker != nil && row.Worker.Kind == sidecar.InferCatalogKindAttached {
		return lines
	}
	if suggestion := row.SuggestedMentor; suggestion != nil {
		if suggestion.Combination != "" {
			lines = append(lines, "Suggested mentor · "+sidecar.HarnessSanitizeLine(suggestion.Combination))
		}
		lines = append(lines, sidecar.HarnessSanitizeLine(suggestion.Reason))
		if suggestion.Tests != "" {
			lines = append(lines, sidecar.HarnessSanitizeLine(suggestion.Tests))
		}
	}
	tag := row.Tag
	if tag.Detail != "" {
		lines = append(lines, sidecar.HarnessSanitizeLine(tag.Detail))
	}
	if tag.Evidence != "" {
		lines = append(lines, sidecar.HarnessSanitizeLine(tag.Evidence))
	} else if tag.Projected {
		lines = append(lines, fmt.Sprintf("Projected · %s to %s", sidecar.PickerMultiple(tag.Low), sidecar.PickerMultiple(tag.High)))
	}
	if tag.Source != "" {
		lines = append(lines, sidecar.HarnessSanitizeLine("Prices of "+tag.PriceDay()+" · Source "+tag.Source),
			sidecar.HarnessSanitizeLine(fmt.Sprintf("Finishes %.0f%% of %s, against %.0f%% for %s alone · %.2f against %.2f minutes per finished task", tag.Worker.Success*100,
				strings.ToLower(tag.Task.Label()), tag.Reference.Success*100, tag.Baseline, tag.Worker.MinutesPerPass, tag.Reference.MinutesPerPass)),
			fmt.Sprintf("Cost per finished task $%.6f against $%.6f", tag.Worker.NanoUsdPerPass/1e9, tag.Reference.NanoUsdPerPass/1e9))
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

// A single terminal-confirmed worker and companion for a newly opened run.
// The ordinary model flag is still a plain model unless it names both.
type urHarnessCombination struct {
	pair         sidecar.PickerCombination
	acknowledged bool
}

// Check the live host row before any console takes over the terminal. The
// choice applies to one new run, without writing the member's task defaults.
func (self *urCli) harnessCombination(ctx context.Context, network string, task string, model string) (*urHarnessCombination, error) {
	if task != "" && sidecar.PickerTask(task).Label() == "" {
		return nil, sidecar.ErrModelsKeyInvalid
	}
	if !strings.Contains(model, "+") {
		return nil, nil
	}
	pair, ok := sidecar.ParsePickerCombination(model)
	if !ok || task == "" || task == string(sidecar.PickerChat) || pair.Mentor == "" {
		return nil, sidecar.ErrInferPickRequired
	}
	// every row, since the person may name one the picker hides for the task type
	request := &sidecar.DaemonModelsListParams{Network: network, InferModelsFilter: sidecar.InferModelsFilter{Task: task, All: true}}
	listing := &sidecar.InferModelsListing{}
	if err := self.callDaemon(ctx, sidecar.DaemonMethodModelsList, request, false, listing); err != nil {
		return nil, err
	}
	if listing.Picker == nil || string(listing.Picker.Task) != task {
		return nil, sidecar.ErrInferPickRequired
	}
	row := listing.Picker.Entry(model)
	if row == nil || !row.Nameable() || row.Worker == nil || row.Mentor == nil || row.Role != pair.Role {
		return nil, sidecar.ErrInferPickRequired
	}
	lines := append(urPickerDetail(row), "Use this combination for the new run?")
	for i, line := range lines {
		lines[i] = sidecar.HarnessSanitizeLine(line)
	}
	confirmed, err := confirmOnTty(self, strings.Join(lines, "\n"))
	if err != nil {
		return nil, err
	}
	if !confirmed {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	return &urHarnessCombination{pair: pair, acknowledged: row.Acknowledge}, nil
}

// A mentor and a fallback have different permissions. Never populate both.
func (self *urHarnessCombination) apply(params *sidecar.HarnessAgentParams) {
	if self == nil {
		return
	}
	params.Model = self.pair.Worker
	if self.pair.Role == "mentor" {
		params.Mentor = self.pair.Mentor
		params.MentorLabelAcknowledged = self.acknowledged
	} else {
		params.Fallback = self.pair.Mentor
	}
}
