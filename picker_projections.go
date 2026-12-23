//go:build !ios_extension

// Compare only like evidence, using the release prices frozen in the signed manifest.
package sidecar

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// Describe a modeled run and single-run success in parts per million.
// Counts records expected resource use and the derivation on a pass.
type PickerEstimate struct {
	SuccessPpm int64        `json:"success_ppm"`
	Counts     PickerCounts `json:"counts"`
}

// Bind each input and sensitivity band to the analysis that produced it.
type PickerProjection struct {
	Task        PickerTask     `json:"task"`
	Combination string         `json:"combination"`
	Source      string         `json:"source"`
	Low         PickerEstimate `json:"low"`
	Central     PickerEstimate `json:"central"`
	High        PickerEstimate `json:"high"`
}

// This is the projections file the signed release manifest pins.
type PickerRelease struct {
	Version       string             `json:"version"`
	Analysis      string             `json:"analysis"`
	Baseline      string             `json:"baseline"`
	BaselineName  string             `json:"baseline_name"`
	BaselineSetup PickerSetup        `json:"baseline_setup"`
	PriceDate     string             `json:"price_date"`
	PriceSource   string             `json:"price_source"`
	Rates         PickerRates        `json:"rates"`
	Models        []PickerModel      `json:"models"`
	Projections   []PickerProjection `json:"projections"`
}

// Hold only frozen weights, approved projections and measured counts.
// The same inputs yield the same tags without reading a person's sessions.
type PickerTable struct {
	release   PickerRelease
	prices    map[string]PickerModel
	projected map[pickerCellId]PickerProjection
	measured  map[pickerCellId]PickerMeasurement
	bench     string
}

// Check the complete public inputs before exposing any multiple.
func NewPickerTable(release PickerRelease, results *PickerResults) (*PickerTable, error) {
	if release.Version == "" || release.Analysis == "" || release.BaselineName == "" || !release.BaselineSetup.valid() ||
		!pickerValidDate(release.PriceDate) || release.PriceSource == "" || !release.Rates.valid() {
		return nil, errors.New("invalid projections release")
	}
	release.Models = slices.Clone(release.Models)
	release.Projections = slices.Clone(release.Projections)
	table := &PickerTable{release: release, prices: map[string]PickerModel{}, projected: map[pickerCellId]PickerProjection{}, measured: map[pickerCellId]PickerMeasurement{}}
	for _, model := range release.Models {
		if model.Id == "" || (PickerCombination{Worker: model.Id}).Id() == "" || table.prices[model.Id].Id != "" ||
			model.Provider == "" || model.Serving == "" || !model.eligible() || !model.Price.valid() ||
			(model.Route == "local") != (model.Price.Watts > 0) {
			return nil, errors.New("invalid frozen price")
		}
		table.prices[model.Id] = model
	}
	if table.prices[release.Baseline].Id == "" {
		return nil, errors.New("baseline is unpriced")
	}
	for _, projection := range release.Projections {
		id := pickerCellId{Combination: projection.Combination, Task: projection.Task}
		pair, ok := ParsePickerCombination(projection.Combination)
		if !ok || projection.Task.Label() == "" || projection.Source == "" || table.projected[id].Source != "" ||
			(pair.Mentor != "" && (projection.Task == PickerChat || !pickerAllowedPair(table.prices[pair.Worker], table.prices[pair.Mentor]))) {
			return nil, errors.New("invalid projected combination")
		}
		var previous float64
		for _, band := range []PickerEstimate{projection.Low, projection.Central, projection.High} {
			score, err := table.project(pair, band)
			if err != nil || score.Goodput < previous {
				return nil, fmt.Errorf("invalid projection bands for %s", id.Combination)
			}
			previous = score.Goodput
		}
		table.projected[id] = projection
	}
	for id := range table.projected {
		base := table.projected[pickerCellId{Task: id.Task, Combination: release.Baseline}]
		if base.Central.SuccessPpm == 0 {
			return nil, errors.New("missing projected baseline")
		}
		pair, _ := ParsePickerCombination(id.Combination)
		if pair.Mentor != "" {
			worker := table.projected[pickerCellId{Task: id.Task, Combination: pair.Worker}]
			mentor := table.projected[pickerCellId{Task: id.Task, Combination: pair.Mentor}]
			if worker.Source == "" || mentor.Central.SuccessPpm <= worker.Central.SuccessPpm {
				return nil, errors.New("mentor must have higher success")
			}
		}
	}
	if results != nil {
		if err := results.Validate(); err != nil {
			return nil, err
		}
		table.bench = results.Bench
		for _, cell := range results.Cells {
			cell.Trials = slices.Clone(cell.Trials)
			if cell.Mentor != nil {
				mentor := *cell.Mentor
				cell.Mentor = &mentor
			}
			table.measured[pickerCellId{Task: cell.Task, Combination: cell.Combination}] = cell
		}
	}
	return table, nil
}

// Use expected cost per attempt and conditional useful work on success.
func (self *PickerTable) project(pair PickerCombination, input PickerEstimate) (PickerMetrics, error) {
	if input.SuccessPpm < 0 || input.SuccessPpm > 1_000_000 || !input.Counts.Passed ||
		(pair.Mentor == "" && input.Counts.Mentor != (PickerUsage{})) ||
		(pair.Mentor != "" && self.prices[pair.Mentor].Id == "") || (input.SuccessPpm > 0 && input.Counts.Useful.Tokens.raw() == 0) {
		return PickerMetrics{}, errors.New("invalid projection input")
	}
	return self.release.Rates.score(self.prices[pair.Worker].Price, self.prices[pair.Mentor].Price, []PickerCounts{input.Counts}, float64(input.SuccessPpm)/1_000_000)
}

// Apply the device's own release weights to the entire cell.
func (self *PickerTable) measure(pair PickerCombination, cell PickerMeasurement) (PickerMetrics, error) {
	counts := make([]PickerCounts, 0, len(cell.Trials))
	for _, trial := range cell.Trials {
		counts = append(counts, trial.Counts)
	}
	return self.release.Rates.Score(self.prices[pair.Worker].Price, self.prices[pair.Mentor].Price, counts)
}

// Expose raw figures even below the recommendation threshold. Only Display goes on a row.
type PickerTag struct {
	Task        PickerTask    `json:"task"`
	Combination string        `json:"combination"`
	Baseline    string        `json:"baseline"`
	PriceDate   string        `json:"price_date"`
	Source      string        `json:"source,omitempty"`
	Display     string        `json:"display,omitempty"`
	Detail      string        `json:"detail,omitempty"`
	Status      string        `json:"status,omitempty"`
	Projected   bool          `json:"projected"`
	Measured    string        `json:"measured,omitempty"`
	Stale       bool          `json:"stale,omitempty"`
	Disabled    bool          `json:"disabled"`
	Recommended bool          `json:"recommended"`
	Ratio       float64       `json:"ratio"`
	Low         float64       `json:"low,omitempty"`
	High        float64       `json:"high,omitempty"`
	Worker      PickerMetrics `json:"combination_metrics"`
	Reference   PickerMetrics `json:"baseline_metrics"`
	// What was measured, shown under the detail: its day, tasks and rounds, below the gate its multiple and success too,
	// and what changed since. Empty while the tag is projected.
	Evidence string `json:"evidence,omitempty"`
}

// Keep the device's own local model listed even at zero success.
func (self PickerTag) visible(localDefault bool, showAll bool) bool {
	return !self.Disabled || localDefault || showAll
}

// What changed since the cell was measured, as its mark says it (Q-PICK-17), or empty while the measurement stands. Both
// members count, and the bench's own revision.
func (self *PickerTable) stale(pair PickerCombination, cell PickerMeasurement) string {
	worker := self.prices[pair.Worker]
	mentor := self.prices[pair.Mentor]
	switch {
	case pair.Worker == self.release.Baseline && worker.changed(cell.Worker):
		return self.release.BaselineName + " changed"
	case worker.changed(cell.Worker):
		return worker.changedBy() + " changed this model's serving"
	case cell.Mentor != nil && mentor.changed(*cell.Mentor):
		return mentor.changedBy() + " changed the mentor's serving"
	case cell.Bench != self.bench:
		return "our test tasks changed"
	}
	return ""
}

// Whether the combination finishes some of a type but less than half of what the baseline does, which leaves its row no
// number (§40.9).
func (self *PickerTag) belowGate() bool {
	return self.Worker.Success > 0 && self.Worker.Success*2 < self.Reference.Success
}

// The words under a measured tag's detail. The one place a row below the gate still says its multiple is here.
func (self *PickerTag) evidence(changed string) string {
	settings := DefaultPickerSettings()
	line := "Measured "
	if self.belowGate() && self.Reference.Goodput > 0 {
		line += fmt.Sprintf("%s · finishes %.0f%% against %.0f%% · ", PickerMultiple(self.Worker.Goodput/self.Reference.Goodput), self.Worker.Success*100, self.Reference.Success*100)
	}
	line += fmt.Sprintf("%s · %d tasks, %d rounds each", pickerDay(self.Measured, self.PriceDate), settings.TaskCount, settings.RoundCount)
	if changed != "" {
		line += " · measured before " + changed + "; measuring again"
	}
	return line
}

// The day of the prices the tag counts at, as a person writes it.
func (self *PickerTag) PriceDay() string { return pickerDay(self.PriceDate, self.PriceDate) }

// A bench's day as a person writes it, with its year only where the release's prices are of another.
func pickerDay(date string, priceDate string) string {
	day, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return date
	}
	if strings.HasPrefix(priceDate, day.Format("2006-")) {
		return day.Format("Jan 2")
	}
	return day.Format("Jan 2, 2006")
}

// A cumulative results file can carry old pairs. Only this release's
// catalog and permitted routes may introduce choices on the device.
func (self *PickerTable) supports(pair PickerCombination) bool {
	worker := self.prices[pair.Worker]
	if worker.Id == "" {
		return false
	}
	if pair.Mentor == "" {
		return true
	}
	mentor := self.prices[pair.Mentor]
	return mentor.Id != "" && pickerAllowedPair(worker, mentor)
}

// Never combine a measured numerator with a projected denominator.
// A missing release price, including for a mid-release addition, yields no tag.
func (self *PickerTable) Lookup(task PickerTask, id string) PickerTag {
	result := PickerTag{Task: task, Combination: id, Baseline: self.release.BaselineName, PriceDate: self.release.PriceDate, Status: "No tag yet"}
	pair, ok := ParsePickerCombination(id)
	if !ok || !self.supports(pair) {
		return result
	}
	key := pickerCellId{Task: task, Combination: id}
	baseline := pickerCellId{Task: task, Combination: self.release.Baseline}
	basePair := PickerCombination{Worker: self.release.Baseline}
	measured, found := self.measured[key]
	base, hasBase := self.measured[baseline]
	if found && hasBase {
		worker, err := self.measure(pair, measured)
		if err != nil {
			return result
		}
		reference, err := self.measure(basePair, base)
		if err != nil {
			return result
		}
		result.Worker = worker
		result.Reference = reference
		result.Source = measured.Bench
		result.Measured = measured.Date
		changed := cmp.Or(self.stale(pair, measured), self.stale(basePair, base))
		result.Stale = changed != ""
		result.Evidence = result.evidence(changed)
	} else if projection, ok := self.projected[key]; ok {
		projectedBase := self.projected[baseline]
		result.Worker, _ = self.project(pair, projection.Central)
		result.Reference, _ = self.project(basePair, projectedBase.Central)
		result.Source = projection.Source
		result.Projected = true
		if result.Reference.Goodput > 0 {
			low, _ := self.project(pair, projection.Low)
			high, _ := self.project(pair, projection.High)
			result.Low = low.Goodput / result.Reference.Goodput
			result.High = high.Goodput / result.Reference.Goodput
		}
	} else {
		return result
	}
	if result.Worker.Success == 0 {
		result.Disabled = true
		result.Status = "Can't do " + strings.ToLower(task.Label())
		return result
	}
	if result.Reference.Goodput <= 0 {
		return result
	}
	result.Ratio = result.Worker.Goodput / result.Reference.Goodput
	result.Detail = pickerDetail(result, self.prices[pair.Worker], self.prices[pair.Mentor])
	if result.belowGate() {
		result.Status = "Not recommended for " + strings.ToLower(task.Label())
		return result
	}
	result.Status = ""
	result.Display = PickerMultiple(result.Ratio)
	result.Recommended = result.Display != ""
	if result.Projected && result.Display != "" {
		result.Display += " · projected"
	}
	return result
}

// Describe price, success and time using only the row's own numbers, by the
// fixed rules every surface shows alike (DESIGN-COMPUTE §40.15).
func pickerDetail(tag PickerTag, worker PickerModel, mentor PickerModel) string {
	current, base := tag.Worker, tag.Reference
	price := base.NanoUsdPerPass / current.NanoUsdPerPass
	behavior := current.Behavioral / base.Behavioral
	// The price factor is a token's price alone. The cost of a finished task falls with waste too, and would call a
	// multiple price that comes from spending fewer tokens.
	factor := base.nanoUsdPerToken / current.nanoUsdPerToken
	line := "More done for what it spends"
	if factor >= behavior {
		line = "Mostly price"
	}
	if worker.Route == "local" && mentor.Id == "" {
		line = "Free: no charge, electricity only"
	} else {
		var parts []string
		if worker.Route == "local" {
			parts = append(parts, "the worker local and free")
		}
		if price >= 2 {
			parts = append(parts, fmt.Sprintf("about 1/%.0f the cost per finished task", math.Floor(price)))
		}
		if len(parts) > 0 {
			line += ": " + strings.Join(parts, ", ")
		}
	}
	if math.Abs(current.Success-base.Success)+1e-12 < 0.05 {
		line += ", similar success"
	} else {
		direction := "more"
		if current.Success < base.Success {
			direction = "fewer"
		}
		line += fmt.Sprintf("; finishes %s, %.0f%% against %.0f%%", direction, current.Success*100, base.Success*100)
	}
	ratio := current.MinutesPerPass / base.MinutesPerPass
	switch {
	case ratio <= 0.5:
		line += ", in about half the time"
	case ratio >= 2.5:
		line += fmt.Sprintf(", and takes about %.0f times as long", math.Round(ratio))
	case ratio >= 1.5:
		line += ", and takes about twice as long"
	}
	line += "."
	for _, model := range []PickerModel{worker, mentor} {
		if model.Route == "plan" {
			name := model.Provider
			switch name {
			case "chatgpt":
				name = "ChatGPT"
			case "grok":
				name = "Grok"
			}
			return line + " On your " + name + " plan, no charge per task within its limits."
		}
	}
	return line
}

// Return the approved ids for one type. A later serving may be
// listed beside its previous measurement, but a new provider supplies no numbers.
func (self *PickerTable) combinations(task PickerTask) []PickerCombination {
	seen := map[string]bool{}
	var pairs []PickerCombination
	add := func(id pickerCellId) {
		if id.Task != task || id.Combination == self.release.Baseline || seen[id.Combination] {
			return
		}
		if pair, ok := ParsePickerCombination(id.Combination); ok {
			if pair.Worker == self.release.Baseline || pair.Mentor == self.release.Baseline || !self.supports(pair) {
				return
			}
			pairs = append(pairs, pair)
			seen[id.Combination] = true
		}
	}
	for id := range self.projected {
		add(id)
	}
	for id := range self.measured {
		add(id)
	}
	return pairs
}
