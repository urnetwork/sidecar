package picker

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// Estimate describes a modeled run and single-run success in parts per million.
// Counts records expected resource use and the derivation on a pass.
type Estimate struct {
	SuccessPpm int64  `json:"success_ppm"`
	Counts     Counts `json:"counts"`
}

// Projection binds each input and sensitivity band to the analysis that produced it.
type Projection struct {
	Task        Task     `json:"task"`
	Combination string   `json:"combination"`
	Source      string   `json:"source"`
	Low         Estimate `json:"low"`
	Central     Estimate `json:"central"`
	High        Estimate `json:"high"`
}

// Release is the projections file the signed release manifest pins.
type Release struct {
	Version       string       `json:"version"`
	Analysis      string       `json:"analysis"`
	Baseline      string       `json:"baseline"`
	BaselineName  string       `json:"baseline_name"`
	BaselineSetup Setup        `json:"baseline_setup"`
	PriceDate     string       `json:"price_date"`
	PriceSource   string       `json:"price_source"`
	Rates         Rates        `json:"rates"`
	Models        []Model      `json:"models"`
	Projections   []Projection `json:"projections"`
}

// Table holds only frozen weights, approved projections and measured counts.
// The same inputs yield the same tags without reading a person's sessions.
type Table struct {
	release   Release
	prices    map[string]Model
	projected map[cellId]Projection
	measured  map[cellId]Measurement
	bench     string
}

// NewTable checks the complete public inputs before exposing any multiple.
func NewTable(release Release, results *Results) (*Table, error) {
	if release.Version == "" || release.Analysis == "" || release.BaselineName == "" || !release.BaselineSetup.valid() ||
		!validDate(release.PriceDate) || release.PriceSource == "" || !release.Rates.valid() {
		return nil, errors.New("invalid projections release")
	}
	release.Models = slices.Clone(release.Models)
	release.Projections = slices.Clone(release.Projections)
	table := &Table{release: release, prices: map[string]Model{}, projected: map[cellId]Projection{}, measured: map[cellId]Measurement{}}
	for _, model := range release.Models {
		if model.Id == "" || (Combination{Worker: model.Id}).Id() == "" || table.prices[model.Id].Id != "" ||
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
		id := cellId{Combination: projection.Combination, Task: projection.Task}
		pair, ok := ParseCombination(projection.Combination)
		if !ok || projection.Task.Label() == "" || projection.Source == "" || table.projected[id].Source != "" ||
			(pair.Mentor != "" && (projection.Task == Chat || !allowedPair(table.prices[pair.Worker], table.prices[pair.Mentor]))) {
			return nil, errors.New("invalid projected combination")
		}
		var previous float64
		for _, band := range []Estimate{projection.Low, projection.Central, projection.High} {
			score, err := table.project(pair, band)
			if err != nil || score.Goodput < previous {
				return nil, fmt.Errorf("invalid projection bands for %s", id.Combination)
			}
			previous = score.Goodput
		}
		table.projected[id] = projection
	}
	for id := range table.projected {
		base := table.projected[cellId{Task: id.Task, Combination: release.Baseline}]
		if base.Central.SuccessPpm == 0 {
			return nil, errors.New("missing projected baseline")
		}
		pair, _ := ParseCombination(id.Combination)
		if pair.Mentor != "" {
			worker := table.projected[cellId{Task: id.Task, Combination: pair.Worker}]
			mentor := table.projected[cellId{Task: id.Task, Combination: pair.Mentor}]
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
			table.measured[cellId{Task: cell.Task, Combination: cell.Combination}] = cell
		}
	}
	return table, nil
}

// project uses expected cost per attempt and conditional useful work on success.
func (self *Table) project(pair Combination, input Estimate) (Metrics, error) {
	if input.SuccessPpm < 0 || input.SuccessPpm > 1_000_000 || !input.Counts.Passed ||
		(pair.Mentor == "" && input.Counts.Mentor != (Usage{})) ||
		(pair.Mentor != "" && self.prices[pair.Mentor].Id == "") || (input.SuccessPpm > 0 && input.Counts.Useful.Tokens.raw() == 0) {
		return Metrics{}, errors.New("invalid projection input")
	}
	score, err := self.release.Rates.Score(self.prices[pair.Worker].Price, self.prices[pair.Mentor].Price, []Counts{input.Counts})
	if err != nil {
		return Metrics{}, err
	}
	score.Success = float64(input.SuccessPpm) / 1_000_000
	score.Goodput *= score.Success
	score.Behavioral *= score.Success
	if score.Success == 0 {
		score.MinutesPerPass = 0
		score.NanoUsdPerPass = 0
	} else {
		score.MinutesPerPass /= score.Success
		score.NanoUsdPerPass /= score.Success
	}
	return score, nil
}

// measure applies the device's own release weights to the entire cell.
func (self *Table) measure(pair Combination, cell Measurement) (Metrics, error) {
	counts := make([]Counts, 0, len(cell.Trials))
	for _, trial := range cell.Trials {
		counts = append(counts, trial.Counts)
	}
	return self.release.Rates.Score(self.prices[pair.Worker].Price, self.prices[pair.Mentor].Price, counts)
}

// Tag exposes raw figures even below the recommendation threshold. Only Display goes on a row.
type Tag struct {
	Task        Task    `json:"task"`
	Combination string  `json:"combination"`
	Baseline    string  `json:"baseline"`
	PriceDate   string  `json:"price_date"`
	Source      string  `json:"source,omitempty"`
	Display     string  `json:"display,omitempty"`
	Detail      string  `json:"detail,omitempty"`
	Status      string  `json:"status,omitempty"`
	Projected   bool    `json:"projected"`
	Measured    string  `json:"measured,omitempty"`
	Stale       bool    `json:"stale,omitempty"`
	Disabled    bool    `json:"disabled"`
	Recommended bool    `json:"recommended"`
	Ratio       float64 `json:"ratio"`
	Low         float64 `json:"low,omitempty"`
	High        float64 `json:"high,omitempty"`
	Worker      Metrics `json:"combination_metrics"`
	Reference   Metrics `json:"baseline_metrics"`
}

// Visible keeps the device's own local model listed even at zero success.
func (self Tag) Visible(localDefault bool, showAll bool) bool {
	return !self.Disabled || localDefault || showAll
}

// stale checks both halves and the benchmark revision.
func (self *Table) stale(pair Combination, cell Measurement) bool {
	worker := self.prices[pair.Worker]
	mentor := self.prices[pair.Mentor]
	return cell.Bench != self.bench || worker.changed(cell.Worker) || (cell.Mentor != nil && mentor.changed(*cell.Mentor))
}

// Lookup never combines a measured numerator with a projected denominator.
// A missing release price, including for a mid-release addition, yields no tag.
func (self *Table) Lookup(task Task, id string) Tag {
	result := Tag{Task: task, Combination: id, Baseline: self.release.BaselineName, PriceDate: self.release.PriceDate, Status: "No tag yet"}
	pair, ok := ParseCombination(id)
	if !ok || self.prices[pair.Worker].Id == "" || (pair.Mentor != "" && self.prices[pair.Mentor].Id == "") {
		return result
	}
	key := cellId{Task: task, Combination: id}
	baseline := cellId{Task: task, Combination: self.release.Baseline}
	basePair := Combination{Worker: self.release.Baseline}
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
		result.Stale = self.stale(pair, measured) || self.stale(basePair, base)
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
	result.Detail = detail(result, self.prices[pair.Worker], self.prices[pair.Mentor])
	if result.Worker.Success*2 < result.Reference.Success {
		result.Status = "Not recommended for " + strings.ToLower(task.Label())
		return result
	}
	result.Status = ""
	result.Display = Multiple(result.Ratio)
	result.Recommended = result.Display != ""
	if result.Projected && result.Display != "" {
		result.Display += " · projected"
	}
	return result
}

// detail describes price, success and time using only the row's own numbers.
func detail(tag Tag, worker Model, mentor Model) string {
	current, base := tag.Worker, tag.Reference
	price := base.NanoUsdPerPass / current.NanoUsdPerPass
	behavior := current.Behavioral / base.Behavioral
	line := "More done for what it spends"
	if price > behavior {
		line = "Mostly price"
	}
	if worker.Route == "local" && mentor.Id == "" {
		line = "Free: no charge, electricity only"
	} else {
		if price >= 2 {
			line += fmt.Sprintf(": about 1/%.0f the cost per finished task", math.Floor(price))
		}
		if worker.Route == "local" {
			line += ", the worker local and free"
		}
	}
	if math.Abs(current.Success-base.Success)+1e-12 < 0.05 {
		line += ", similar success"
	} else {
		direction := "more"
		if current.Success < base.Success {
			direction = "fewer"
		}
		line += fmt.Sprintf(", finishes %s, %.0f%% against %.0f%%", direction, current.Success*100, base.Success*100)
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
	for _, model := range []Model{worker, mentor} {
		if model.Route == "plan" {
			return line + " On your " + model.Provider + " plan, no charge per task within its limits."
		}
	}
	return line
}

// Combinations returns the approved ids for one type. A later serving may be
// listed beside its previous measurement, but a new provider supplies no numbers.
func (self *Table) Combinations(task Task) []Combination {
	seen := map[string]bool{}
	var pairs []Combination
	add := func(id cellId) {
		if id.Task != task || id.Combination == self.release.Baseline || seen[id.Combination] {
			return
		}
		if pair, ok := ParseCombination(id.Combination); ok {
			if pair.Worker == self.release.Baseline || pair.Mentor == self.release.Baseline {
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
