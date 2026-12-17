package harnessbench

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/picker"
)

// Start a new measurement cycle with the last signed counts. No stale row
// disappears while its new runs are incomplete or exceed the release cap.
func ResumeTagBench(bench string, published []picker.Commitment, previous picker.Results) (*TagBench, error) {
	if err := previous.Validate(); err != nil {
		return nil, err
	}
	next, err := NewTagBench(bench, published)
	if err != nil {
		return nil, err
	}
	next.Results.Previous = slices.Clone(previous.Previous)
	if bench == previous.Bench {
		if !slices.Equal(previous.Commitments, published) {
			return nil, errors.New("changed commitments require a new benchmark release")
		}
	} else {
		next.Results.Previous = append(next.Results.Previous, picker.CommitmentSet{Bench: previous.Bench, Commitments: slices.Clone(previous.Commitments)})
	}
	for _, cell := range previous.Cells {
		cell.Trials = slices.Clone(cell.Trials)
		if cell.Mentor != nil {
			copy := *cell.Mentor
			cell.Mentor = &copy
		}
		next.Results.Cells = append(next.Results.Cells, cell)
	}
	if err := next.Results.Validate(); err != nil {
		return nil, err
	}
	return next, nil
}

// Three public files and the release manifest's pin, ready for the owner
// to sign. No task text, solution, checker or private source path is serialized.
type TagPublication struct {
	Projections       []byte
	ProjectionsSha256 string
	Results           []byte
	Report            []byte
}

// Freeze only a complete, valid set of prices and modeled inputs. Both the
// unsigned manifest build and the public release use these exact bytes.
func TagProjections(release picker.Release) ([]byte, string, error) {
	if _, err := picker.NewTable(release, nil); err != nil {
		return nil, "", err
	}
	data, err := json.Marshal(release)
	if err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(data)
	return data, hex.EncodeToString(digest[:]), nil
}

// Publishable counts and recomputed figures share one snapshot. The
// server's --tags takes only Results, never the displayed or projected tag.
func (self *TagBench) Publication(release picker.Release) (*TagPublication, error) {
	if self.SpentNanoUsd < 0 || self.SpentNanoUsd > self.LimitNanoUsd {
		return nil, errors.New("invalid benchmark spend")
	}
	projections, pin, err := TagProjections(release)
	if err != nil {
		return nil, err
	}
	report, err := release.Report(&self.Results, self.SpentNanoUsd)
	if err != nil {
		return nil, err
	}
	counts, err := json.Marshal(self.Results)
	if err != nil {
		return nil, err
	}
	figures, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	return &TagPublication{Projections: projections, ProjectionsSha256: pin, Results: counts, Report: figures}, nil
}
