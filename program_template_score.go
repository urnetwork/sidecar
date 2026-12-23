//go:build !ios_extension && !sidecar_http

// The weekly mutation score (DESIGN-COMPUTE §41.16), a ratchet kept in the template's file in the repository. The
// Harness counts it from its own reports and writes the file itself. No agent and no worker says what it is.
package sidecar

import (
	"encoding/json"
	"fmt"
)

// Where the repository keeps the highest score a merged pull request brought it to.
const templateScorePath = ".ur/mutation/score.json"

// The covered mutants of a report and those its tests caught, nil where none was covered.
func templateMutantScore(mutants []templateMutant) *ProgramTemplateMutationScore {
	score := &ProgramTemplateMutationScore{}
	for _, mutant := range mutants {
		switch mutant.Status {
		case "killed":
			score.Killed++
			score.Covered++
		case "survived":
			score.Covered++
		}
	}
	if score.Covered == 0 {
		return nil
	}
	return score
}

// The score of a whole read: every language's mutants together.
func templateReportsScore(reports []*templateMachineReport) *ProgramTemplateMutationScore {
	var whole *ProgramTemplateMutationScore
	for _, report := range reports {
		if report == nil || report.score == nil {
			continue
		}
		if whole == nil {
			whole = &ProgramTemplateMutationScore{}
		}
		whole.Killed += report.score.Killed
		whole.Covered += report.score.Covered
	}
	return whole
}

// The score the repository keeps, nil before the first. A file that doesn't read is no score of zero: the run stops,
// because everything would pass it.
func templateRecordedScore(files map[string]string) (*ProgramTemplateMutationScore, error) {
	text, ok := files[templateScorePath]
	if !ok {
		return nil, nil
	}
	score := &ProgramTemplateMutationScore{}
	if json.Unmarshal([]byte(text), score) != nil || score.Covered == 0 || score.Covered < score.Killed {
		return nil, &templateRunProblem{text: "Check broken: " + templateScorePath + " doesn't hold a score", err: errTemplateReport}
	}
	return score, nil
}

// The file for a score.
func (self ProgramTemplateMutationScore) text() string {
	raw, err := json.MarshalIndent(self, "", "  ")
	if err != nil {
		return ""
	}
	return string(raw) + "\n"
}

// Why a score can't stand under the one the repository keeps, "" where it can.
func (self *ProgramTemplateMutationScore) below(recorded *ProgramTemplateMutationScore) string {
	if recorded == nil {
		return ""
	}
	if self == nil {
		return fmt.Sprintf("mutation score: nothing covered, below the recorded %d%%", recorded.Percent())
	}
	if self.keeps(*recorded) {
		return ""
	}
	return fmt.Sprintf("mutation score %d of %d covered (%d%%) is below the recorded %d of %d (%d%%)",
		self.Killed, self.Covered, self.Percent(), recorded.Killed, recorded.Covered, recorded.Percent())
}
