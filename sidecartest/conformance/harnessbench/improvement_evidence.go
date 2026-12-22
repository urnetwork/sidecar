// Build a single improver session's evidence (§31.14.1, D-HIMP-11). A typed source supplies only
// bench fixtures, never a person's run or filesystem. Keys and checkers are excluded by path.
// Their contents and the reserve task ids are also checked before any session is started.

package harnessbench

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The original source and the step that selected it. Each step is identified by the bench runner.
type EvidenceFile struct {
	Step string
	Path string
	Text string
}

// One task's private checkers. VerdictLines are the actual checker signatures supplied with the
// committed checker revision. No checker data appears in a session or an error message.
type EvidenceChecker struct {
	HiddenPaths  []string
	Keys         []string
	VerdictLines []string
}

// An immutable tripwire built before the task's first proposal. A missing checker fails closed.
type EvidenceTripwire struct {
	hidden   []string
	keys     []string
	verdicts []string
	reserved []*regexp.Regexp
	heldOut  map[string]bool
}

// The report records which step selected the input, without printing its contents.
type EvidenceStop struct {
	Step   string
	Path   string
	Reason string
}

// A task-local stop. The runner can continue its other tasks after recording the failed step.
func (self *EvidenceStop) Error() string {
	return fmt.Sprintf("stopped %s reading %q: %s", self.Step, self.Path, self.Reason)
}

// Treat whitespace variations and case changes in a log the same as in a checker's verdict.
func evidenceWords(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(text), " "))
}

// Only portable paths relative to the committed snapshot. Never resolve any path on the host.
func evidencePath(name string) bool {
	return name != "." && fs.ValidPath(name) && !strings.ContainsAny(name, "\\:") && strings.IndexFunc(name, unicode.IsControl) < 0
}

// Compile the complete exclusion set, including each checker's particular verdict signatures.
// The held-out names are tokens, so e.g. HB-3 is different from HB-30.
func NewEvidenceTripwire(checkers []EvidenceChecker, heldOut []string) (*EvidenceTripwire, error) {
	invalid := errors.New("incomplete evidence exclusions")
	if len(checkers) == 0 || len(heldOut) == 0 {
		return nil, invalid
	}
	tripwire := &EvidenceTripwire{heldOut: map[string]bool{}}
	for _, checker := range checkers {
		if len(checker.HiddenPaths) == 0 || len(checker.VerdictLines) == 0 {
			return nil, invalid
		}
		for _, name := range checker.HiddenPaths {
			if !evidencePath(name) {
				return nil, invalid
			}
			tripwire.hidden = append(tripwire.hidden, strings.ToLower(name))
		}
		for _, key := range checker.Keys {
			if evidenceWords(key) == "" {
				return nil, invalid
			}
			tripwire.keys = append(tripwire.keys, evidenceWords(key))
		}
		for _, verdict := range checker.VerdictLines {
			if evidenceWords(verdict) == "" {
				return nil, invalid
			}
			tripwire.verdicts = append(tripwire.verdicts, evidenceWords(verdict))
		}
	}
	for _, name := range heldOut {
		key := evidenceWords(name)
		if !hasPin(name) || key == "" || tripwire.heldOut[key] {
			return nil, invalid
		}
		tripwire.heldOut[key] = true
		tripwire.reserved = append(tripwire.reserved, regexp.MustCompile(`(?i)(?:^|[^a-z0-9])`+regexp.QuoteMeta(key)+`(?:$|[^a-z0-9])`))
	}
	return tripwire, nil
}

// Check copied evidence too. A relocated hidden file is still excluded by its final path components.
// Nothing from a failed batch reaches the caller, including earlier files in that batch.
func (self *EvidenceTripwire) Evidence(files []EvidenceFile) ([]EvidenceFile, error) {
	if self == nil || len(self.hidden) == 0 || len(self.verdicts) == 0 || len(self.reserved) == 0 {
		return nil, errors.New("no evidence tripwire")
	}
	var selected []EvidenceFile
	for _, file := range files {
		if !evidencePath(file.Path) || !hasPin(file.Step) || strings.IndexFunc(file.Step, unicode.IsControl) >= 0 {
			return nil, errors.New("invalid source for improver evidence")
		}
		name := strings.ToLower(file.Path)
		if slices.ContainsFunc(self.hidden, func(hidden string) bool {
			return strings.Contains("/"+name+"/", "/"+hidden+"/") || path.Base(hidden) == path.Base(name)
		}) {
			continue
		}
		stop := &EvidenceStop{Step: file.Step, Path: file.Path}
		content := evidenceWords(file.Step + "\n" + file.Path + "\n" + file.Text)
		contains := func(pattern string) bool { return strings.Contains(content, pattern) }
		switch {
		case !utf8.ValidString(file.Text) || strings.ContainsRune(file.Text, 0):
			stop.Reason = "non-text evidence"
		case slices.ContainsFunc(self.keys, contains):
			stop.Reason = "task key"
		case slices.ContainsFunc(self.verdicts, contains):
			stop.Reason = "checker output"
		case slices.ContainsFunc(self.reserved, func(id *regexp.Regexp) bool { return id.MatchString(content) }):
			stop.Reason = "held-out task"
		default:
			selected = append(selected, file)
			continue
		}
		return nil, stop
	}
	return selected, nil
}
