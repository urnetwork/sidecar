//go:build !ios_extension && !sidecar_http

// The description of an install's pull request (§41.12): the release it installs, what its first run recorded, and how
// the person makes the check hold a merge, which the program never does. The words are the release's and the numbers
// the readers', so nothing a repository or a tool says reaches it.
package sidecar

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// What the readers found on a first run. The run that writes a delivery and the host that checks it each keep one.
type templateBaseline struct {
	// by tool, as the baseline file holds them
	findings map[string][]string
	count    int
	files    map[string]bool
	// a finding whose tool names no file, after which files are not all of them
	unplaced bool
}

// Adds what one check's reader found.
func (self *templateBaseline) add(check ProgramTemplateCheck, findings []string) {
	if self.findings == nil {
		self.findings, self.files = map[string][]string{}, map[string]bool{}
	}
	self.findings[check.Tool] = append(self.findings[check.Tool], findings...)
	self.count += len(findings)
	for _, finding := range findings {
		if name := templateFindingFile(check.Reader, finding); name != "" {
			self.files[name] = true
		} else {
			self.unplaced = true
		}
	}
}

// The baseline file's text.
func (self *templateBaseline) text() (string, error) {
	data, err := json.Marshal(self.findings)
	return string(data) + "\n", err
}

// "214 findings in 31 files", without the files where a tool named none.
func (self *templateBaseline) summary() string {
	plural := func(count int, noun string) string {
		if count == 1 {
			return "1 " + noun
		}
		return fmt.Sprintf("%d %ss", count, noun)
	}
	text := plural(self.count, "finding")
	if 0 < self.count && !self.unplaced {
		text += " in " + plural(len(self.files), "file")
	}
	return text
}

// Where a finding's text names its file: tsc's "file(line,column): " and the reader's own form of a SARIF result.
var (
	templateTscFile = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(.+)\(\d+,\d+\): error `)
	})
	templateSarifFile = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^\S+ (.+):\d+ \S* ?suppressions=\d+$`)
	})
)

// The file a finding is in, or "" where its reader's form names none.
func templateFindingFile(reader, finding string) string {
	switch reader {
	case "paths", "format-diff":
		return finding
	case "diff":
		name, _, _ := strings.Cut(finding, "\n")
		return name
	case "eslint":
		name, _, _ := strings.Cut(finding, " {")
		return name
	case "tsc", "sarif":
		form := templateTscFile()
		if reader == "sarif" {
			form = templateSarifFile()
		}
		if match := form.FindStringSubmatch(finding); match != nil {
			return match[1]
		}
		return ""
	case "golangci", "json", "json-lines", "biome", "pyright", "violations", "deadcode", "cargo":
	default:
		return ""
	}
	var place struct {
		File, Filename, From string
		Pos                  struct{ Filename string }
		Location             struct{ File, Path string }
		Message              json.RawMessage
	}
	// a field of another tool's shape is left empty, and the rest still reads
	_ = json.Unmarshal([]byte(finding), &place)
	var message struct {
		Spans []struct {
			FileName string `json:"file_name"`
		}
	}
	if reader == "cargo" && json.Unmarshal(place.Message, &message) == nil && 0 < len(message.Spans) {
		return message.Spans[0].FileName
	}
	for _, name := range []string{place.Pos.Filename, place.Location.File, place.Location.Path, place.Filename, place.File, place.From} {
		if name != "" {
			return name
		}
	}
	return ""
}

// The check a person can require at their host: the CI gate's one job, and any other template's own.
func (preview *ProgramTemplatePreview) requiredCheck() string {
	if preview.Template == "ci-gate" {
		return templateGateName
	}
	return "ur-" + preview.Template
}

// The description itself.
func (preview *ProgramTemplatePreview) body(baseline *templateBaseline) string {
	goal, _, _ := strings.Cut(strings.TrimPrefix(preview.Instructions, "Goal\n"), "\n")
	text := fmt.Sprintf("%s %s, SHA-256 %s\n\n%s\n\n", preview.Name, preview.Version, preview.Sha256, goal)
	if baseline.count == 0 {
		text += fmt.Sprintf("The checks found nothing here, which `%s` records.\n", preview.Baseline)
	} else {
		text += fmt.Sprintf("%s here already, recorded in `%s` so they hold nothing.\n", baseline.summary(), preview.Baseline)
	}
	if preview.Actions {
		text += fmt.Sprintf("\n`%[1]s` checks every pull request and holds none until you require it. To do that, add `%[1]s` to the required status checks in your own branch protection. This program never changes it.\n", preview.requiredCheck())
		if preview.CodeOwner != "" {
			text += fmt.Sprintf("\n%s is the code owner of the CI, check and test settings. Your host asks for that review once your branch protection requires one from code owners.\n", strings.TrimPrefix(preview.CodeOwner, "@"))
		}
		if slices.ContainsFunc(preview.Checks, ProgramTemplateCheck.canHold) {
			text += fmt.Sprintf("\nWhat it finds is a note on the pull request, and no failure, until you add the line `%s` to `%s`.\n", templateHoldLine, preview.settingsPath())
		}
	}
	return text
}
