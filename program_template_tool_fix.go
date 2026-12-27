//go:build !ios_extension && !sidecar_http

// The first part of a run's fix (DESIGN-COMPUTE §41.8, §41.14): the checks' own tools fix what they can before a model
// is asked, each by its check's own command made to write, on a copy of its own. Only their edits of the files whose
// findings the run may fix are kept, within one pull request's findings and lines, none that the guard refuses, and only
// where every check, the whole suite among them, passes on them together. Otherwise the run goes on as if no tool had
// fixed anything.
package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
)

// What a run's workspace does for the tools' own fixes. Its checks take no tree but the base's, the agent's and one
// these two methods made.
type templateToolWorkspace interface {
	// Whether its enclave has tools fix anything.
	toolsFix() bool
	// The tree as the row's own tool leaves it. tree holds the base's text of each file, or an earlier tool's.
	toolFix(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) (map[string]string, error)
	// Holds what follows to the tools' work, or to the base alone for nil.
	toolTree(tree map[string]string) error
}

// An enclave that has a tool write into a copy of a tree, by the command the runner names.
type templateToolGuest interface {
	fixTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) (map[string]string, error)
}

var (
	_ templateToolWorkspace = (*programTemplateRun)(nil)
	_ templateToolGuest     = (*programTemplateNativeRun)(nil)
)

// The command by which a check's tool fixes what that check finds, nil for a tool that fixes nothing. It is the check's
// own command made to write, with the same rules on the same files, and asks for no fix its tool calls unsafe. A command
// in another form than the release's has none. In a sweep only the tools that rewrite code have one, since a deletion waits
// for its outside signal (§41.18).
func templateToolFix(template string, check ProgramTemplateCheck) []string {
	command := check.Command
	if check.Whole || check.step() || len(check.Setup) != 0 || template != "guardrails" && template != "dead-code" {
		return nil
	}
	starts := func(words ...string) bool {
		return len(words) <= len(command) && slices.Equal(command[:len(words)], words)
	}
	with := func(at int, words ...string) []string {
		return slices.Insert(slices.Clone(command), at, words...)
	}
	without := func(words ...string) []string {
		return slices.DeleteFunc(slices.Clone(command), func(word string) bool { return slices.Contains(words, word) })
	}
	if template == "dead-code" && !check.formats() {
		switch {
		case starts("go", "fix", "-diff"):
			return without("-diff")
		case starts("ruff", "check") && slices.ContainsFunc(command, func(word string) bool { return strings.HasPrefix(word, "--select=") }):
			// its modernizers alone, never the unused names it would take out
			rewrites := slices.Clone(command)
			for i, word := range rewrites {
				if strings.HasPrefix(word, "--select=") {
					rewrites[i] = "--select=UP"
				}
			}
			return slices.Insert(rewrites, 2, "--fix", "--no-unsafe-fixes")
		}
		return nil
	}
	switch {
	case starts("gofumpt", "-l"):
		return slices.Concat([]string{"gofumpt", "-w"}, command[2:])
	case starts("golangci-lint", "run"):
		for _, word := range command {
			// a boundary has no fix but a person's
			if only, ok := strings.CutPrefix(word, "--enable-only="); ok && only != "nolintlint" {
				return nil
			}
		}
		return with(2, "--fix")
	case starts("biome", "check"), starts("biome", "format"), starts("biome", "lint"):
		return with(2, "--write")
	case starts("prettier", "--list-different"):
		return slices.Concat([]string{"prettier", "--write"}, command[2:])
	case starts("eslint"):
		return with(1, "--fix")
	case starts("ruff", "check"):
		return with(2, "--fix", "--no-unsafe-fixes")
	case starts("ruff", "format"), starts("black"):
		return without("--check", "--diff")
	case starts("cargo", "fmt", "--", "--check"):
		return []string{"cargo", "fmt"}
	case starts("cargo", "clippy"):
		// machine-applicable suggestions alone, in a copy that is no repository
		return with(2, "--fix", "--allow-no-vcs", "--allow-dirty", "--allow-staged")
	case starts("swiftformat", "--lint"):
		return without("--lint")
	case starts("swiftlint", "lint"):
		return with(2, "--fix")
	case starts("ktfmt", "--dry-run"):
		return without("--dry-run", "--set-exit-if-changed")
	}
	return nil
}

// What the tools fixed by themselves, every check passed on it.
type templateToolWork struct {
	tree    map[string]string
	reports []*templateMachineReport
	// Which of the base's findings are gone, in the run's order, and how many.
	gone  []bool
	fixed int
	// The tools whose edits it holds, each once.
	tools []string
}

// Which files a row's tool may edit and which it may not, by the row's findings.
type templateToolFiles struct {
	asked  map[string]int
	closed map[string]bool
}

// Has the tools fix what they can of the findings the run may fix, whose places in the run's order waits holds. Nil
// where no tool has a fix, none was kept, or a check is worse for them. An error is the end of the run's own authority.
func (self *templateRun) toolWork(ctx context.Context, base, found []*templateMachineReport, observations []templateObservation, waits map[int]bool, skipped, paused map[string]bool, room templateRunRoom) (*templateToolWork, error) {
	workspace, ok := self.work.(templateToolWorkspace)
	if !ok || !workspace.toolsFix() || len(waits) == 0 {
		return nil, nil
	}
	files, counts := self.toolFiles(found, waits, skipped)
	var rows []int
	// a linter's fix comes before the formatter that may have to settle its lines
	for _, formats := range []bool{false, true} {
		for i, check := range self.checks {
			if check.formats() == formats && templateToolFix(self.template.Id, check) != nil {
				rows = append(rows, i)
			}
		}
	}
	work := &templateToolWork{tree: self.guard.base}
	taken := map[string]int{}
	findings, lines := 0, 0
	for _, row := range rows {
		check := self.checks[row]
		mayEdit := func(file string) bool {
			if files[row].closed[file] {
				return false
			}
			if files[row].asked[file] != 0 {
				return true
			}
			_, edited := taken[file]
			return edited && check.formats()
		}
		if len(files[row].asked) == 0 && (len(taken) == 0 || !check.formats()) {
			continue
		}
		left, err := self.toolRow(ctx, workspace, work.tree, check)
		if err != nil {
			if _, _, ended := self.meter(ctx); ended != nil {
				return nil, ended
			}
			// a tool that can't fix leaves its findings to the agent
			continue
		}
		tree := maps.Clone(work.tree)
		for _, file := range slices.Sorted(maps.Keys(left)) {
			if left[file] == work.tree[file] || !mayEdit(file) {
				continue
			}
			if self.guard.takes(file, self.guard.base[file], left[file]) != nil {
				// a formatter rewrote a line with a suppression on it, say: this file is the agent's, the others stay fixed
				continue
			}
			held, edited := taken[file]
			if !edited && room.findings < findings+counts[file] {
				continue
			}
			count := templateEditedLines(self.guard.base[file], left[file], room.lines-lines+held)
			if room.lines < lines-held+count {
				continue
			}
			if !edited {
				findings += counts[file]
			}
			lines += count - held
			tree[file], taken[file] = left[file], count
			if !slices.Contains(work.tools, check.Tool) {
				work.tools = append(work.tools, check.Tool)
			}
		}
		work.tree = tree
	}
	if maps.Equal(work.tree, self.guard.base) || self.guard.review(work.tree) != nil {
		return nil, nil
	}
	if self.leaves != nil {
		if err := self.leaves(self.guard.base, work.tree); errors.Is(err, errTemplateSecret) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	if err := workspace.toolTree(work.tree); err != nil {
		return nil, err
	}
	reports, err := self.read(ctx, work.tree)
	if err == nil && work.passes(self.checks, base, found, reports, observations, waits, skipped, paused) && work.fixed <= room.findings {
		return work, nil
	}
	if _, _, ended := self.meter(ctx); ended != nil {
		return nil, ended
	}
	return nil, workspace.toolTree(nil)
}

// The files of each row's findings, and how many findings a tool may fix in each file, whichever row counts them.
func (self *templateRun) toolFiles(found []*templateMachineReport, waits map[int]bool, skipped map[string]bool) ([]templateToolFiles, map[string]int) {
	files, counts := make([]templateToolFiles, len(found)), map[string]int{}
	index := 0
	for i, report := range found {
		files[i] = templateToolFiles{asked: map[string]int{}, closed: map[string]bool{}}
		active, held := report.withoutPaused(self.checks[i], skipped)
		for _, finding := range held.findings {
			// a paused rule's, or a formatter's of a file that was never formatted: not the run's to change
			files[i].closed[templateFindingFile(self.checks[i].Reader, finding)] = true
		}
		fixes := templateToolFix(self.template.Id, self.checks[i]) != nil
		for _, finding := range active.findings {
			file := templateFindingFile(self.checks[i].Reader, finding)
			switch {
			case !waits[index] || file == "":
				files[i].closed[file] = true
			case fixes:
				files[i].asked[file]++
				counts[file]++
			}
			index++
		}
	}
	for i := range files {
		maps.DeleteFunc(files[i].asked, func(file string, _ int) bool { return files[i].closed[file] })
	}
	return files, counts
}

// One tool's fix, within its check's own time.
func (self *templateRun) toolRow(ctx context.Context, workspace templateToolWorkspace, tree map[string]string, check ProgramTemplateCheck) (map[string]string, error) {
	var left map[string]string
	_, _, err := self.timedRow(ctx, check, 0, func(ctx context.Context, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
		var err error
		left, err = workspace.toolFix(ctx, tree, check, pin, env)
		return nil, 0, err
	})
	return left, err
}

// Whether every check takes the tools' work: nothing new, no test lost, and nothing gone but what the run may fix. It
// notes which findings are gone.
func (self *templateToolWork) passes(checks []ProgramTemplateCheck, base, found, reports []*templateMachineReport, observations []templateObservation, waits map[int]bool, skipped, paused map[string]bool) bool {
	if templateLostTest(base, reports) != nil {
		return false
	}
	counted := make([]*templateMachineReport, len(reports))
	for i, report := range reports {
		counted[i] = report.withoutStillSkipped(base[i])
		before, heldBefore := base[i].withoutPaused(checks[i], paused)
		after, held := counted[i].withoutPaused(checks[i], paused)
		if held.against(heldBefore, nil) != nil || after.against(before, nil) != nil {
			return false
		}
	}
	marked := &templateRunResult{observations: slices.Clone(observations)}
	if marked.markFixed(checks, found, counted, skipped) != nil {
		return false
	}
	self.reports, self.gone, self.fixed = reports, make([]bool, len(observations)), 0
	for i, observation := range marked.observations {
		if self.gone[i] = observation.Fixed; !observation.Fixed {
			continue
		}
		if !waits[i] {
			return false
		}
		self.fixed++
	}
	return self.fixed != 0
}

// See templateToolWorkspace.
func (self *programTemplateRun) toolsFix() bool {
	_, ok := self.private.(templateToolGuest)
	return ok
}

// See templateToolWorkspace. The enclave is told the fixing command by the runner, for a row the release approved, before
// any agent worked there. What a tool adds, removes or changes of a check's own files is no part of its fix.
func (self *programTemplateRun) toolFix(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) (map[string]string, error) {
	command := templateToolFix(self.target.Template, check)
	guest, ok := self.private.(templateToolGuest)
	if !ok || self.retained || self.guard == nil || self.attempts != 0 || self.candidate != nil || command == nil || !self.toolsOwn(tree) {
		return nil, ErrProgramStandingNotCovered
	}
	if err := self.command(ctx, check, pin, env); err != nil {
		return nil, err
	}
	fixing := templateGuestCheck(check)
	fixing.Command = command
	left, err := guest.fixTree(ctx, self.guard.checked(tree, check), fixing, pin, maps.Clone(env))
	if err != nil {
		return nil, err
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, err
	}
	fixed := maps.Clone(tree)
	for file, text := range tree {
		after, stands := left[file]
		if !stands || after == text || self.guard.controlled(file) {
			continue
		}
		if self.tooled == nil {
			self.tooled = map[string]map[string]bool{}
		}
		if self.tooled[file] == nil {
			self.tooled[file] = map[string]bool{}
		}
		fixed[file], self.tooled[file][after] = after, true
	}
	return fixed, nil
}

// Whether each file of a tree reads as in the base, or as a tool left it here.
func (self *programTemplateRun) toolsOwn(tree map[string]string) bool {
	if len(tree) != len(self.guard.base) {
		return false
	}
	for file, text := range tree {
		if before, stands := self.guard.base[file]; !stands || before != text && !self.tooled[file][text] {
			return false
		}
	}
	return true
}

// See templateToolWorkspace.
func (self *programTemplateRun) toolTree(tree map[string]string) error {
	if self.retained || self.guard == nil || tree != nil && (!self.toolsOwn(tree) || self.guard.review(tree) != nil) {
		return ErrProgramStandingNotCovered
	}
	self.source, self.grants, self.candidate = nil, nil, maps.Clone(tree)
	self.witnessed, self.finished = false, false
	return nil
}

// See templateToolGuest. A link is no file of a tool's: what it leads to is edited under its own name.
func (self *programTemplateNativeRun) fixTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) (map[string]string, error) {
	if self.tree == nil || self.agent != nil {
		return nil, ErrProgramStandingNotCovered
	}
	if err := self.lay(ctx, check, pin); err != nil {
		return nil, err
	}
	left, err := self.sandbox.fix(ctx, tree, self.tree, check.Command, env)
	if err != nil {
		return nil, err
	}
	for file := range left {
		if entry, ok := self.tree.entries[file]; ok && entry.CanonMode == EvsGitModeSymlink {
			left[file] = tree[file]
		}
	}
	return left, nil
}
