//go:build !ios_extension && !sidecar_http

// The outside signals of a dead-code sweep (DESIGN-COMPUTE §41.18). A finder's word deletes nothing: each finding is
// held against what the repository itself says of the name before the agent may see it.
//
//	signal    a flag the name stood behind that a commit removed, a deprecation written at its declaration, or the
//	          owner's own word
//	entry     a linker directive, an exported or preserved symbol, or the name spelled in a string: somebody outside
//	          the code may call it, so it stays whatever the finder says
//	public    a name others can import goes only where the language's API check read the work and calls it no break
//	codemod   a rewrite of a deprecated call deletes nothing of its own and needs none of these
//
// What has no signal is left where it is and asked of its owner. The same rules measure the finished work again, so an
// agent that deletes one anyway is refused.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// What a sweep knows of one finding before anything is changed.
type templateSweepItem struct {
	symbol string
	file   string
	line   int
	// A rewrite, no deletion.
	codemod bool
	// The outside signal in words, "" for none.
	signal     string
	flag       bool
	deprecated bool
	owner      bool
	// Why it stays although nothing in the code calls it, "" where nothing says so.
	entry  string
	public bool
	// Its fix is a change to a file the program leaves to the person: a manifest, a lockfile, the checks' own.
	held bool
}

// Whether the agent may delete it.
func (self *templateSweepItem) open(api bool) bool {
	return !self.held && (self.codemod || self.symbol != "" && self.entry == "" && self.signal != "" && (!self.public || api))
}

// How a question ends whose yes is the owner's word that a name may go. No other question's yes is one.
const templateRemoveQuestion = " Remove it?"

// The question its owner reads.
func (self *templateSweepItem) question(rule string) string {
	name := cmp.Or(self.symbol, "this")
	switch {
	case self.held:
		return fmt.Sprintf("%s would change %s, which this program leaves to you. Change it?", rule, self.file)
	case self.entry != "":
		return fmt.Sprintf("%s finds no use of %s, but %s. Is it still used?", rule, name, self.entry)
	case self.public && self.signal != "":
		return fmt.Sprintf("%s finds no use of %s, and %s, but others can import it."+templateRemoveQuestion, rule, name, self.signal)
	}
	return fmt.Sprintf("%s finds no use of %s, and nothing outside the code says it is gone."+templateRemoveQuestion, rule, name)
}

// The forms a sweep reads names from.
var (
	templateQuotedName = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile("['`\"]([^'`\" ]+)['`\"]")
	})
	templateFirstName = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:func|const|var|type|field|method)\s+(?:\([^)]*\)\.)?([A-Za-z_]\w*)\s+is unused`)
	})
	// A declaration's own name, in the languages the finders read.
	templateDeclaredName = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:func|function|fn|def|class|const|let|var|val|fun|struct|enum|type|trait|interface|mod|static|protocol|object)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)`)
	})
	templateWord = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`[A-Za-z_][\w-]*`)
	})
	// A file that says which flags there are, by its name.
	templateFlagFile = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?i)(^|[/._-])(feature[_-]?)?(flags?|toggles?|features)([._-]|$)`)
	})
	templateDeprecation = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\bDeprecated: |@deprecated\b|#\[deprecated\b|@available\([^)]*\bdeprecated\b|@Deprecated\b|@(?:\w+\.)?deprecated\(`)
	})
)

// The tools whose findings are rewrites: a deprecated call's new form, or a manifest the toolchain itself recomputes.
func templateCodemod(check ProgramTemplateCheck, rule string) bool {
	return check.Reader == "diff" || rule == "SA1019" || rule == "TID251" || strings.HasPrefix(rule, "UP") || strings.HasSuffix(rule, "no-deprecated")
}

// The name, file and line of one finding, read from the tool's own form and, where it names a line alone, from the
// declaration on it.
func templateSweepItemOf(check ProgramTemplateCheck, finding string, files map[string]string) *templateSweepItem {
	rule, place := templateFindingPlace(check, finding)
	item := &templateSweepItem{file: place, codemod: templateCodemod(check, rule)}
	if at := strings.LastIndexByte(place, ':'); at >= 0 {
		if line, err := strconv.Atoi(place[at+1:]); err == nil {
			item.file, item.line = place[:at], line
		}
	}
	switch check.Reader {
	case "deadcode":
		_, name, _ := strings.Cut(finding, "unreachable func: ")
		name, _, _ = strings.Cut(name, `"`)
		// a method is named by its type
		item.symbol = name[strings.LastIndexByte(name, '.')+1:]
	case "diff":
		item.file, _, _ = strings.Cut(finding, "\n")
	case "knip":
		file, rest, _ := strings.Cut(finding, " ")
		item.file = file
		if rest == "files" {
			item.symbol = strings.TrimSuffix(path.Base(file), path.Ext(file))
			break
		}
		if start := strings.IndexByte(rest, '{'); start >= 0 {
			var named struct {
				Name string
				Line int
			}
			if json.Unmarshal([]byte(rest[start:]), &named) == nil {
				item.symbol, item.line = named.Name, named.Line
			}
		}
	default:
		if match := templateQuotedName().FindStringSubmatch(templateFindingText(finding)); match != nil {
			item.symbol = match[1]
		} else if match := templateFirstName().FindStringSubmatch(finding); match != nil {
			item.symbol = match[1]
		}
	}
	if lines := strings.Split(files[item.file], "\n"); item.symbol == "" && 0 < item.line && item.line <= len(lines) {
		if match := templateDeclaredName().FindStringSubmatch(lines[item.line-1]); match != nil {
			item.symbol = match[1]
		}
	}
	return item
}

// Where a name is declared.
type templateDeclaration struct {
	file  string
	lines []string
	line  int
}

// Finds the declaration a finding names: its own line first, then the first line of its file that declares the name.
func templateDeclarationOf(item *templateSweepItem, files map[string]string) *templateDeclaration {
	text, ok := files[item.file]
	if !ok || item.symbol == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	if 0 < item.line && item.line <= len(lines) && templateNames(lines[item.line-1], item.symbol) {
		return &templateDeclaration{file: item.file, lines: lines, line: item.line - 1}
	}
	for i, line := range lines {
		if match := templateDeclaredName().FindStringSubmatch(line); match != nil && match[1] == item.symbol {
			return &templateDeclaration{file: item.file, lines: lines, line: i}
		}
	}
	return nil
}

// The comments and attributes right above a declaration, and its own line.
func (self *templateDeclaration) head() string {
	start := self.line
	for start > 0 {
		above := strings.TrimSpace(self.lines[start-1])
		if above == "" || !slices.ContainsFunc([]string{"//", "#", "/*", "*", "@", "///"}, func(mark string) bool { return strings.HasPrefix(above, mark) }) && !strings.HasSuffix(above, "*/") {
			break
		}
		start--
	}
	return strings.Join(self.lines[start:self.line+1], "\n")
}

// Whether text has the name as a word of its own.
func templateNames(text, name string) bool {
	for rest := text; name != ""; {
		at := strings.Index(rest, name)
		if at < 0 {
			return false
		}
		before, after := rest[:at], rest[at+len(name):]
		if !templateWordEnd(before, true) && !templateWordEnd(after, false) {
			return true
		}
		rest = after
	}
	return false
}

// Whether the text's last or first rune belongs to a word.
func templateWordEnd(text string, last bool) bool {
	runes := []rune(text)
	if len(runes) == 0 {
		return false
	}
	letter := runes[0]
	if last {
		letter = runes[len(runes)-1]
	}
	return letter == '_' || unicode.IsLetter(letter) || unicode.IsDigit(letter)
}

// A name without its case and marks, so legacyCart is legacy-cart.
func templateFolded(name string) string {
	return strings.Map(func(letter rune) rune {
		if letter == '_' || letter == '-' || letter == '.' {
			return -1
		}
		return unicode.ToLower(letter)
	}, name)
}

// Why somebody outside the code may still enter the name, "" where nothing says so.
func templateEntry(item *templateSweepItem, declaration *templateDeclaration, files map[string]string) string {
	if declaration != nil {
		head := declaration.head()
		for mark, why := range map[string]string{
			"//go:linkname " + item.symbol: "a linker directive enters it",
			"//export " + item.symbol:      "it is exported to C",
			"#[no_mangle]":                 "it keeps its name for a linker",
			"#[unsafe(no_mangle)]":         "it keeps its name for a linker",
			"#[export_name":                "it is exported under a name of its own",
			"@objc":                        "Objective-C can call it",
			"@JvmStatic":                   "Java can call it",
			"@_cdecl":                      "C can call it",
		} {
			if strings.Contains(head, mark) {
				return why
			}
		}
	}
	// a linker directive may stand anywhere in the package, and reflection names it in a string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		text := files[name]
		if templateVendored(name) || !strings.Contains(text, item.symbol) {
			continue
		}
		if path.Ext(name) == ".go" && templateLinked(text, item.symbol) {
			return "a linker directive enters it"
		}
		if len(item.symbol) > 2 && (strings.Contains(text, `"`+item.symbol+`"`) || strings.Contains(text, `'`+item.symbol+`'`)) && templateLanguageOf(name) != "" {
			return "its name is in a string at " + name
		}
	}
	return ""
}

// Whether a linker directive of a Go file names symbol, as its own name or as another package's.
func templateLinked(text, symbol string) bool {
	for line := range strings.Lines(text) {
		if directive, ok := strings.CutPrefix(line, "//go:linkname"); ok && templateNames(directive, symbol) {
			return true
		}
	}
	return false
}

// The language of a source file, "" for any other.
func templateLanguageOf(name string) string {
	languages := templateLanguages(map[string]string{path.Base(name): ""})
	if len(languages) == 0 || path.Ext(name) == ".toml" || path.Ext(name) == ".json" || path.Ext(name) == ".mod" {
		return ""
	}
	return languages[0]
}

// Whether others can import the name. A form it can't tell is public.
func templatePublic(item *templateSweepItem, declaration *templateDeclaration, files map[string]string) bool {
	if declaration == nil {
		return true
	}
	line := declaration.lines[declaration.line]
	directory := path.Dir(item.file)
	switch path.Ext(item.file) {
	case ".go":
		if first := []rune(item.symbol)[0]; !unicode.IsUpper(first) || strings.HasSuffix(item.file, "_test.go") {
			return false
		}
		return !strings.Contains("/"+directory+"/", "/internal/") && !strings.HasPrefix(files[item.file], "package main\n") && !strings.Contains(files[item.file], "\npackage main\n")
	case ".rs":
		// pub(crate) goes no further than the crate
		return strings.Contains(line, "pub ")
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		var manifest struct{ Private bool }
		for at := directory; ; at = path.Dir(at) {
			if text, ok := files[path.Join(at, "package.json")]; ok {
				return json.Unmarshal([]byte(text), &manifest) != nil || !manifest.Private
			}
			if at == "." {
				return true
			}
		}
	case ".py":
		// a package others install names its build; a service has none
		return !strings.HasPrefix(item.symbol, "_") && strings.Contains(files["pyproject.toml"], "[build-system]")
	case ".swift":
		return strings.Contains(line, "public ") || strings.Contains(line, "open ")
	case ".kt":
		return !strings.Contains(line, "private ") && !strings.Contains(line, "internal ")
	}
	return true
}

// A flag a commit removed, and the lines that commit took away.
type templateRemovedFlag struct {
	name    string
	commit  string
	time    time.Time
	removed string
}

// Whether a file of flags is configuration, and no source.
func templateFlagData(name string) bool {
	return slices.Contains([]string{".json", ".yaml", ".yml", ".toml", ".properties", ".env", ".ini"}, path.Ext(name))
}

// The flags recent commits removed for good: a name on a line a commit took from a file of flags, which no file of
// flags of that kind has at the base. A source's own declaration of a switch that nothing configures any more is the
// dead code itself, so it keeps no flag of the configuration's standing.
func (self *templateHistory) removedFlags(ctx context.Context, base string, files map[string]string, age time.Duration) ([]templateRemovedFlag, error) {
	standing := map[bool]map[string]bool{true: {}, false: {}}
	for name, text := range files {
		if templateFlagFile().MatchString(name) && !templateVendored(name) {
			for _, word := range templateWord().FindAllString(text, -1) {
				standing[templateFlagData(name)][templateFolded(word)] = true
			}
		}
	}
	var flags []templateRemovedFlag
	err := self.walk(ctx, base, age, func(commit *templateHistoryCommit) (bool, error) {
		var names []string
		var removed strings.Builder
		for _, file := range commit.files {
			if !file.stood || templateVendored(file.path) {
				continue
			}
			lines := templateRemovedLines(file.before, file.after)
			removed.WriteString(lines)
			if !templateFlagFile().MatchString(file.path) {
				continue
			}
			for line := range strings.Lines(lines) {
				if name := templateFlagName(line); name != "" && !standing[templateFlagData(file.path)][templateFolded(name)] {
					names = append(names, name)
				}
			}
		}
		for _, name := range names {
			flags = append(flags, templateRemovedFlag{name: name, commit: commit.id, time: commit.time, removed: removed.String()})
		}
		return true, nil
	})
	return flags, err
}

// The flag a line of a file of flags defines: its first name, a key's or a declaration's.
func templateFlagName(line string) string {
	if match := templateDeclaredName().FindStringSubmatch(line); match != nil {
		return match[1]
	}
	name := templateWord().FindString(line)
	if len(name) < 3 || slices.Contains([]string{"true", "false", "null", "export", "import", "return", "default", "package"}, name) {
		return ""
	}
	return name
}

// The lines before has more often than after.
func templateRemovedLines(before, after string) string {
	left := map[string]int{}
	for line := range strings.Lines(after) {
		left[strings.TrimSpace(line)]++
	}
	var removed strings.Builder
	for line := range strings.Lines(before) {
		text := strings.TrimSpace(line)
		if left[text] > 0 {
			left[text]--
			continue
		}
		removed.WriteString(text)
		removed.WriteByte('\n')
	}
	return removed.String()
}

// Fills in what the repository says of a finding.
func templateSweepSignal(item *templateSweepItem, files map[string]string, flags []templateRemovedFlag, owner bool) {
	if item.codemod || item.symbol == "" {
		return
	}
	declaration := templateDeclarationOf(item, files)
	item.entry = templateEntry(item, declaration, files)
	item.public = templatePublic(item, declaration, files)
	head := ""
	if declaration != nil {
		head = declaration.head()
	}
	for _, flag := range flags {
		// it carries the flag's name, says so where it is declared, or lost its last use with the flag
		if templateFolded(flag.name) == templateFolded(item.symbol) || templateNames(head, flag.name) || templateNames(flag.removed, item.symbol) {
			item.flag = true
			item.signal = fmt.Sprintf("the flag %s was removed on %s in %s", flag.name, flag.time.UTC().Format(time.DateOnly), flag.commit[:min(len(flag.commit), 12)])
			return
		}
	}
	if templateDeprecation().MatchString(head) {
		item.deprecated, item.signal = true, "it is marked deprecated and has no callers"
		return
	}
	if owner {
		item.owner, item.signal = true, "its owner said so"
	}
}

// The base's findings of a sweep, each with its signal. A checkout with no history has the other signals alone.
func (self *templateRun) sweepItems(ctx context.Context, base []*templateMachineReport, skipped map[string]bool) ([]*templateSweepItem, error) {
	var items []*templateSweepItem
	var tools []string
	deletions := false
	for i, report := range base {
		active, _ := report.withoutPaused(self.checks[i], skipped)
		for _, finding := range active.findings {
			item := templateSweepItemOf(self.checks[i], finding, self.guard.base)
			item.held = item.file != "" && self.guard.controlled(item.file)
			deletions = deletions || !item.codemod
			items, tools = append(items, item), append(tools, self.checks[i].Tool)
		}
	}
	if !deletions {
		return items, nil
	}
	history := &templateHistory{read: self.objects, settings: self.settings}
	flags, err := history.removedFlags(ctx, self.commit, self.guard.base, self.settings.TemplateSignalMaxAge)
	if err != nil && !errors.Is(err, errTemplateNoHistory) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// a history that can't be read gives no signal, and takes none away
		flags = nil
	}
	for i, item := range items {
		templateSweepSignal(item, self.guard.base, flags, false)
		if item.signal == "" && item.entry == "" && !item.held && self.ownerSaid(tools[i], item) {
			templateSweepSignal(item, self.guard.base, flags, true)
		}
	}
	return items, nil
}

// Whether the code's owner answered this finding's question with a yes, and its line still reads as it did then.
func (self *templateRun) ownerSaid(rule string, item *templateSweepItem) bool {
	lines := strings.Split(self.guard.base[item.file], "\n")
	if item.symbol == "" || item.line < 1 || len(lines) < item.line {
		return false
	}
	digest := templateLineDigest(lines[item.line-1])
	return digest != "" && slices.ContainsFunc(self.answers, func(answer templateAnsweredFinding) bool {
		return answer.Owner == item.question(rule) && answer.Rule == rule && answer.File == item.file && fmt.Sprintf("%x", answer.Digest) == digest
	})
}

// Whether this run read the language's public API on the finished work.
func (self *templateRun) apiChecked(name string) bool {
	language := templateLanguageOf(name)
	return slices.ContainsFunc(self.checks, func(check ProgramTemplateCheck) bool {
		return check.Reader == templateApiReader && check.Language == language
	})
}

// The tree a row runs on: the work under the base's rules, and for an API check the base commit beside it, which it
// compares the work with.
func (self *templateGuard) checked(tree map[string]string, check ProgramTemplateCheck) map[string]string {
	scratch := self.overlay(tree)
	if check.Reader == templateApiReader {
		for name, text := range self.base {
			scratch[templateApiBase+"/"+name] = text
		}
	}
	return scratch
}

// Each fixed finding's evidence, measured on the work itself: the build and the suites passed and no finder has anything
// new before this is asked, and an API check that calls it a break has failed the work already.
func (self *templateRun) sweepEvidence(items []*templateSweepItem, fixed []bool, tree map[string]string) []ProgramTemplateSweepEvidence {
	var evidence []ProgramTemplateSweepEvidence
	for i, item := range items {
		if !fixed[i] {
			continue
		}
		// the formatters are rows of the run too (addFormatters), and one with something new has failed the work
		proof := ProgramTemplateSweepEvidence{BuildPassed: true, SecondSweepClean: true, Formatted: true}
		if item.codemod {
			// its finder ran again on its own rewrite and had nothing left to change there
			proof.Codemod, proof.SecondRunUnchanged, proof.DeprecatedWithNoCallers = true, true, true
			evidence = append(evidence, proof)
			continue
		}
		proof.RemovedFlag, proof.DeprecatedWithNoCallers, proof.OwnerThread = item.flag, item.deprecated, item.owner
		proof.ExternalEntry, proof.Public, proof.ApiChecked = item.entry != "", item.public, self.apiChecked(item.file)
		for name, text := range tree {
			if !templateVendored(name) && templateLanguageOf(name) != "" && templateNames(text, item.symbol) {
				proof.Referenced = true
			}
		}
		evidence = append(evidence, proof)
	}
	return evidence
}

// "--- failure function_missing: pub fn removed or renamed ---" and the items under its "Failed in:".
var templateApiFailure = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^--- failure (\w+): .* ---$`)
})

// Reads what cargo-semver-checks calls a break, in the base commit's own places.
func templateReadApi(data []byte, exit int) (*templateMachineReport, error) {
	if exit != 0 && exit != 1 {
		return nil, errTemplateReport
	}
	report := &templateMachineReport{}
	lint, listed := "", false
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		switch match := templateApiFailure().FindStringSubmatch(line); {
		case match != nil:
			lint, listed = match[1], false
		case lint != "" && strings.TrimSpace(line) == "Failed in:":
			listed = true
		case listed && strings.HasPrefix(line, "  ") && strings.TrimSpace(line) != "":
			text := strings.TrimSpace(line)
			if words, place, ok := strings.Cut(text, " in file "); ok {
				if _, inside, ok := strings.Cut(place, templateApiBase+"/"); ok {
					place = inside
				}
				text = words + " in file " + place
			}
			report.findings = append(report.findings, "this breaks callers of the public API; mark it deprecated instead of removing it: "+lint+", "+text)
		case strings.TrimSpace(line) == "":
			listed = false
		}
	}
	if (exit != 0) != (len(report.findings) != 0) {
		return nil, errTemplateReport
	}
	return report, nil
}
