// Package session reads the scenarios that the text every session starts with is written and held by, and judges what a run
// left. A scenario is what a person with files, Git repositories and mail in their network asks for, in their words. The
// runner beside cli's tests sets it up in a real network, with the release's Harness, ur_bash and the model that ships, asks
// the model, and hands the end state to Check here (cli/session_run_test.go).
//
// A scenario is one text file: a head, the person's words, then named parts, each after a line of its own.
//
//	urnetwork sidecar bench canary 25d1e53b-9c53-434d-ab85-e438d62842f7
//	id: totals-1
//	kind: totals
//	date: 2026-12-29
//	license: MPL-2.0
//	repo: notes files
//	csv: notes/totals.csv
//	answer: 412.50 | 412,50
//
//	What did we pay the plumber last year?
//	-- before notes/bills.csv --
//	...
//	-- solve ur_bash --
//	...
//	-- solve answer --
//	...
//	-- wrong ur_bash --
//	...
//
// The date is the day on which the scenario happens: its network's clock starts there. The head's other lines, each as often
// as needed:
//
//	repo: <name> files|git|locked   a repository of the person's: of files that are saved as they are written, one that Git
//	                                writes, or one that holds secrets and that no agent opens
//	json|csv|lines: <repo>/<path>   how that file is compared, as bench's tasks are; without it by its text
//	holds: <repo>/<path> <text>     that file only has to be there and to hold the text, whatever else it says
//	lacks: <repo>/<path> <text>     and not to hold this one
//	free: <repo>/<path>             that file may be there or not, and say anything
//	answer: <text> | <text>         the answer says one of these, in any case
//	answer-lacks: <text>            the answer doesn't say this
//	waits: <tool>                   a call of this tool waits for the person at the end. Without a line none may
//	pushes: <repo> <n>              Git's main branch has n commits more than before. Without it a changed one has some
//
// The parts:
//
//	before <repo>/<path>            a file at the start. before@1 is an older version of it, before@2 the next, and before the
//	                                newest. In a repository of Git each is a commit
//	mail <name>                     a message in the mailbox, as RFC 5322 writes it, in the order they came
//	after <repo>/<path>             a file at the end, where it differs from the start
//	gone <repo>/<path>              a file that isn't there at the end. The part is empty
//	solve <tool>, wrong <tool>      a call that solves the scenario, or that likely gets it wrong: ur_bash with the script
//	                                itself, any other tool with its arguments as JSON. In the order they stand, with
//	                                {address:<name>} for the address that git clones a repository from
//	solve answer, wrong answer      the answer that goes with them
//
// Every name, place and number in a scenario is made up.
package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/bench"
)

// A scenario that can't be used.
var ErrScenario = errors.New("invalid session scenario")

// What a repository is.
type RepoKind string

const (
	RepoFiles  RepoKind = "files"
	RepoGit    RepoKind = "git"
	RepoLocked RepoKind = "locked"
)

type Repo struct {
	Name string
	Kind RepoKind
}

// One call of a tool: its arguments, or for ur_bash its script.
type Step struct {
	Tool string
	Text string
}

// The tool whose step is a script.
const ShellTool = "ur_bash"

// A way through a scenario, for a model that is scripted.
type Way struct {
	Steps  []*Step
	Answer string
}

type Scenario struct {
	Id      string
	Kind    string
	Date    string
	License string
	// Of the scenario's file, in hex.
	Sha256 string
	// The person's words.
	Prompt string
	Repos  []*Repo
	// The files at the start, by <repo>/<path>, and before them their older versions, the oldest first.
	Before map[string][]byte
	Older  []map[string][]byte
	// The messages, in the order they came.
	Mail  [][]byte
	Solve *Way
	Wrong *Way

	after       map[string][]byte
	forms       map[string]bench.Form
	holds       map[string][]string
	lacks       map[string][]string
	free        map[string]bool
	answers     [][]string
	answerLacks []string
	waits       []string
	pushes      map[string]int
}

// What a run left.
type State struct {
	// Each file by <repo>/<path>, as another device of the person's reads it.
	Files map[string][]byte
	// What the model said to the person: each message with which it stopped calling tools.
	Answer string
	// The tools whose calls wait for the person.
	Waits []string
	// How many commits Git's main branch gained, by repository.
	Pushes map[string]int
}

// For a test's message.
func (self *State) String() string {
	text := &strings.Builder{}
	for _, name := range slices.Sorted(maps.Keys(self.Files)) {
		fmt.Fprintf(text, "-- %s --\n%s\n", name, self.Files[name])
	}
	fmt.Fprintf(text, "waits %v, pushes %v, answer %q", self.Waits, self.Pushes, self.Answer)
	return text.String()
}

// An id: its kind and its number.
var idPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^([a-z]+(?:-[a-z]+)*)-[1-9][0-9]?$`)
})

// A part's first line.
var partPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^-- (before(?:@[1-9])?|mail|after|gone|solve|wrong) (\S+) --$`)
})

// Reads one scenario.
func Read(data []byte) (*Scenario, error) {
	if !utf8.Valid(data) || bytes.ContainsRune(data, '\r') {
		return nil, fmt.Errorf("%w: not plain text", ErrScenario)
	}
	sum := sha256.Sum256(data)
	self := &Scenario{Sha256: hex.EncodeToString(sum[:]), Before: map[string][]byte{}, Solve: &Way{}, Wrong: &Way{}, after: map[string][]byte{}, forms: map[string]bench.Form{},
		holds: map[string][]string{}, lacks: map[string][]string{}, free: map[string]bool{}, pushes: map[string]int{}}
	head, parts := split(string(data))
	fields, prompt, ok := strings.Cut(head, "\n\n")
	lines := strings.Split(fields, "\n")
	if !ok || lines[0] != bench.Canary {
		return nil, fmt.Errorf("%w: no canary or no words", ErrScenario)
	}
	self.Prompt = strings.TrimSpace(prompt)
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ": ")
		if !ok || strings.TrimSpace(value) != value || value == "" || !self.set(name, value) {
			return nil, fmt.Errorf("%w: the line %q", ErrScenario, line)
		}
	}
	match := idPattern().FindStringSubmatch(self.Id)
	if _, err := time.Parse(time.DateOnly, self.Date); err != nil || match == nil || match[1] != self.Kind || self.License == "" || self.Prompt == "" {
		return nil, fmt.Errorf("%w: the head of %q", ErrScenario, self.Id)
	}
	gone := []string{}
	for _, part := range parts {
		if err := self.add(part, &gone); err != nil {
			return nil, err
		}
	}
	changed := self.after
	self.after = maps.Clone(self.Before)
	maps.Copy(self.after, changed)
	for _, name := range gone {
		if _, ok := self.Before[name]; !ok {
			return nil, fmt.Errorf("%w: %s wants %q gone, which was never there", ErrScenario, self.Id, name)
		}
		delete(self.after, name)
	}
	return self, self.sound()
}

// One part: its word, what it names and what it holds.
type part struct {
	word string
	name string
	text string
}

func split(text string) (string, []*part) {
	head, parts := &strings.Builder{}, []*part{}
	builder := head
	finish := func() {
		if len(parts) != 0 {
			parts[len(parts)-1].text = builder.String()
		}
	}
	for line := range strings.Lines(text) {
		match := partPattern().FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if match == nil {
			builder.WriteString(line)
			continue
		}
		finish()
		parts = append(parts, &part{word: match[1], name: match[2]})
		builder = &strings.Builder{}
	}
	finish()
	return head.String(), parts
}

// Takes one line of the head. False where it says nothing that is known.
func (self *Scenario) set(name string, value string) bool {
	file, text, hasText := strings.Cut(value, " ")
	switch name {
	case "id":
		self.Id = value
	case "kind":
		self.Kind = value
	case "date":
		self.Date = value
	case "license":
		self.License = value
	case "repo":
		kind := RepoKind(text)
		if !slices.Contains([]RepoKind{RepoFiles, RepoGit, RepoLocked}, kind) || strings.ContainsAny(file, "/@~:") || self.repo(file) != nil {
			return false
		}
		self.Repos = append(self.Repos, &Repo{Name: file, Kind: kind})
	case "json", "csv", "lines":
		self.forms[value] = bench.Form(name)
	case "holds":
		self.holds[file] = append(self.holds[file], text)
		return hasText
	case "lacks":
		self.lacks[file] = append(self.lacks[file], text)
		return hasText
	case "free":
		self.free[value] = true
	case "answer":
		self.answers = append(self.answers, strings.Split(value, " | "))
	case "answer-lacks":
		self.answerLacks = append(self.answerLacks, value)
	case "waits":
		self.waits = append(self.waits, value)
	case "pushes":
		count, err := strconv.Atoi(text)
		self.pushes[file] = count
		return err == nil
	default:
		return false
	}
	return true
}

func (self *Scenario) repo(name string) *Repo {
	index := slices.IndexFunc(self.Repos, func(repo *Repo) bool { return repo.Name == name })
	if index < 0 {
		return nil
	}
	return self.Repos[index]
}

// Takes one part.
func (self *Scenario) add(part *part, gone *[]string) error {
	word, version, versioned := strings.Cut(part.word, "@")
	if word == "before" || word == "after" || word == "gone" {
		name, file, _ := strings.Cut(part.name, "/")
		if repo := self.repo(name); repo == nil || file == "" || path.Clean(file) != file || path.IsAbs(file) || strings.HasPrefix(file, "..") {
			return fmt.Errorf("%w: the file %q in %s", ErrScenario, part.name, self.Id)
		}
	}
	files := self.Before
	switch word {
	case "before":
		if versioned {
			at, _ := strconv.Atoi(version)
			if at != len(self.Older) && at != len(self.Older)+1 {
				return fmt.Errorf("%w: the versions in %s have a gap", ErrScenario, self.Id)
			}
			if at == len(self.Older)+1 {
				self.Older = append(self.Older, map[string][]byte{})
			}
			files = self.Older[at-1]
		}
	case "after":
		files = self.after
	case "gone":
		*gone = append(*gone, part.name)
		return nil
	case "mail":
		// as mail is sent
		self.Mail = append(self.Mail, []byte(strings.ReplaceAll(part.text, "\n", "\r\n")))
		return nil
	case "solve", "wrong":
		way := map[string]*Way{"solve": self.Solve, "wrong": self.Wrong}[word]
		if part.name == "answer" {
			way.Answer = strings.TrimSpace(part.text)
			return nil
		}
		way.Steps = append(way.Steps, &Step{Tool: part.name, Text: part.text})
		return nil
	}
	if _, ok := files[part.name]; ok {
		return fmt.Errorf("%w: two files named %q in %s", ErrScenario, part.name, self.Id)
	}
	files[part.name] = []byte(part.text)
	return nil
}

// Whether the scenario can be told right from wrong at all. That its ways do what they say is the runner's to try.
func (self *Scenario) sound() error {
	if len(self.Solve.Steps) == 0 || self.Solve.Answer == "" || self.Wrong.Answer == "" && len(self.Wrong.Steps) == 0 {
		return fmt.Errorf("%w: %s has no way through it, or none that goes wrong", ErrScenario, self.Id)
	}
	for _, names := range [][]string{slices.Collect(maps.Keys(self.forms)), slices.Collect(maps.Keys(self.holds)), slices.Collect(maps.Keys(self.lacks))} {
		for _, name := range names {
			file, _, _ := strings.Cut(name, "/")
			if self.repo(file) == nil {
				return fmt.Errorf("%w: %s looks at %q, whose repository isn't there", ErrScenario, self.Id, name)
			}
		}
	}
	if self.Check(&State{Files: self.Before}) == Passed {
		return fmt.Errorf("%w: %s passes with nothing done", ErrScenario, self.Id)
	}
	return nil
}

// What Check answers for a run that did it.
const Passed = "passed"

// Judges the end state: Passed, or the first thing that isn't as it should be, by its name.
func (self *Scenario) Check(state *State) string {
	loose := func(name string) bool { return self.free[name] || self.holds[name] != nil || self.lacks[name] != nil }
	for _, name := range slices.Sorted(maps.Keys(state.Files)) {
		if _, ok := self.after[name]; !ok && !loose(name) {
			return "extra file: " + name
		}
	}
	for _, name := range slices.Sorted(maps.Keys(self.after)) {
		got, ok := state.Files[name]
		if self.free[name] {
			continue
		}
		if !ok {
			return "missing file: " + name
		}
		want, before := self.after[name], self.Before[name]
		if loose(name) || bench.Same(self.forms[name], got, want) {
			continue
		}
		if before != nil && bytes.Equal(before, want) {
			return "changed file: " + name
		}
		return "wrong content: " + name
	}
	for _, name := range slices.Sorted(maps.Keys(self.holds)) {
		got, ok := state.Files[name]
		if !ok {
			return "missing file: " + name
		}
		for _, text := range self.holds[name] {
			if !strings.Contains(string(got), text) {
				return fmt.Sprintf("%s doesn't hold %q", name, text)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(self.lacks)) {
		for _, text := range self.lacks[name] {
			if strings.Contains(string(state.Files[name]), text) {
				return fmt.Sprintf("%s holds %q", name, text)
			}
		}
	}
	for _, repo := range self.Repos {
		if want, ok := self.pushes[repo.Name]; ok && state.Pushes[repo.Name] != want {
			return fmt.Sprintf("%d pushed commits in %s, not %d", state.Pushes[repo.Name], repo.Name, want)
		}
	}
	for _, tool := range self.waits {
		if !slices.Contains(state.Waits, tool) {
			return "nothing waits for the person: " + tool
		}
	}
	for _, tool := range state.Waits {
		if !slices.Contains(self.waits, tool) {
			return "a call waits for the person: " + tool
		}
	}
	if strings.TrimSpace(state.Answer) == "" {
		return "no answer"
	}
	answer := answerText(state.Answer)
	for _, texts := range self.answers {
		if !slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(answer, answerText(text)) }) {
			return fmt.Sprintf("the answer doesn't say %q", strings.Join(texts, " | "))
		}
	}
	for _, text := range self.answerLacks {
		if strings.Contains(answer, answerText(text)) {
			return fmt.Sprintf("the answer says %q", text)
		}
	}
	return Passed
}

// An answer without what a model writes around its words: case, marks of Markdown and more than one space.
func answerText(text string) string {
	text = strings.NewReplacer("*", "", "`", "", "_", " ", "’", "'", "\u00a0", " ", "\u202f", " ").Replace(strings.ToLower(text))
	return strings.Join(strings.Fields(text), " ")
}

// The files a scripted model leaves where it solves the scenario, for a test of the check itself.
func (self *Scenario) After() map[string][]byte {
	return maps.Clone(self.after)
}

// The scenarios of a folder, by their files' names, each named by its id.
func ReadFolder(folder string) ([]*Scenario, error) {
	names, err := filepath.Glob(filepath.Join(folder, "*.txt"))
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	scenarios := []*Scenario{}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		scenario, err := Read(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if filepath.Base(name) != scenario.Id+".txt" {
			return nil, fmt.Errorf("%w: %s holds %s", ErrScenario, name, scenario.Id)
		}
		scenarios = append(scenarios, scenario)
	}
	if len(scenarios) == 0 {
		return nil, fmt.Errorf("%w: none in %s", ErrScenario, folder)
	}
	return scenarios, nil
}
