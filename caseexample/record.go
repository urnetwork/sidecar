// Package caseexample makes the public example of an end-to-end case from what the case itself did.
//
//	Record    what the person of a case typed, answered and was shown, in order, which the case's close writes as it
//	          ends (record.go)
//	Example   what a person wrote about the case: what one gets, what one needs, and a line for each step (example.go)
//	Run       what of the record the example shows, with steady words in place of ids, addresses, times and names
//	          (run.go, words.go)
//	README.md and run.sh, made of the two (render.go), in a folder that the generator keeps (generate.go)
//
// Commands and their output are written by no one: they come from a record. A case whose commands are other than its
// example's is found by the case itself as it ends (Check), and by the generator, cmd/case-examples.
package caseexample

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The directory a case leaves its record in. Unset, no case writes one.
const RecordsEnv = "SIDECAR_E2E_RECORDS"

// The form of a record's file.
const RecordFormat = 1

// How much of one text a record keeps, and of all of a case's.
const (
	recordTextByteCount   = 16 * 1024
	recordRecordByteCount = 4 * 1024 * 1024
)

// What one step of a record is.
type StepKind string

const (
	// The person typed a command. Text is the command.
	StepTyped StepKind = "typed"
	// What a command left on its terminal, with what the person typed at its questions as the terminal showed it.
	StepPrinted StepKind = "printed"
	// A device showed a screen of the app, or a page. What names it.
	StepShown StepKind = "shown"
	// Parts must stand on the screen that What names: what the case requires of it.
	StepSays StepKind = "says"
)

// One thing a person did or saw.
type Step struct {
	Kind StepKind `json:"kind"`
	// How long the case had run.
	AtMs   int64    `json:"at_ms"`
	Device string   `json:"device"`
	What   string   `json:"what,omitempty"`
	Text   string   `json:"text,omitempty"`
	Parts  []string `json:"parts,omitempty"`
	// The number of the command that printed this, by its step's place, from 1.
	Of int `json:"of,omitempty"`
	// How much of the text was left out at its end.
	CutByteCount int `json:"cut_byte_count,omitempty"`
}

// What one run of one test did, in order.
type Record struct {
	Format int    `json:"format"`
	Case   string `json:"case"`
	Test   string `json:"test"`
	// Whether the test stood as passed when its close had ended. What the test does after that can still fail it, so an
	// example is made only of a record whose test the round's own results have as passed too (Results).
	Passed  bool    `json:"passed"`
	Seconds float64 `json:"seconds"`
	// What a replay needs: the builds, the leg, the variant and the seed.
	Replay map[string]string `json:"replay,omitempty"`
	Steps  []*Step           `json:"steps"`
	// How many steps past the record's bound were left out.
	CutStepCount int `json:"cut_step_count,omitempty"`
}

// Hears a case. Safe for concurrent use, and it never fails: what a case does isn't changed by being recorded.
type Recorder struct {
	start time.Time

	stateLock sync.Mutex
	steps     []*Step
	// the terminals by their home folder, in the order they were first typed at
	homes []string
}

// A recorder whose steps are timed from now.
func NewRecorder() *Recorder {
	return &Recorder{start: time.Now()}
}

// Appends step with the time it came at, and returns how many there are.
func (self *Recorder) add(step *Step) int {
	step.AtMs = time.Since(self.start).Milliseconds()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.steps = append(self.steps, step)
	return len(self.steps)
}

// The person typed args at the terminal whose home folder is home. Answers the command's number, for Printed.
func (self *Recorder) Typed(home string, args []string) int {
	words := []string{}
	for _, arg := range args {
		words = append(words, shellWord(homeWord(arg, home)))
	}
	return self.add(&Step{Kind: StepTyped, Device: self.terminal(home), Text: strings.Join(words, " ")})
}

// The first terminal is "terminal" and the next ones "terminal 2" and on.
func (self *Recorder) terminal(home string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := slices.Index(self.homes, home)
	if index < 0 {
		index = len(self.homes)
		self.homes = append(self.homes, home)
	}
	if index == 0 {
		return "terminal"
	}
	return fmt.Sprintf("terminal %d", index+1)
}

// What the command left on its terminal.
func (self *Recorder) Printed(home string, command int, text string) {
	self.add(&Step{Kind: StepPrinted, Device: self.terminal(home), Text: homeWord(text, home), Of: command})
}

// device showed text as what.
func (self *Recorder) Shown(device string, what string, text string) {
	self.add(&Step{Kind: StepShown, Device: device, What: what, Text: text})
}

// The case requires parts of what device shows as what.
func (self *Recorder) Says(device string, what string, parts []string) {
	self.add(&Step{Kind: StepSays, Device: device, What: what, Parts: slices.Clone(parts)})
}

// The record so far, each text and the whole of it within their bounds.
func (self *Recorder) Record() *Record {
	steps := func() []*Step {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.steps)
	}()
	record := &Record{Format: RecordFormat, Seconds: time.Since(self.start).Seconds(), Steps: []*Step{}}
	byteCount := 0
	for index, step := range steps {
		kept := *step
		kept.Text, kept.CutByteCount = clipText(step.Text, recordTextByteCount)
		byteCount += len(kept.Text) + len(kept.What)
		for _, part := range kept.Parts {
			byteCount += len(part)
		}
		if recordRecordByteCount < byteCount {
			record.CutStepCount = len(steps) - index
			break
		}
		record.Steps = append(record.Steps, &kept)
	}
	return record
}

// The start of text, cut between two characters, and how much was cut.
func clipText(text string, byteCount int) (string, int) {
	if len(text) <= byteCount {
		return text, 0
	}
	end := byteCount
	for 0 < end && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end], len(text) - end
}

// What the replay calls the stack that the test ran on: hosted, store, island.
const replayVariant = "variant"

// The stack that the test ran on, empty where it names none.
func (self *Record) Variant() string {
	return self.Replay[replayVariant]
}

// The name of the record of one test's run on one stack.
func recordName(caseId string, test string, variant string) string {
	name := caseId + "." + test
	if variant != "" {
		name += "." + variant
	}
	return strings.Map(func(letter rune) rune {
		if letter == '/' || letter == '\\' || letter <= ' ' {
			return '_'
		}
		return letter
	}, name) + ".json"
}

// Writes the record into directory, whole or not at all. A test that runs again on the same stack replaces its own.
func (self *Record) Write(directory string) (returnErr error) {
	encoded, err := json.MarshalIndent(self, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".record-")
	if err != nil {
		return err
	}
	defer func() {
		if returnErr != nil {
			os.Remove(file.Name())
		}
	}()
	_, writeErr := file.Write(append(encoded, '\n'))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(directory, recordName(self.Case, self.Test, self.Variant())))
}

// The records in directory, by case, then by test and stack.
func ReadRecords(directory string) ([]*Record, error) {
	paths, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return nil, err
	}
	records := []*Record{}
	for _, path := range paths {
		encoded, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		record := &Record{}
		if err := json.Unmarshal(encoded, record); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if record.Format != RecordFormat {
			return nil, fmt.Errorf("%s: a record of format %d, and this reads %d", path, record.Format, RecordFormat)
		}
		records = append(records, record)
	}
	slices.SortFunc(records, func(a *Record, b *Record) int {
		return cmp.Or(cmp.Compare(a.Case, b.Case), cmp.Compare(a.Test, b.Test), cmp.Compare(a.Variant(), b.Variant()))
	})
	return records, nil
}

// text with the home folder as a person writes it.
func homeWord(text string, home string) string {
	if len(home) < 2 {
		return text
	}
	return strings.ReplaceAll(text, home, "~")
}

// One word of a command as a shell reads it back.
func shellWord(word string) string {
	safe := func(letter rune) bool {
		return 'a' <= letter && letter <= 'z' || 'A' <= letter && letter <= 'Z' || '0' <= letter && letter <= '9' || strings.ContainsRune("-_=+.,:/@%~", letter)
	}
	if word != "" && strings.IndexFunc(word, func(letter rune) bool { return !safe(letter) }) < 0 {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}
