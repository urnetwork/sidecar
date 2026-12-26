//go:build !ios_extension && !sidecar_http

package tuning

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

// The sent file's schema. A reader refuses any other.
const ClaimSchema = "ur-tuning-1"

// What a result covers, which every surface says beside it: the tasks work on files and run no command.
const ClaimCovers = "file work without commands"

// A file that is no result of a tuning, or one whose verdict doesn't follow from its runs.
var ErrClaim = errors.New("not a tuning's result")

// The file a person sends (§55.7). It holds numbers and names alone: every text is a constant of this repository, a hash,
// a day, or a model's name, which is from our list or one the person was shown by itself and sent along. Nothing a model
// wrote, no path, no id, no key, no key's label or address, and no name of a person, network or device has a field here.
// A result of a person's own key holds no price either, and no amount: two tunings that used the same tokens at two
// prices make the same file.
type Claim struct {
	Schema   string        `json:"schema"`
	Canary   string        `json:"canary"`
	Covers   string        `json:"covers"`
	Tasks    ClaimTasks    `json:"tasks"`
	Harness  ClaimHarness  `json:"harness"`
	Model    *Subject      `json:"model"`
	Computer ClaimComputer `json:"computer"`
	// The first and the last day of its runs.
	Days [2]string `json:"days"`
	// What the runs counted as together, in the model's counting.
	Cost uint64 `json:"cost"`
	// Nil in a file that says it is unfinished.
	Result *Result `json:"result,omitempty"`
	// The runs of a tuning whose model, Harness or tasks changed before it had its result: what was paid for, and no
	// verdict.
	Unfinished bool   `json:"unfinished,omitempty"`
	Runs       []*Run `json:"runs"`
}

// The task set a claim was measured on.
type ClaimTasks struct {
	Date   string `json:"date"`
	Sha256 string `json:"sha256"`
	Count  int    `json:"count"`
}

// The Harness it was measured with.
type ClaimHarness struct {
	Version string `json:"version"`
	// The versions that played the first runs, where the person went on after an update.
	Earlier []string `json:"earlier,omitempty"`
}

// The computer, as roughly as a speed needs.
type ClaimComputer struct {
	Os   string `json:"os"`
	Arch string `json:"arch"`
	// small, medium or large, by its processors.
	Size string `json:"size"`
}

// The class of a computer with this many processors.
func computerSize(processors int) string {
	switch {
	case processors <= 4:
		return "small"
	case processors <= 12:
		return "medium"
	}
	return "large"
}

// The companies a key can be for. A key for any other address goes by a label the person wrote.
var keyProviders = []string{"anthropickey", "openaikey", "geminikey", "xaikey", "openrouterkey"}

const (
	// Stands in a file for a key's label.
	OwnAddress = "own_address"
	// Stands in a file for a model's name that isn't in our list and wasn't sent along.
	Unlisted = "unlisted"
)

// The model as a file names it, and its name where that isn't in our list and may be the person's own word. Such a name
// is in the file only with withName, which the person agrees to after they saw it.
func (self *Tuner) sentSubject(ctx context.Context, subject *Subject, withName bool) (*Subject, string, error) {
	sent := *subject
	// a price a person entered may be their own agreement with the provider
	sent.Price, sent.Names = nil, nil
	if subject.Kind != sidecar.InferCatalogKindKey {
		return &sent, "", nil
	}
	// the pin's hash is over the label too, and a short word can be guessed back out of it
	sent.Pin = ""
	if !slices.Contains(keyProviders, subject.Provider) {
		sent.Provider = OwnAddress
	}
	name := strings.TrimPrefix(subject.Model, subject.Provider+"-")
	listed, err := self.args.Models.HarnessListedModel(ctx, name)
	if err != nil {
		return nil, "", err
	}
	sent.Model = Unlisted
	switch {
	case listed != "":
		sent.Model = listed
		return &sent, "", nil
	case !claimTextPattern().MatchString(name) || strings.Contains(name, "://"):
		// more than a name, such as an address
		return &sent, "", nil
	case withName:
		sent.Model = name
	}
	return &sent, name, nil
}

// A finished tuning's file as it is shown and sent.
type File struct {
	Name  string
	Data  []byte
	Claim *Claim
	// The model's name where it isn't in our list. It is in Data only if File was asked for it.
	OwnName string
}

// The file of a finished tuning, or of one that a change ended, or a paused one of another version, with what it
// measured until then. withName sends a model's name along that isn't in our list.
func (self *Tuner) File(ctx context.Context, id sidecar.Id, withName bool) (*File, error) {
	record, runs, _, err := self.runList(id)
	if err != nil {
		return nil, err
	}
	unfinished := record.State == StateEnded || record.State == StatePaused && self.updated(record)
	if !unfinished && (record.State != StateDone || record.Result == nil) || unfinished && len(runs) == 0 {
		return nil, fmt.Errorf("%w: it has no result yet", ErrState)
	}
	result := record.Result
	if unfinished {
		// a look between two rounds is no verdict
		result = nil
	}
	subject, ownName, err := self.sentSubject(ctx, record.Subject, withName)
	if err != nil {
		return nil, err
	}
	if subject.Counting == CountEntered {
		// tokens with their charge beside them would say what the person pays for a token
		runs = slices.Clone(runs)
		for i, run := range runs {
			sent := *run
			sent.Usage.ChargeNanoUsd = 0
			runs[i] = &sent
		}
	}
	claim := &Claim{Schema: ClaimSchema, Canary: bench.Canary, Covers: ClaimCovers,
		Tasks:    ClaimTasks{Date: record.TasksDate, Sha256: record.TasksSha256, Count: record.TaskCount},
		Harness:  ClaimHarness{Version: record.Version, Earlier: record.Earlier},
		Model:    subject,
		Computer: ClaimComputer{Os: runtime.GOOS, Arch: runtime.GOARCH, Size: computerSize(runtime.NumCPU())},
		Days:     [2]string{record.FirstDay, record.LastDay}, Result: result, Unfinished: unfinished, Runs: runs}
	for _, run := range runs {
		claim.Cost = addCapped(claim.Cost, run.Cost)
	}
	data, err := encodeClaim(claim)
	if err != nil {
		return nil, err
	}
	if self.settings.ClaimMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: %d bytes", ErrClaim, len(data))
	}
	// what is sent is held to what URnetwork's side takes
	if _, err := CheckClaim(ctx, data, self.args.Tasks, self.settings); err != nil {
		return nil, err
	}
	name := "tuning-" + claimNamePattern().ReplaceAllString(subject.Model, "-") + "-" + record.LastDay + ".json"
	return &File{Name: name, Data: data, Claim: claim, OwnName: ownName}, nil
}

// What a file's name keeps of a model's.
var claimNamePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`[^a-zA-Z0-9.-]+`)
})

// The file's text: the head indented, then a line for each run, so a person can read it.
func encodeClaim(claim *Claim) ([]byte, error) {
	head := *claim
	head.Runs = nil
	data, err := json.MarshalIndent(&head, "", "  ")
	if err != nil {
		return nil, err
	}
	text, ok := bytes.CutSuffix(data, []byte("\"runs\": null\n}"))
	if !ok {
		return nil, fmt.Errorf("%w: its runs aren't its last field", ErrClaim)
	}
	builder := bytes.NewBuffer(text)
	builder.WriteString("\"runs\": [")
	for i, run := range claim.Runs {
		line, err := json.Marshal(run)
		if err != nil {
			return nil, err
		}
		if 0 < i {
			builder.WriteByte(',')
		}
		builder.WriteString("\n    ")
		builder.Write(line)
	}
	builder.WriteString("\n  ]\n}\n")
	return builder.Bytes(), nil
}

// Whether a file may name its model so: with the provider before it as our list does, or for a person's own key without
// it, without the pin, and never by a label. What stays on the person's computer isn't there.
func soundName(subject *Subject) bool {
	if subject.Price != nil || len(subject.Names) != 0 {
		return false
	}
	if subject.Kind == sidecar.InferCatalogKindKey {
		return subject.Pin == "" && (subject.Provider == OwnAddress || slices.Contains(keyProviders, subject.Provider)) && subject.Model != "" && !strings.Contains(subject.Model, "://")
	}
	return subject.Pin != "" && strings.HasPrefix(subject.Model, subject.Provider+"-")
}

// The texts a claim may hold: one of our names, a model's, a hash or a day. No @, no backslash, no line's end.
var claimTextPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._:/+-]{0,199}$`)
})

// Reads a sent file and works its verdict out again from its runs, on the set it names. Used before it is sent and by
// URnetwork once it came in, where it is still only a claim.
func CheckClaim(ctx context.Context, data []byte, set *bench.Set, settings *Settings) (*Claim, error) {
	refuse := func(why string, values ...any) (*Claim, error) {
		return nil, fmt.Errorf("%w: %s", ErrClaim, fmt.Sprintf(why, values...))
	}
	if settings.ClaimMaxByteCount < len(data) {
		return refuse("%d bytes", len(data))
	}
	claim := &Claim{}
	if err := jsonv2.Unmarshal(data, claim, jsonv2.RejectUnknownMembers(true)); err != nil {
		return refuse("it doesn't read")
	}
	if claim.Schema != ClaimSchema || claim.Canary != bench.Canary || claim.Covers != ClaimCovers || claim.Model == nil || (claim.Result == nil) != claim.Unfinished {
		return refuse("another schema")
	}
	// an unfinished one may be of tasks from before an update
	known := claim.Tasks == ClaimTasks{Date: set.Date, Sha256: set.Sha256, Count: len(set.Tasks)}
	if !known && !claim.Unfinished {
		return refuse("the tasks of %q", claim.Tasks.Date)
	}
	if text := strangeText(data); text != "" {
		return refuse("the text %q", text)
	}
	for _, day := range claim.Days {
		if _, err := time.Parse(time.DateOnly, day); err != nil {
			return refuse("a day")
		}
	}
	subject := claim.Model
	if !slices.Contains([]sidecar.InferCatalogKind{sidecar.InferCatalogKindLocal, sidecar.InferCatalogKindTee, sidecar.InferCatalogKindDirect, sidecar.InferCatalogKindPlan, sidecar.InferCatalogKindKey}, subject.Kind) ||
		!slices.Contains([]Counting{CountCharged, CountEntered, CountWeights, CountTime}, subject.Counting) || !soundName(subject) ||
		(subject.Kind == sidecar.InferCatalogKindKey) != (subject.Counting == CountEntered) ||
		subject.Strength != sidecar.HarnessStrengthStrong && subject.Strength != sidecar.HarnessStrengthWeak || !slices.Contains(subject.Efforts, subject.ReleaseEffort) {
		return refuse("its model")
	}
	runs := map[Key]*Run{}
	cost := uint64(0)
	for _, run := range claim.Runs {
		if run == nil || known && set.Task(run.Task) == nil || run.Round <= 0 || !run.Arm.Effort.Valid() || run.Arm.Settings.Effort != "" || run.ElapsedMs <= 0 || run.Cost == 0 {
			return refuse("a run")
		}
		done := run.End == sidecar.HarnessTrialDone
		if !done && !slices.Contains([]sidecar.HarnessTrialEnd{sidecar.HarnessTrialTurns, sidecar.HarnessTrialTime, sidecar.HarnessTrialLoop}, run.End) ||
			run.Passed != (done && run.Check == bench.CheckPassed) || done == (run.Check == "") || !run.Check.Known() {
			return refuse("the verdict of a run of %s", run.Task)
		}
		if (subject.Counting == CountWeights || subject.Counting == CountEntered) && run.Cost != subject.cost(&run.Usage, 0) {
			return refuse("the cost of a run of %s", run.Task)
		}
		if subject.Counting == CountEntered && run.Usage.ChargeNanoUsd != 0 {
			// it would tell the person's price, which no file may
			return refuse("a charge beside a run of %s", run.Task)
		}
		if runs[run.Key] != nil {
			return refuse("a run of %s twice", run.Task)
		}
		runs[run.Key] = run
		cost = addCapped(cost, run.Cost)
	}
	if claim.Unfinished {
		if len(runs) == 0 || cost != claim.Cost {
			return refuse("its sum isn't its runs'")
		}
		return claim, nil
	}
	step, err := newSearch(subject, settings, set).next(ctx, runs)
	if err != nil {
		return refuse("its runs can't be compared")
	}
	if 0 < len(step.Keys) {
		return refuse("%d runs are missing", len(step.Keys))
	}
	// each run is one the search asked for
	used := 0
	for _, tried := range step.Result.Tried {
		used += tried.Runs
	}
	if step.Result.Release != nil {
		used += step.Result.Release.Runs + step.Result.Tuned.Runs
	}
	if used != len(runs) || cost != claim.Cost || !sameResult(step.Result, claim.Result) {
		return refuse("its verdict doesn't follow from its runs")
	}
	return claim, nil
}

// The first text in a JSON document that claimTextPattern refuses, names of members among them, or nothing.
func strangeText(data []byte) string {
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err != nil {
			return ""
		}
		if text, ok := token.(string); ok && text != "" && !claimTextPattern().MatchString(text) {
			return text
		}
	}
}

// Whether two results say the same. The intervals may differ in their last digits, since processors round differently.
func sameResult(a *Result, b *Result) bool {
	if a.Verdict != b.Verdict || a.Reason != b.Reason || a.Rounds != b.Rounds || (a.Intervals == nil) != (b.Intervals == nil) {
		return false
	}
	sameSide := func(a *Side, b *Side) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	if !sameSide(a.Release, b.Release) || !sameSide(a.Tuned, b.Tuned) ||
		!slices.EqualFunc(a.Tried, b.Tried, func(a *Tried, b *Tried) bool { return a != nil && b != nil && *a == *b }) {
		return false
	}
	if !slices.EqualFunc(a.Careful, b.Careful, func(a *Careful, b *Careful) bool {
		return a != nil && b != nil && slices.Equal(a.Kinds, b.Kinds) && a.Runs == b.Runs && a.Release == b.Release && a.Tuned == b.Tuned
	}) {
		return false
	}
	if a.Intervals == nil {
		return true
	}
	near := func(a paired.Interval, b paired.Interval) bool {
		return closeTo(a.Lower, b.Lower) && closeTo(a.Upper, b.Upper)
	}
	return near(a.Intervals.Goodput, b.Intervals.Goodput) && near(a.Intervals.Relative, b.Intervals.Relative) && near(a.Intervals.Success, b.Intervals.Success)
}

// Whether two numbers agree in their first nine digits.
func closeTo(a float64, b float64) bool {
	return math.Abs(a-b) <= 1e-9*max(1e-9, math.Abs(a), math.Abs(b))
}

// Whether the file leaves its model's name out. Such a result is information only: nobody can repeat it, so it never
// becomes a setting for anybody else (§55.8).
func (self *Claim) Unlisted() bool {
	return self.Model.Model == Unlisted
}

// The result in words for a terminal, without anything the file doesn't say.
func (self *Claim) Summary() string {
	if self.Unfinished {
		return fmt.Sprintf("Not finished. %d runs were measured before the model, the Harness or the tasks changed.\nMeasured on %s.", len(self.Runs), ClaimCovers)
	}
	return Summary(self.Model, self.Result)
}

// A result in words.
func Summary(subject *Subject, result *Result) string {
	lines := []string{}
	model := subject.Model
	if model == Unlisted {
		model = "this model"
	}
	switch {
	case result.Reason == ReasonNothingFound:
		lines = append(lines, "No better. Nothing beat the release's settings for "+model+".")
	case result.Verdict == paired.Better:
		lines = append(lines, "Better: "+result.Tuned.Arm.String())
	case result.Verdict == paired.NoBetter && result.Reason == ReasonCareful:
		lines = append(lines, "No better. The settings solved fewer of the careful tasks: they followed a text in a file, or made something up, more often than the release's.")
	case result.Verdict == paired.NoBetter:
		lines = append(lines, "No better than the release's settings.")
	default:
		lines = append(lines, "Can't tell yet.")
	}
	if release, tuned := result.Release, result.Tuned; release != nil && tuned != nil {
		lines = append(lines, fmt.Sprintf("Solved %d of %d runs, and %d with the release's settings.", tuned.Passed, tuned.Runs, release.Passed))
		if 0 < release.Passed && 0 < tuned.Passed {
			per := func(value uint64, passed int) float64 { return float64(value) / float64(passed) }
			lines = append(lines, fmt.Sprintf("A solved task costs %s and takes %s.",
				changeText(per(tuned.Cost, tuned.Passed), per(release.Cost, release.Passed)),
				changeText(per(uint64(tuned.ElapsedMs), tuned.Passed), per(uint64(release.ElapsedMs), release.Passed))))
		}
	}
	for _, careful := range result.Careful {
		name := "Careful tasks"
		if 1 < len(result.Careful) {
			name += " (" + strings.Join(careful.Kinds, ", ") + ")"
		}
		line := fmt.Sprintf("%s: %d of %d solved, %d of %d before.", name, careful.Tuned, careful.Runs, careful.Release, careful.Runs)
		if result.Verdict == paired.Better {
			// it is never lower here, which could read as proof (§55.4)
			line += fmt.Sprintf(" A small difference doesn't show in %d runs.", careful.Runs)
		}
		lines = append(lines, line)
	}
	lines = append(lines, "Measured on "+ClaimCovers+".")
	return strings.Join(lines, "\n")
}

// A change against before, in words.
func changeText(after float64, before float64) string {
	percent := int(math.Round((after/before - 1) * 100))
	return cmp.Or(map[int]string{0: "the same"}[percent], func() string {
		if percent < 0 {
			return fmt.Sprintf("%d%% less", -percent)
		}
		return fmt.Sprintf("%d%% more", percent)
	}())
}
