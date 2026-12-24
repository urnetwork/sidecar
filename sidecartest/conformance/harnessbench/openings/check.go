//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The check of one pair: every request three times, each run judged from the harness's own record and kept, so that a
// check that was stopped goes on where it was and pays for nothing twice.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// One run to make.
type plannedRun struct {
	half   requestHalf
	place  int
	repeat int
}

// The run's name, which says only where its request is.
func (self *plannedRun) name() string {
	return fmt.Sprintf("%s/%02d-%d", self.half, self.place+1, self.repeat+1)
}

// What a finished run came to. It holds no word of the request.
type runRecord struct {
	Half   requestHalf `json:"half"`
	Place  int         `json:"place"`
	Repeat int         `json:"repeat"`
	Skill  string      `json:"skill"`
	Kind   string      `json:"kind"`
	Also   []string    `json:"also,omitempty"`
	// Every placed skill's opening.
	Openings map[string]sidecar.SkillOpening `json:"openings"`
	// The skills the run opened that aren't the release's: the harness's own, by their names.
	Others []string `json:"others,omitempty"`
	// The skills on which the harness's record and the requests it sent say different things. Their openings are "not
	// known".
	Disagreed []string `json:"disagreed,omitempty"`
	// Listed skills whose description the harness left out of the model's prompt.
	Undescribed []string       `json:"undescribed,omitempty"`
	Turns       int            `json:"turns"`
	Stop        string         `json:"stop,omitempty"`
	TimedOut    bool           `json:"timed_out,omitempty"`
	ExitCode    int            `json:"exit_code"`
	Calls       []*meteredCall `json:"calls"`
	Nano        nanoUsd        `json:"nano_usd"`
	// How the run's calls of our tools came out. Where most were errors, every opening is "not known".
	Tools toolUse `json:"tools"`
	// Whether a call's usage was missing, so that its cost here is the most it could have been.
	Broken     bool    `json:"broken,omitempty"`
	FirstBytes int     `json:"first_bytes"`
	Seconds    float64 `json:"seconds"`
}

// Whether the run's request got its skill: any skill that serves it.
func (self *runRecord) opening() sidecar.SkillOpening {
	opening := sidecar.SkillNotOpened
	for _, name := range append([]string{self.Skill}, self.Also...) {
		switch self.Openings[name] {
		case sidecar.SkillOpened:
			return sidecar.SkillOpened
		case sidecar.SkillNotOpened:
		default:
			opening = sidecar.SkillOpeningNotKnown
		}
	}
	return opening
}

// What a folder of runs was made with. A check goes on only with the same.
type checkPlan struct {
	Pair      *openingPair `json:"pair"`
	Release   string       `json:"release"`
	Installed string       `json:"installed"`
	OpensCore bool         `json:"opens_core"`
	// Over the requests, and over the skills' texts as they were placed.
	Requests string `json:"requests"`
	Skills   string `json:"skills"`
	// Over what the tools answer.
	Tools    string `json:"tools"`
	RunCount int    `json:"run_count"`
	Turns    int    `json:"turns"`
	Prices   string `json:"prices_read"`
	// Where the answers came from: the provider's address, or "scripted".
	Provider string `json:"provider"`
}

// One pair's check.
type openingCheck struct {
	settings *openingSettings
	pair     *openingPair
	price    *modelPrice
	plan     *checkPlan
	runner   openingRunner
	provider *openingProvider
	ledger   *moneyLedger
	requests *openingRequests
	// The pair's folder.
	folder string
	log    io.Writer

	stateLock sync.Mutex
	// The runs made since the check was started in which most answers of our tools were errors.
	brokenRunCount int
}

// Why a check ended before its last run.
var (
	errStoppedForMoney = errors.New("the check stopped at its limit of money; the runs it didn't make are not known")
	errPlanChanged     = errors.New("this folder's runs were made with other requests, skills, releases or settings: name a new folder")
)

// A digest of the skills as placed.
func skillsDigest(texts map[string]string) string {
	digest := sha256.New()
	for _, name := range sortedKeys(texts) {
		fmt.Fprintf(digest, "%s %d\n%s", name, len(texts[name]), texts[name])
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// Opens the pair's folder: a new one, or one made with the same plan.
func (self *openingCheck) open() error {
	if err := os.MkdirAll(self.folder, 0o700); err != nil {
		return err
	}
	if err := checkOutsideBench(self.folder); err != nil {
		return err
	}
	path := filepath.Join(self.folder, "plan.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return writeJson(path, self.plan)
	}
	if err != nil {
		return err
	}
	found := &checkPlan{}
	if err := json.Unmarshal(data, found); err != nil {
		return err
	}
	if !reflect.DeepEqual(found, self.plan) {
		return errPlanChanged
	}
	return nil
}

func writeJson(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// Every run, all the requests once before any of them twice, in an order that mixes skills and halves and is the same
// each time. A check that stops early has then seen every skill about as often.
func (self *openingCheck) runs() []*plannedRun {
	var runs []*plannedRun
	for repeat := range self.settings.RunCount {
		var round []*plannedRun
		for _, half := range requestHalves {
			for place := range self.requests.halfRequests[half] {
				round = append(round, &plannedRun{half: half, place: place, repeat: repeat})
			}
		}
		random := rand.New(rand.NewPCG(1, uint64(repeat)))
		random.Shuffle(len(round), func(i int, j int) { round[i], round[j] = round[j], round[i] })
		runs = append(runs, round...)
	}
	return runs
}

func (self *openingCheck) recordPath(run *plannedRun) string {
	return filepath.Join(self.folder, filepath.FromSlash(run.name()), "run.json")
}

// The records of the runs that are finished.
func readRunRecords(folder string) ([]*runRecord, error) {
	var records []*runRecord
	for _, half := range requestHalves {
		paths, err := filepath.Glob(filepath.Join(folder, string(half), "*", "run.json"))
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			record := &runRecord{}
			if err := json.Unmarshal(data, record); err != nil {
				return nil, err
			}
			records = append(records, record)
		}
	}
	return records, nil
}

// Makes the runs that aren't finished yet, or only the ones named.
func (self *openingCheck) run(ctx context.Context, only []*plannedRun) error {
	if err := self.open(); err != nil {
		return err
	}
	runs := only
	if runs == nil {
		runs = self.runs()
	}
	var left []*plannedRun
	for _, run := range runs {
		if _, err := os.Stat(self.recordPath(run)); errors.Is(err, os.ErrNotExist) {
			left = append(left, run)
		} else if err != nil {
			return err
		}
	}
	fmt.Fprintf(self.log, "%d of %d runs are finished already\n", len(runs)-len(left), len(runs))
	// a run that is under way when the check stops goes on to its end, since it is paid for
	stopped := make(chan struct{})
	var stopErr error
	stop := sync.OnceFunc(func() { close(stopped) })
	next := make(chan *plannedRun)
	var workers sync.WaitGroup
	for range max(1, self.settings.ParallelCount) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for run := range next {
				if err := self.runOne(ctx, run); err != nil {
					self.stateLock.Lock()
					if stopErr == nil {
						stopErr = err
					}
					self.stateLock.Unlock()
					stop()
				}
			}
		}()
	}
	for _, run := range left {
		select {
		case <-stopped:
		case <-ctx.Done():
		case next <- run:
			continue
		}
		break
	}
	close(next)
	workers.Wait()
	if stopErr != nil {
		return stopErr
	}
	return ctx.Err()
}

// Makes one run and keeps its record. A run the limit of money or an interruption cut is not kept, and is made again
// when the check goes on.
func (self *openingCheck) runOne(ctx context.Context, run *plannedRun) error {
	if _, stopped := self.ledger.state(); stopped {
		return errStoppedForMoney
	}
	request := self.requests.halfRequests[run.half][run.place]
	texts := self.runner.texts()
	if texts[request.Skill] == "" {
		return nil
	}
	directory, err := os.MkdirTemp(self.folder, "run-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	accepted := request.skills()
	meter := newRunMeter(self.settings, self.provider, self.pair, self.price, self.ledger, accepted, texts)
	started := time.Now()
	evidence, err := self.runner.run(ctx, directory, request, meter)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if run.half == halfJudge {
			// its words could hold the request's
			return fmt.Errorf("run %s couldn't be made", run.name())
		}
		return fmt.Errorf("run %s couldn't be made: %w", run.name(), err)
	}
	if refusal := meter.refused(); refusal != "" {
		// a wrong key or an empty account would make every run "not known", so the check stops at the first
		return fmt.Errorf("the provider refused every request of run %s: %s", run.name(), refusal)
	}
	record := judgeRun(run, request, evidence, meter, texts)
	record.Seconds = time.Since(started).Seconds()
	if record.Stop == stopMoney {
		return errStoppedForMoney
	}
	if ctx.Err() != nil && record.Stop == "" {
		return nil
	}
	if err := self.keep(run, record, evidence); err != nil {
		return err
	}
	spent, _ := self.ledger.state()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	note := ""
	if record.TimedOut {
		note = ", its time ran out"
	}
	if 0 < record.Tools.Errors {
		note += fmt.Sprintf(", %d of the %d answers of our tools were errors (%s)", record.Tools.Errors, record.Tools.Calls, record.Tools.failures())
	}
	fmt.Fprintf(self.log, "run %s: %d turns, %s%s; %s spent of %s\n", run.name(), record.Turns, record.Nano, note, spent, self.ledger.limit)
	if record.Tools.broken(self.settings) {
		self.brokenRunCount++
		if self.settings.BrokenRunCount <= self.brokenRunCount {
			return errToolsBroken(self.brokenRunCount)
		}
	}
	return nil
}

// Reads what a run opened from its record, and holds it against the requests the model was sent.
func judgeRun(run *plannedRun, request *openingRequest, evidence *runEvidence, meter *runMeter, texts map[string]string) *runRecord {
	meter.stateLock.Lock()
	defer meter.stateLock.Unlock()
	record := &runRecord{
		Half:       run.half,
		Place:      run.place,
		Repeat:     run.repeat,
		Skill:      request.Skill,
		Kind:       request.Kind,
		Also:       request.Also,
		Openings:   map[string]sidecar.SkillOpening{},
		Turns:      meter.turns,
		Stop:       meter.stop,
		TimedOut:   evidence.timedOut,
		ExitCode:   evidence.exitCode,
		Calls:      meter.calls,
		Broken:     meter.broken,
		FirstBytes: meter.firstByteCount,
	}
	transcript := &sidecar.SkillTranscript{
		Form:       evidence.form,
		Files:      evidence.files,
		SkillTexts: texts,
		Stopped:    meter.stop == stopOpened || meter.stop == stopTurns,
		Settings:   meter.settings.Opening,
	}
	for _, name := range sortedKeys(texts) {
		opening := transcript.Opening(name)
		reached := slices.Contains(meter.reached, name)
		if opening == sidecar.SkillOpened && !reached || opening == sidecar.SkillNotOpened && reached {
			record.Disagreed = append(record.Disagreed, name)
			opening = sidecar.SkillOpeningNotKnown
		}
		record.Openings[name] = opening
		if 0 < meter.turns && !meter.described[name] {
			record.Undescribed = append(record.Undescribed, name)
		}
	}
	record.Tools = *evidence.toolUse()
	if record.Tools.broken(meter.settings) {
		// an opening after a tool failed may be the failure's doing, and none may be too
		for name := range record.Openings {
			record.Openings[name] = sidecar.SkillOpeningNotKnown
		}
	}
	for _, name := range transcript.NamedOpenings() {
		// the core skill isn't among the texts of sidecar's Harness, whose prompt always has it
		if texts[name] == "" && name != sidecar.SkillName {
			record.Others = append(record.Others, name)
		}
	}
	for _, call := range meter.calls {
		record.Nano += call.Nano
	}
	return record
}

// Writes a finished run's folder in one step: its record, the harness's own files and what it printed.
func (self *openingCheck) keep(run *plannedRun, record *runRecord, evidence *runEvidence) error {
	final := filepath.Join(self.folder, filepath.FromSlash(run.name()))
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return err
	}
	staged, err := os.MkdirTemp(self.folder, "keep-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	for i, name := range evidence.names {
		path := filepath.Join(staged, "transcript", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, evidence.files[i], 0o600); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(staged, "output.txt"), []byte(evidence.output), 0o600); err != nil {
		return err
	}
	if err := writeJson(filepath.Join(staged, "run.json"), record); err != nil {
		return err
	}
	return os.Rename(staged, final)
}

// Forgets the finished runs whose answer isn't known, so that the check makes them again. They are paid for again.
func (self *openingCheck) forgetNotKnown() error {
	for _, run := range self.runs() {
		data, err := os.ReadFile(self.recordPath(run))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		record := &runRecord{}
		if err := json.Unmarshal(data, record); err != nil {
			return err
		}
		if record.opening() == sidecar.SkillOpeningNotKnown {
			if err := os.RemoveAll(filepath.Dir(self.recordPath(run))); err != nil {
				return err
			}
		}
	}
	return nil
}
