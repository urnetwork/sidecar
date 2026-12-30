// The alarms, service errors and watchdogs a case saw, and which of them it caused (INTEGRATION.md 10.3's check 7). A
// case names what it causes before it reads the rest as surprises, and an effect it promised that never came is a
// finding too: a fault that raised nothing did not reach what it names. What the ordinary run of any case causes has one
// rule for all of them, which looks at each error with its time (Explain).

package sidecartest

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// What kind of surprise it is.
type CaseSurpriseKind string

const (
	CaseSurpriseAlarm    CaseSurpriseKind = "alarm"
	CaseSurpriseError    CaseSurpriseKind = "error"
	CaseSurpriseWatchdog CaseSurpriseKind = "watchdog"
)

// glog's header at the start of a line: its severity, the month and day, and the local time.
var caseGlogHeader = regexp.MustCompile(`^([IWEF])(\d{4} )(\d{2}:\d{2}:\d{2}\.\d+)?`)

// The time a line's glog header gives, zero without one. The header leaves the year out: it is the latest that does not
// put the line past now.
func CaseLogLineTime(line string, now time.Time) time.Time {
	match := caseGlogHeader.FindStringSubmatch(line)
	if match == nil || match[3] == "" {
		return time.Time{}
	}
	for _, year := range []int{now.Local().Year(), now.Local().Year() - 1} {
		at, err := time.ParseInLocation("2006 0102 15:04:05", fmt.Sprintf("%d %s%s", year, match[2], match[3]), time.Local)
		// a header is written before the line reaches whoever reads it, by the same clock
		if err == nil && !at.After(now.Add(time.Minute)) {
			return at
		}
	}
	return time.Time{}
}

// The words a watchdog logs as it fires, connect's teardown and progress watchdogs among them. Each names a stall the
// code saw by itself, at whatever level it logs it.
var caseWatchdogWords = regexp.MustCompile(`(?i)\bwatchdog\b|\bstalled for\b|\babandon(ed|ing) (the )?teardown\b`)

// What says of itself that nobody had handled it, at whatever level it is logged: a panic that connect's or server's
// HandleError took, one in the handler that cleans up after it, and what the runtime prints as it ends a process.
var caseUnhandledWords = regexp.MustCompile(`\bUnexpected error: |\bRescue handler panic\b|^panic: |^fatal error: `)

type caseSurprise struct {
	kind   CaseSurpriseKind
	source string
	text   string
	// when it was said, zero where its source tells no time
	at time.Time
}

func (self *caseSurprise) String() string {
	return fmt.Sprintf("%s from %s: %s", self.kind, self.source, caseClip(self.text, 400))
}

type caseSurpriseWant struct {
	reason   string
	kind     CaseSurpriseKind
	pattern  *regexp.Regexp
	minCount int
	maxCount int
}

// Safe for concurrent use: a service's log and a device's events feed it from their own goroutines.
type CaseSurprises struct {
	log *CaseLog

	stateLock sync.Mutex
	// what each source gave to look at, by source: a source that gave nothing was not listened to
	sourceCounts map[string]int
	surprises    []*caseSurprise
	wants        []*caseSurpriseWant
	explain      func(text string, at time.Time) string
	// read at the close, before the rest is judged
	collects []func(ctx context.Context) error
}

func newCaseSurprises(log *CaseLog) *CaseSurprises {
	return &CaseSurprises{log: log, sourceCounts: map[string]int{}}
}

// A source the case listens to. One that gives not a line or an event by the close is a finding, unless quiet says it
// may stay silent, as a device's alarms do.
func (self *CaseSurprises) Listen(source string, quiet bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.sourceCounts[source]; !ok {
		self.sourceCounts[source] = 0
	}
	if quiet {
		self.sourceCounts[source] += 1
	}
}

// Feeds source's lines or metrics at the close, once everything that writes them has stopped.
func (self *CaseSurprises) Collect(collect func(ctx context.Context) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.collects = append(self.collects, collect)
}

func (self *CaseSurprises) add(kind CaseSurpriseKind, source string, text string, at time.Time) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sourceCounts[source] += 1
		self.surprises = append(self.surprises, &caseSurprise{kind: kind, source: source, text: text, at: at})
	}()
	self.log.Add(source, string(kind), caseClip(text, 200), nil)
}

// An alarm source raised, by its name.
func (self *CaseSurprises) Alarm(source string, name string, detail string) {
	self.add(CaseSurpriseAlarm, source, strings.TrimSpace(name+" "+detail), time.Now())
}

// An error source logs now.
func (self *CaseSurprises) Error(source string, line string) {
	self.add(CaseSurpriseError, source, strings.TrimSpace(line), time.Now())
}

// One line of source's log: a surprise when its glog header says error or fatal, when it says that nobody had handled
// what it reports, or when a watchdog wrote it, and only counted otherwise.
func (self *CaseSurprises) LogLine(source string, line string) {
	match := caseGlogHeader.FindStringSubmatch(line)
	self.logLine(source, line, match != nil && (match[1] == "E" || match[1] == "F"))
}

// LogLine for a native `ur` daemon, whose own lines start with their severity's letter alone.
func (self *CaseSurprises) DaemonLine(source string, line string) {
	if strings.HasPrefix(line, "E ") {
		self.logLine(source, line, true)
		return
	}
	self.LogLine(source, line)
}

func (self *CaseSurprises) logLine(source string, line string, says bool) {
	switch {
	case says || caseUnhandledWords.MatchString(line):
		self.add(CaseSurpriseError, source, strings.TrimSpace(line), CaseLogLineTime(line, time.Now()))
	case caseWatchdogWords.MatchString(line):
		self.add(CaseSurpriseWatchdog, source, strings.TrimSpace(line), CaseLogLineTime(line, time.Now()))
	default:
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sourceCounts[source] += 1
	}
}

// The case causes minCount to maxCount surprises of kind that match pattern, for reason. Fewer is a finding as much as
// more: what the case says it caused must have happened. A minCount of zero is for what a race the case holds may or
// may not raise, and reason must say which.
func (self *CaseSurprises) Expect(reason string, kind CaseSurpriseKind, pattern string, minCount int, maxCount int) error {
	compiled, err := regexp.Compile(pattern)
	if err == nil && (strings.TrimSpace(reason) == "" || pattern == "" || maxCount < max(minCount, 1)) {
		err = &CaseUnscriptedError{Piece: "surprises", Call: "expect", Why: "it needs a reason, a pattern and a count of at least one"}
	}
	self.log.Add("surprises", "expect "+string(kind), fmt.Sprintf("%d to %d of %q: %s", minCount, maxCount, pattern, reason), err)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.wants = append(self.wants, &caseSurpriseWant{reason: reason, kind: kind, pattern: compiled, minCount: minCount, maxCount: maxCount})
	return nil
}

// The rule for what the ordinary run of any case makes a program log as an error: explain gives the reason such a line at
// such a time is one of those, or "" for a surprise, and is asked at the close, once every source has been read. A line
// whose time no source tells is not asked about. The case's own promises come first, and what it only allows after.
func (self *CaseSurprises) Explain(explain func(text string, at time.Time) (reason string)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.explain = explain
}

func (self *CaseSurprises) read(ctx context.Context) (*CaseReading, error) {
	reading := NewCaseReading()
	collects := func() []func(ctx context.Context) error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.collects)
	}()
	for _, collect := range collects {
		if err := collect(ctx); err != nil {
			reading.Findf("a source did not read: %v", err)
		}
	}
	surprises, wants, explain := func() ([]*caseSurprise, []*caseSurpriseWant, func(text string, at time.Time) string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		reading.Looked("sources", len(self.sourceCounts))
		for source, count := range self.sourceCounts {
			reading.Looked(source, count)
		}
		return slices.Clone(self.surprises), slices.Clone(self.wants), self.explain
	}()
	matches := make([][]string, len(wants))
	reasonCounts := map[string]int{}
	for _, surprise := range surprises {
		index := slices.IndexFunc(wants, func(want *caseSurpriseWant) bool {
			return want.kind == surprise.kind && want.pattern.MatchString(surprise.text)
		})
		if (index < 0 || wants[index].minCount == 0) && surprise.kind == CaseSurpriseError && explain != nil && !surprise.at.IsZero() {
			if reason := explain(surprise.text, surprise.at); reason != "" {
				reasonCounts[reason] += 1
				continue
			}
		}
		if index < 0 {
			reading.Findf("%s", surprise)
			continue
		}
		matches[index] = append(matches[index], fmt.Sprintf("%s (at %s)", surprise, surprise.at.UTC().Format("15:04:05.000")))
	}
	for reason, count := range reasonCounts {
		reading.Note("caused: "+reason, fmt.Sprint(count))
	}
	for index, want := range wants {
		count := len(matches[index])
		reading.Note("caused: "+want.reason, fmt.Sprint(count))
		if count < want.minCount || want.maxCount < count {
			reading.Findf("%d %ss match %q, want %d to %d: %s", count, want.kind, want.pattern, want.minCount, want.maxCount, want.reason)
			for _, match := range matches[index][:min(count, 8)] {
				reading.Findf("counted: %s", match)
			}
		}
	}
	return reading, nil
}
