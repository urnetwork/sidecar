//go:build !ios_extension && !sidecar_http

// What a Go app said (DESIGN-UI T73): its standard output and error, line by line, on the device it ran on, the newest
// within a limit, a fixed size counted for each line beside its text. The words are the program's own and so untrusted.
// A line of the app's says so itself, never the program: GoAppLogLine.App. The log of the last run stays in the network's
// local store until the next one replaces it.

package sidecar

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// The longest line, past which it is cut into more.
const goAppLogLineByteCount = 16 * 1024

// What each line counts beside its text, so that empty lines end too.
const goAppLogLineHeadByteCount = 64

// How far back the reason of a failed run is looked for: a trace of all goroutines comes after it.
const goAppLogTraceLineCount = 10000

// One line of a Go app's log.
type GoAppLogLine struct {
	// rises by one with each line of a log
	Seq      uint64 `json:"seq"`
	AtMillis int64  `json:"at_millis"`
	Text     string `json:"text"`
	// the app said it about the program
	App bool `json:"app,omitempty"`
}

// One Go app's log on this device. Safe for concurrent use.
type goAppLog struct {
	store        SidecarStore
	clock        Clock
	name         string
	maxByteCount int
	// told after a line, once until it was read
	changed func()

	stateLock sync.Mutex
	lines     []*GoAppLogLine
	byteCount int
	lastSeq   uint64
	partial   []byte
	acts      []*GoAppAct
	actCount  int
}

// What is kept of a log between runs of the app.
type goAppLogFile struct {
	Lines    []*GoAppLogLine `json:"lines"`
	Acts     []*GoAppAct     `json:"acts"`
	ActCount int             `json:"act_count"`
}

// The log of appKey, with what the last run left. One that doesn't read starts empty: it is no one's only copy.
func newGoAppLog(localStore SidecarStore, clock Clock, appKey string, maxByteCount int, changed func()) (*goAppLog, error) {
	store, err := localStore.Directory(goAppLocalDirectory, goAppLocalClass)
	if err != nil {
		return nil, err
	}
	self := &goAppLog{store: store, clock: clock, name: "log-" + goAppFileName(appKey), maxByteCount: maxByteCount, changed: changed}
	kept := &goAppLogFile{}
	if data, err := readGoAppLocalFile(store, self.name); err == nil && data != nil && json.Unmarshal(data, kept) == nil {
		self.lines, self.acts, self.actCount = kept.Lines, kept.Acts, kept.ActCount
		for _, line := range self.lines {
			self.byteCount += goAppLogLineHeadByteCount + len(line.Text)
			self.lastSeq = max(self.lastSeq, line.Seq)
		}
	}
	return self, nil
}

// Takes what the program wrote.
func (self *goAppLog) write(content []byte, droppedByteCount int64) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.partial = append(self.partial, content...)
		for {
			end := bytes.IndexByte(self.partial, '\n')
			if end < 0 && len(self.partial) <= goAppLogLineByteCount {
				break
			}
			if end < 0 || goAppLogLineByteCount < end {
				// cut before a letter, or anywhere in bytes that aren't text
				end = goAppLogLineByteCount
				for back := range utf8.UTFMax {
					if utf8.RuneStart(self.partial[end-back]) {
						end -= back
						break
					}
				}
				self.addWithLock(string(self.partial[:end]), false)
				self.partial = self.partial[end:]
				continue
			}
			self.addWithLock(strings.TrimSuffix(string(self.partial[:end]), "\r"), false)
			self.partial = self.partial[end+1:]
		}
		if 0 < droppedByteCount {
			self.addWithLock("the Go app wrote more than is kept, so some of it is missing here", true)
		}
	}()
	self.changed()
}

// Adds a line and drops the oldest past the log's size. The caller holds the lock.
func (self *goAppLog) addWithLock(text string, app bool) {
	self.lastSeq += 1
	text = strings.ToValidUTF8(text, "�")
	self.lines = append(self.lines, &GoAppLogLine{Seq: self.lastSeq, AtMillis: self.clock.Now().UnixMilli(), Text: text, App: app})
	self.byteCount += goAppLogLineHeadByteCount + len(text)
	dropCount := 0
	for self.maxByteCount < self.byteCount {
		self.byteCount -= goAppLogLineHeadByteCount + len(self.lines[dropCount].Text)
		dropCount += 1
	}
	self.lines = self.lines[dropCount:]
}

// A line of the app's own.
func (self *goAppLog) note(text string) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.addWithLock(text, true)
	}()
	self.changed()
}

// Keeps an act among the newest ones that a page shows.
func (self *goAppLog) act(act *GoAppAct) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.actCount += 1
		self.acts = append(self.acts, act)
		self.acts = self.acts[max(0, len(self.acts)-goAppActShownCount):]
	}()
	self.changed()
}

// The newest acts first, and how many there were in all.
func (self *goAppLog) lastActs() ([]*GoAppAct, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	acts := make([]*GoAppAct, 0, len(self.acts))
	for i := len(self.acts) - 1; 0 <= i; i -= 1 {
		acts = append(acts, self.acts[i])
	}
	return acts, self.actCount
}

// What the program said last of why it failed: the line by which Go's own runtime ends it, "panic: " or "fatal error: ",
// without the trace after it, or else its last line. panicked says that it is the first.
func (self *goAppLog) lastWords() (words string, panicked bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	last := strings.ToValidUTF8(string(self.partial), "�")
	texts := []string{last}
	for i := len(self.lines) - 1; 0 <= i && len(texts) < goAppLogTraceLineCount; i -= 1 {
		if !self.lines[i].App {
			texts = append(texts, self.lines[i].Text)
		}
	}
	for _, text := range texts {
		if strings.HasPrefix(text, "panic: ") || strings.HasPrefix(text, "fatal error: ") {
			return text, true
		}
		if strings.TrimSpace(last) == "" {
			last = text
		}
	}
	return last, false
}

// The newest line's seq, 0 for an empty log.
func (self *goAppLog) last() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lastSeq
}

// The newest lines after afterSeq that maxByteCount has room for, the oldest first, and whether there are more after it.
func (self *goAppLog) after(afterSeq uint64, maxByteCount int) ([]*GoAppLogLine, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	from, byteCount := len(self.lines), 0
	for 0 < from && afterSeq < self.lines[from-1].Seq {
		byteCount += goAppLogLineHeadByteCount + len(self.lines[from-1].Text)
		if maxByteCount < byteCount {
			return slices.Clone(self.lines[from:]), true
		}
		from -= 1
	}
	// the log itself may have dropped some
	return slices.Clone(self.lines[from:]), from < len(self.lines) && afterSeq+1 < self.lines[from].Seq
}

// The lines before beforeSeq, 0 for the newest, that hold search, at most limit of them, the oldest first, and whether
// there are more before them.
func (self *goAppLog) page(search string, beforeSeq uint64, limit int) ([]*GoAppLogLine, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return pageOfGoAppLog(self.lines, search, beforeSeq, limit)
}

// The same of lines that nobody changes.
func pageOfGoAppLog(lines []*GoAppLogLine, search string, beforeSeq uint64, limit int) ([]*GoAppLogLine, bool) {
	search = strings.ToLower(search)
	found, more := []*GoAppLogLine{}, false
	for i := len(lines) - 1; 0 <= i; i -= 1 {
		line := lines[i]
		if beforeSeq != 0 && beforeSeq <= line.Seq || !strings.Contains(strings.ToLower(line.Text), search) {
			continue
		}
		if len(found) == limit {
			more = true
			break
		}
		found = append(found, line)
	}
	slices.Reverse(found)
	return found, more
}

// Keeps the log for when no run is there. The last line may have had no end.
func (self *goAppLog) save() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.partial) {
		self.addWithLock(string(self.partial), false)
		self.partial = nil
	}
	data, err := json.Marshal(&goAppLogFile{Lines: self.lines, Acts: self.acts, ActCount: self.actCount})
	if err == nil {
		// what isn't kept is only missing on this device's own page
		_ = writeGoAppLocalFile(self.store, self.name, data)
	}
}
