//go:build !ios_extension && !sidecar_http

// What a Go app said (DESIGN-UI T73): its standard output and error, line by line, on the device it ran on, the newest
// within a limit. The words are the program's own and so untrusted. A line of the app's says so itself, never the
// program: GoAppLogLine.App. The log of the last run stays in the network's local store until the next one replaces it.

package sidecar

import (
	"encoding/json"
	"strings"
	"sync"
	"unicode/utf8"
)

// The longest line, past which it is cut into more.
const goAppLogLineByteCount = 16 * 1024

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
			self.byteCount += len(line.Text)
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
			end := strings.IndexByte(string(self.partial), '\n')
			if end < 0 {
				if len(self.partial) < goAppLogLineByteCount {
					break
				}
				end = goAppLogLineByteCount
				for 0 < end && !utf8.RuneStart(self.partial[end-1]) {
					end -= 1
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

func (self *goAppLog) addWithLock(text string, app bool) {
	self.lastSeq += 1
	text = strings.ToValidUTF8(text, "�")
	self.lines = append(self.lines, &GoAppLogLine{Seq: self.lastSeq, AtMillis: self.clock.Now().UnixMilli(), Text: text, App: app})
	self.byteCount += len(text)
	dropCount := 0
	for self.maxByteCount < self.byteCount {
		self.byteCount -= len(self.lines[dropCount].Text)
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

// The last line that the program said, for a run that failed.
func (self *goAppLog) lastLine() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.partial) {
		return strings.ToValidUTF8(string(self.partial), "�")
	}
	for i := len(self.lines) - 1; 0 <= i; i -= 1 {
		if !self.lines[i].App && strings.TrimSpace(self.lines[i].Text) != "" {
			return self.lines[i].Text
		}
	}
	return ""
}

// The lines before beforeSeq, 0 for the newest, that hold search, at most limit of them, the oldest first, and whether
// there are more before them.
func (self *goAppLog) page(search string, beforeSeq uint64, limit int) ([]*GoAppLogLine, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	search = strings.ToLower(search)
	found := []*GoAppLogLine{}
	for i := len(self.lines) - 1; 0 <= i; i -= 1 {
		line := self.lines[i]
		if beforeSeq != 0 && beforeSeq <= line.Seq || !strings.Contains(strings.ToLower(line.Text), search) {
			continue
		}
		if len(found) == limit {
			return found, true
		}
		found = append([]*GoAppLogLine{line}, found...)
	}
	return found, false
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
