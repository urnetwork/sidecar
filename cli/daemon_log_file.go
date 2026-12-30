// The daemon's own log on disk (DESIGN 5.9's log/): each line it says to stderr is also written to <state>/log/ur.log,
// with its time, since nobody reads the stderr of a daemon that ur started by itself, that launchd runs or that Windows
// starts at logon. A person who asks why their daemon stopped reads it there: each one that ends says so and why, and
// where the last line is no such end, the daemon crashed, and ur-crash.txt beside it says how (daemon_crash_file.go), or
// was killed.
//
//	bound     ur.log that would pass FileMaxByteCount becomes ur.log.1, each older file moving up one, and the oldest of
//	          FileMaxCount goes, so the folder never holds more than the two multiplied
//	whose     a daemon writes only once it holds its instance's lock, so one that finds another running leaves that
//	          one's log alone; what it said until then is kept in memory and written first. One that ends before it
//	          holds the lock writes what it said and why it ended. An ephemeral daemon keeps nothing on disk
//	content   what stderr gets, opaque ids and no secret (I-13), with every credential covered (I-7); the folder is
//	          0700 and each file 0600. No bundle for support takes it (DESIGN-COMPUTE 28.7)
//	failures  a disk that is full or a folder that cannot be made loses lines and never holds the daemon up; the next
//	          line tries again
//
// Safe for concurrent use.

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// Under <state>.
const (
	urDaemonLogDirectoryName = "log"
	urDaemonLogFileName      = "ur.log"
)

// The bounds of the daemon's log.
type urDaemonLogSettings struct {
	// The most one file holds: 4 MiB, some weeks of a daemon at work. A longer line is cut to it. Positive.
	FileMaxByteCount int
	// The most files kept, the one written among them: 4, so 16 MiB in all. Below 1 writes no log.
	FileMaxCount int
	// The most lines kept in memory until the daemon holds its lock, a later one dropped: 256.
	PendingMaxCount int
	// The most one crash file holds once the next daemon has started: 1 MiB, a trace of thousands of goroutines. Not
	// negative.
	CrashFileMaxByteCount int
	// The most crash files kept, the running daemon's own among them: 4. Below 1 writes none.
	CrashFileMaxCount int
}

// The defaults, a fresh value each call.
func defaultUrDaemonLogSettings() *urDaemonLogSettings {
	return &urDaemonLogSettings{
		FileMaxByteCount:      4 * 1024 * 1024,
		FileMaxCount:          4,
		PendingMaxCount:       256,
		CrashFileMaxByteCount: 1024 * 1024,
		CrashFileMaxCount:     4,
	}
}

// The log of one daemon process. See the file header.
type urDaemonLogFile struct {
	settings *urDaemonLogSettings
	now      func() time.Time

	stateLock sync.Mutex
	// <state>/log, "" until at names it
	directory string
	pending   []string
	// the daemon holds its lock
	open bool
	// nothing is written any more
	closed    bool
	file      *os.File
	byteCount int
}

// A log that keeps its lines in memory until at and start say where it stands and that it may write.
func newUrDaemonLogFile(settings *urDaemonLogSettings, now func() time.Time) *urDaemonLogFile {
	return &urDaemonLogFile{settings: settings, now: now, closed: settings.FileMaxCount < 1}
}

// Where a daemon of stateDirectory writes its log, and whether one ever did.
func urDaemonLogPath(stateDirectory string) (path string, written bool) {
	path = filepath.Join(stateDirectory, urDaemonLogDirectoryName, urDaemonLogFileName)
	info, err := os.Stat(path)
	return path, err == nil && info.Mode().IsRegular()
}

// Names the daemon's state directory, before the daemon holds its lock.
func (self *urDaemonLogFile) at(stateDirectory string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.directory = filepath.Join(stateDirectory, urDaemonLogDirectoryName)
}

// The daemon holds its lock: writes what waited, and every line from here on.
func (self *urDaemonLogFile) start() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.startWithLock()
}

// self.stateLock is held.
func (self *urDaemonLogFile) startWithLock() {
	if self.directory == "" || self.open || self.closed {
		return
	}
	self.open = true
	for _, line := range self.pending {
		self.appendWithLock(line)
	}
	self.pending = nil
}

// Another daemon holds the lock and its log, or this one keeps nothing on disk: drops what waited and all that comes.
func (self *urDaemonLogFile) drop() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closeWithLock()
}

// The daemon ends, for err, or for nil as reason says. One that fails before it held its lock writes what waited too.
func (self *urDaemonLogFile) end(err error, reason sidecar.SupportLogStopReason) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	line := "I [ur]the daemon ended: " + urDaemonLogStopText(reason)
	if err != nil {
		self.startWithLock()
		line = "E [ur]the daemon ended: " + urDaemonLogText(err.Error())
	}
	if self.open && !self.closed {
		self.appendWithLock(self.lineOf(line))
	}
	self.closeWithLock()
}

// The daemon's end as runUrDaemon returns, deferred there: as ended says, or as a crash where a panic ends it, which goes
// on to stderr and the crash file with its stack as if nothing had met it. A panic elsewhere in the process ends it with
// no word here.
func (self *urDaemonLogFile) endDeferred(ended func() (error, sidecar.SupportLogStopReason)) {
	if panicked := recover(); panicked != nil {
		self.end(fmt.Errorf("it crashed: %v", panicked), sidecar.SupportLogStopReasonFailed)
		panic(panicked)
	}
	self.end(ended())
}

// Why a daemon that did not fail ended.
func urDaemonLogStopText(reason sidecar.SupportLogStopReason) string {
	switch reason {
	case sidecar.SupportLogStopReasonIdle:
		return "nothing used it, and the next ur starts it again"
	case sidecar.SupportLogStopReasonSignal:
		return "a signal stopped it, as at a sign-out, a shutdown or Ctrl-C"
	}
	return "it was closed"
}

// text as the file holds it, with the time.
func (self *urDaemonLogFile) lineOf(text string) string {
	return self.now().UTC().Format("2006-01-02T15:04:05.000Z ") + text + "\n"
}

// self.stateLock is held.
func (self *urDaemonLogFile) closeWithLock() {
	self.closed, self.pending = true, nil
	if self.file != nil {
		self.file.Close()
		self.file = nil
	}
}

// One line, its credentials already covered.
func (self *urDaemonLogFile) write(text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	line := self.lineOf(text)
	if !self.open {
		if len(self.pending) < self.settings.PendingMaxCount {
			self.pending = append(self.pending, line)
		}
		return
	}
	self.appendWithLock(line)
}

// self.stateLock is held.
func (self *urDaemonLogFile) appendWithLock(line string) {
	if self.settings.FileMaxByteCount < len(line) {
		line = line[:max(self.settings.FileMaxByteCount-1, 0)] + "\n"
	}
	if self.file == nil && !self.openWithLock(0) {
		return
	}
	if 0 < self.byteCount && self.settings.FileMaxByteCount < self.byteCount+len(line) {
		// Windows moves no file that is open
		self.file.Close()
		self.file = nil
		self.shiftWithLock()
		// emptied where it could not be moved, so the bound holds in any case
		if !self.openWithLock(os.O_TRUNC) {
			return
		}
	}
	count, err := self.file.WriteString(line)
	self.byteCount += count
	if err != nil {
		self.file.Close()
		self.file = nil
	}
}

// Opens the file that is written, with flag beside its own. self.stateLock is held.
func (self *urDaemonLogFile) openWithLock(flag int) bool {
	if err := os.MkdirAll(self.directory, 0o700); err != nil {
		return false
	}
	file, err := os.OpenFile(self.path(0), os.O_APPEND|os.O_CREATE|os.O_WRONLY|flag, 0o600)
	if err != nil {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return false
	}
	self.file, self.byteCount = file, int(info.Size())
	return true
}

// Moves each file up one, the oldest going. self.stateLock is held.
func (self *urDaemonLogFile) shiftWithLock() {
	for index := self.settings.FileMaxCount - 1; 0 < index; index-- {
		os.Rename(self.path(index-1), self.path(index))
	}
}

// The index-th file, the one written being 0.
func (self *urDaemonLogFile) path(index int) string {
	path := filepath.Join(self.directory, urDaemonLogFileName)
	if index == 0 {
		return path
	}
	return path + "." + strconv.Itoa(index)
}
