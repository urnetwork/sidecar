// What the Go runtime says as a daemon crashes (DESIGN 5.9's log/): <state>/log/ur-crash.txt, beside the daemon's own log.
// A panic in any goroutine but the daemon's first, a fatal error and a signal of the runtime's own end the process with
// their words on stderr alone, which nobody reads of a daemon that ur started by itself, and its log only stops.
//
//	bound     the runtime writes as the process dies, so nothing can be cut then: the next daemon cuts the file to
//	          CrashFileMaxByteCount, its first bytes kept, since they say what happened, and moves each file up one, the
//	          oldest of CrashFileMaxCount going
//	whose     a daemon that holds its instance's lock. An ephemeral one too, which has no log: its machine signs in once,
//	          so one that crashes takes the machine's network along, and nothing else would say why. One that ends in
//	          order takes its empty file away, so an ephemeral daemon leaves nothing but a crash. An app that runs the
//	          daemon in its own process has a file of its own (the sdk's crash_output.go)
//	content   a Go trace: the panic's words, functions, files of the source and addresses. The folder is 0700 and each
//	          file 0600. No bundle for support takes it (DESIGN-COMPUTE 28.7): ur doctor names it to the person
//	failures  a file that cannot be made loses the trace and never holds the daemon up

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
)

// Under <state>/log.
const urDaemonCrashFileName = "ur-crash.txt"

// The crash file of one daemon process. See the file header. Its two calls come from runUrDaemon alone.
type urDaemonCrashFile struct {
	settings *urDaemonLogSettings
	// "" until start made it, and again once end took it away
	path string
}

func newUrDaemonCrashFile(settings *urDaemonLogSettings) *urDaemonCrashFile {
	return &urDaemonCrashFile{settings: settings}
}

// The daemon of stateDirectory holds its lock: from here on a crash of this process is written there too. Answers whether
// the daemon before it left a crash.
func (self *urDaemonCrashFile) start(stateDirectory string) (crashed bool, err error) {
	if self.settings.CrashFileMaxCount < 1 {
		return false, nil
	}
	path := urDaemonCrashPath(stateDirectory, 0)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return false, err
	case !info.Mode().IsRegular():
		return false, fmt.Errorf("%s is no regular file", path)
	case 0 < info.Size():
		crashed = true
		if int64(self.settings.CrashFileMaxByteCount) < info.Size() {
			os.Truncate(path, int64(self.settings.CrashFileMaxByteCount))
		}
		for index := self.settings.CrashFileMaxCount - 1; 0 < index; index-- {
			os.Rename(urDaemonCrashPath(stateDirectory, index-1), urDaemonCrashPath(stateDirectory, index))
		}
	}
	// emptied where it could not be moved, so that what it holds is this daemon's
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return crashed, err
	}
	// the runtime keeps a descriptor of its own
	defer file.Close()
	if err := debug.SetCrashOutput(file, debug.CrashOptions{}); err != nil {
		return crashed, err
	}
	self.path = path
	return crashed, nil
}

// Starts file for the daemon of stateDirectory, which says to log what came of the one before it and that a crash of its own
// would leave nothing.
func startUrDaemonCrashFile(file *urDaemonCrashFile, stateDirectory string, log sidecar.Logger) {
	crashed, err := file.start(stateDirectory)
	if err != nil {
		log.Warningf("[ur]a crash of this daemon will leave no trace: %s", err)
	}
	if crashed {
		log.Warningf("[ur]the daemon before this one crashed, and ur doctor names its trace")
	}
}

// The daemon ends in order, its lock still held: takes the empty file away, and the folder where nothing else is in it.
func (self *urDaemonCrashFile) end() {
	if self.path == "" {
		return
	}
	// first, since Windows removes no file that is open
	debug.SetCrashOutput(nil, debug.CrashOptions{})
	if info, err := os.Lstat(self.path); err == nil && info.Size() == 0 {
		os.Remove(self.path)
		// refused where it holds anything
		os.Remove(filepath.Dir(self.path))
	}
	self.path = ""
}

// The index-th crash file of stateDirectory's daemons, the last crash being 0 until the next daemon starts.
func urDaemonCrashPath(stateDirectory string, index int) string {
	path := filepath.Join(stateDirectory, urDaemonLogDirectoryName, urDaemonCrashFileName)
	if index == 0 {
		return path
	}
	return path + "." + strconv.Itoa(index)
}

// A crash that a daemon left.
type urDaemonCrash struct {
	path string
	at   time.Time
}

// What the daemons of stateDirectory left of their crashes, the newest first.
func urDaemonCrashes(stateDirectory string, settings *urDaemonLogSettings) []urDaemonCrash {
	crashes := []urDaemonCrash{}
	for index := range settings.CrashFileMaxCount {
		if crash, crashed := urDaemonCrashAt(stateDirectory, index); crashed {
			crashes = append(crashes, crash)
		}
	}
	return crashes
}

// The crash in the index-th file, if it holds one: an empty file is of a daemon that runs, or that was killed.
func urDaemonCrashAt(stateDirectory string, index int) (urDaemonCrash, bool) {
	path := urDaemonCrashPath(stateDirectory, index)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return urDaemonCrash{}, false
	}
	return urDaemonCrash{path: path, at: info.ModTime()}, true
}
