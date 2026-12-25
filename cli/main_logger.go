// The daemon's stderr logger, which every build of the package links (main.go's and main_ur_engine.go's).

package main

import (
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// A daemon's logger: stderr, never stdout, which an MCP relay owns, and §5.9's size-bounded log/, since an auto-spawned
// daemon has no stderr (daemon_log_file.go). Verbose levels are off.
type urStderrLogger struct {
	stateLock sync.Mutex
	out       io.Writer
	// nil writes to out alone
	file *urDaemonLogFile
}

// A logger on out.
func newUrStderrLogger(out io.Writer) sidecar.Logger {
	return &urStderrLogger{out: out}
}

// A logger on out that also writes file.
func newUrDaemonLogger(out io.Writer, file *urDaemonLogFile) sidecar.Logger {
	return &urStderrLogger{out: out, file: file}
}

// text as a log may hold it: a key or an invite must never reach a log line (I-7), and one line stays one.
func urDaemonLogText(text string) string {
	return strings.ReplaceAll(strings.TrimRight(sidecar.RedactCredentials(text), "\n"), "\n", "\n  ")
}

func (self *urStderrLogger) line(prefix string, text string) {
	text = urDaemonLogText(text)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		fmt.Fprintf(self.out, "%s%s\n", prefix, text)
	}()
	if self.file != nil {
		self.file.write(prefix + text)
	}
}

func (self *urStderrLogger) Info(args ...any) {
	self.line("I ", fmt.Sprint(args...))
}

func (self *urStderrLogger) Infof(format string, args ...any) {
	self.line("I ", fmt.Sprintf(format, args...))
}

func (self *urStderrLogger) Warningf(format string, args ...any) {
	self.line("W ", fmt.Sprintf(format, args...))
}

func (self *urStderrLogger) Errorf(format string, args ...any) {
	self.line("E ", fmt.Sprintf(format, args...))
}

func (self *urStderrLogger) V(level int32) sidecar.Verbose {
	return urQuietVerbose{}
}

// Verbose levels, off.
type urQuietVerbose struct{}

func (self urQuietVerbose) Enabled() bool {
	return false
}

func (self urQuietVerbose) Info(args ...any) {}

func (self urQuietVerbose) Infof(format string, args ...any) {}
