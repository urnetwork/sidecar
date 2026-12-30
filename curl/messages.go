package curl

import (
	"fmt"
	"io"
	"strings"
	"sync"
)

// A writer that several transfers share.
type sharedWriter struct {
	stateLock sync.Mutex
	writer    io.Writer
}

func (self *sharedWriter) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writer == nil {
		return len(data), nil
	}
	return self.writer.Write(data)
}

type emptyInput struct{}

func (emptyInput) Read([]byte) (int, error) { return 0, io.EOF }

func (self *run) print(text string) { _, _ = io.WriteString(self.stderr, text) }

// Says a warning, but with -s.
func (self *run) warn(format string, values ...any) {
	if !self.isSilent {
		self.wrap("Warning: ", fmt.Sprintf(format, values...))
	}
}

// Says a mistake, but with -s alone.
func (self *run) fail(format string, values ...any) {
	if !self.isSilent || self.showsErrors {
		self.wrap("curl: ", fmt.Sprintf(format, values...))
	}
}

// Says what only -v wants to know.
func (self *run) note(format string, values ...any) {
	if self.isVerbose && !self.isSilent {
		self.wrap("Note: ", fmt.Sprintf(format, values...))
	}
}

// Breaks a message as curl does: at the last space that fits, which stays at the line's end.
func (self *run) wrap(prefix string, text string) {
	width := self.args.Settings.LineWidth - len(prefix)
	lines := strings.Builder{}
	for width < len(text) {
		cut := width - 1
		for 0 < cut && text[cut] != ' ' && text[cut] != '\t' {
			cut--
		}
		if cut == 0 {
			cut = width - 1
		}
		lines.WriteString(prefix + text[:cut+1] + "\n")
		text = text[cut+1:]
	}
	if text != "" {
		lines.WriteString(prefix + text + "\n")
	}
	self.print(lines.String())
}

// A line of -v.
func (self *run) trace(mark string, text string) {
	if self.isVerbose {
		self.print(mark + " " + text)
	}
}
