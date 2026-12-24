// What a build says about the person's source, in a form an app can show beside the line (§58.3). A diagnostic is about
// the source; an error of Build is about anything else, such as a module that can't be fetched.

package goapp

import (
	"errors"
	"fmt"
	"go/scanner"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// One fault in the source.
type Diagnostic struct {
	// the file's path in the source folder, or a module's file as module@version/path; empty when no file is at fault
	File string `json:"file,omitempty"`
	// 1-based; zero when it isn't known
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message"`
	// true for a file of a module, which the person doesn't edit
	InModule bool `json:"inModule,omitempty"`
	// an imported package that no module of go.mod has. The app offers to add the module, and builds with AddModules
	MissingImport string `json:"missingImport,omitempty"`
}

// In the form Go's own tools print.
func (self *Diagnostic) String() string {
	switch {
	case self.File == "":
		return self.Message
	case self.Line == 0:
		return self.File + ": " + self.Message
	case self.Column == 0:
		return fmt.Sprintf("%s:%d: %s", self.File, self.Line, self.Message)
	default:
		return fmt.Sprintf("%s:%d:%d: %s", self.File, self.Line, self.Column, self.Message)
	}
}

// The error of a build that stopped at the source.
type SourceError struct {
	Diagnostics []*Diagnostic
}

func (self *SourceError) Error() string {
	lines := []string{}
	for _, diagnostic := range self.Diagnostics {
		lines = append(lines, diagnostic.String())
	}
	return strings.Join(lines, "\n")
}

func sourceErrorf(file string, format string, args ...any) *SourceError {
	return &SourceError{Diagnostics: []*Diagnostic{{File: file, Message: fmt.Sprintf(format, args...)}}}
}

func sourceErrorAt(position token.Position, format string, args ...any) *SourceError {
	return &SourceError{Diagnostics: []*Diagnostic{
		{File: position.Filename, Line: position.Line, Column: position.Column, Message: fmt.Sprintf(format, args...)},
	}}
}

// The parser's errors, which name files as the build's context opened them.
func sourceErrorOfParse(err error) (*SourceError, bool) {
	list := scanner.ErrorList{}
	if !errors.As(err, &list) {
		return nil, false
	}
	sourceErr := &SourceError{}
	for _, parseErr := range list {
		sourceErr.Diagnostics = append(sourceErr.Diagnostics, &Diagnostic{
			File: parseErr.Pos.Filename, Line: parseErr.Pos.Line, Column: parseErr.Pos.Column, Message: parseErr.Msg,
		})
	}
	return sourceErr, true
}

var toolPosition = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^(?:\./)?([^:]+):([0-9]+)(?::([0-9]+))?: (.*)$`)
})

// The compiler's messages: one for each line that begins with a position, with the indented lines after it.
func parseToolOutput(output string) []*Diagnostic {
	diagnostics := []*Diagnostic{}
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		if match := toolPosition().FindStringSubmatch(line); match != nil {
			diagnostic := &Diagnostic{File: match[1], Message: match[4]}
			diagnostic.Line, _ = strconv.Atoi(match[2])
			diagnostic.Column, _ = strconv.Atoi(match[3])
			diagnostics = append(diagnostics, diagnostic)
			continue
		}
		if (line[0] == '\t' || line[0] == ' ') && len(diagnostics) != 0 {
			last := diagnostics[len(diagnostics)-1]
			last.Message += "\n" + line
			continue
		}
		diagnostics = append(diagnostics, &Diagnostic{Message: line})
	}
	return diagnostics
}
