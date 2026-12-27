package sidecar

import (
	"fmt"
	"strings"
	"sync"
)

// A logger that keeps every line, safe for concurrent use.
type testLineLogger struct {
	stateLock sync.Mutex
	lines     []string
}

func (self *testLineLogger) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

func (self *testLineLogger) Info(args ...any) {
	self.add(fmt.Sprint(args...))
}

func (self *testLineLogger) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *testLineLogger) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *testLineLogger) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *testLineLogger) V(level int32) Verbose {
	return testLineVerbose{log: self}
}

func (self *testLineLogger) text() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return strings.Join(self.lines, "\n")
}

type testLineVerbose struct {
	log *testLineLogger
}

func (self testLineVerbose) Enabled() bool {
	return true
}

func (self testLineVerbose) Info(args ...any) {
	self.log.Info(args...)
}

func (self testLineVerbose) Infof(format string, args ...any) {
	self.log.Infof(format, args...)
}
