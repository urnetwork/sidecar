// What a helper writes of its callers, held so that none of them can fill the disk with it: each line once for each
// connection, however often it comes, and no more than so many lines for a connection and in an hour. What is left out is
// counted, and one line says how many.

package tunhelper

import (
	"fmt"
	"sync"
	"time"
)

const (
	logTunnelMaxCount = 16
	logHourMaxCount   = 120
)

// A helper's log.
type Log struct {
	print func(line string)
	now   func() time.Time

	stateLock    sync.Mutex
	hourBegan    time.Time
	count        int
	leftOutCount int
}

// A log whose lines go to print, one call after the other.
func NewLog(print func(line string)) *Log {
	return &Log{print: print, now: time.Now}
}

// Writes a line of the helper's own, unless the hour has its most already.
func (self *Log) Print(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if now := self.now(); self.hourBegan.IsZero() || time.Hour <= now.Sub(self.hourBegan) {
		self.sayLeftOutWithLock()
		self.hourBegan, self.count = now, 0
	}
	if logHourMaxCount <= self.count {
		self.leftOutCount += 1
		return
	}
	self.count += 1
	self.print(line)
}

// Says how many lines were left out and not yet named. Nothing is written after it.
func (self *Log) End() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sayLeftOutWithLock()
}

func (self *Log) sayLeftOutWithLock() {
	if 0 < self.leftOutCount {
		self.print(fmt.Sprintf("more lines in an hour, left out: %d", self.leftOutCount))
		self.leftOutCount = 0
	}
}

// The lines of one connection, and so of one tunnel, which one goroutine at a time writes.
type TunnelLog struct {
	log          *Log
	said         map[string]bool
	leftOutCount int
}

func (self *Log) Tunnel() *TunnelLog {
	return &TunnelLog{log: self, said: map[string]bool{}}
}

// Writes a line, unless the connection has it already, or its most.
func (self *TunnelLog) Print(line string) {
	if self.said[line] {
		return
	}
	if logTunnelMaxCount <= len(self.said) {
		self.leftOutCount += 1
		return
	}
	self.said[line] = true
	self.log.Print(line)
}

// Says how many lines beyond the most were left out.
func (self *TunnelLog) End() {
	if 0 < self.leftOutCount {
		self.log.Print(fmt.Sprintf("more lines of this connection, left out: %d", self.leftOutCount))
		self.leftOutCount = 0
	}
}
