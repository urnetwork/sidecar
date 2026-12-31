// No caller fills the log: what comes again isn't written again, and what is too much is counted.

package tunhelper

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// A log whose hour the test moves, and the lines it wrote.
func newTestLog() (log *Log, now *time.Time, lines *[]string) {
	now, lines = &time.Time{}, &[]string{}
	*now = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	log = NewLog(func(line string) { *lines = append(*lines, line) })
	log.now = func() time.Time { return *now }
	return log, now, lines
}

func TestLogSaysEachReasonOnce(t *testing.T) {
	log, _, lines := newTestLog()
	first, second := log.Tunnel(), log.Tunnel()
	for range 1000 {
		// two that take turns are no news either
		first.Print("refused one way")
		first.Print("refused another way")
	}
	second.Print("refused one way")
	first.End()
	second.End()
	log.End()
	if want := []string{"refused one way", "refused another way", "refused one way"}; !slices.Equal(*lines, want) {
		t.Errorf("%q", *lines)
	}
}

func TestLogHasAMostForATunnel(t *testing.T) {
	log, _, lines := newTestLog()
	tunnel := log.Tunnel()
	for i := range logTunnelMaxCount + 1000 {
		tunnel.Print(fmt.Sprintf("reason %d", i))
	}
	tunnel.End()
	tunnel.End()
	if len(*lines) != logTunnelMaxCount+1 || (*lines)[logTunnelMaxCount] != "more lines of this connection, left out: 1000" {
		t.Errorf("%d lines, the last %q", len(*lines), (*lines)[len(*lines)-1])
	}
	// the next tunnel's are its own
	log.Tunnel().Print("reason 0")
	if (*lines)[len(*lines)-1] != "reason 0" {
		t.Errorf("the last line is %q", (*lines)[len(*lines)-1])
	}
}

func TestLogHasAMostForAnHour(t *testing.T) {
	log, now, lines := newTestLog()
	call := func() {
		tunnel := log.Tunnel()
		tunnel.Print("a tunnel is open")
		tunnel.End()
	}
	for range logHourMaxCount + 50 {
		call()
	}
	if len(*lines) != logHourMaxCount {
		t.Fatalf("%d lines in an hour", len(*lines))
	}
	*now = now.Add(time.Hour)
	call()
	if want := []string{"more lines in an hour, left out: 50", "a tunnel is open"}; !slices.Equal((*lines)[logHourMaxCount:], want) {
		t.Errorf("the next hour has %q", (*lines)[logHourMaxCount:])
	}
	for range logHourMaxCount {
		call()
	}
	log.End()
	log.End()
	if last := (*lines)[len(*lines)-1]; len(*lines) != 2*logHourMaxCount+2 || last != "more lines in an hour, left out: 1" {
		t.Errorf("%d lines, the last %q", len(*lines), last)
	}
}
