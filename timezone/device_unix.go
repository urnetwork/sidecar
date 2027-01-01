//go:build unix && !android && !ios

// Read the device zone from the environment or system files.

package timezone

import (
	"os"
	"strings"
	"time"
)

// The name that TZ gives, else the one that /etc/localtime links to. /etc/timezone has it where that is a file, as in
// many containers, and counts only while it keeps the time that the file does.
func deviceName() string {
	if local := time.Local.String(); local != "Local" {
		return local
	}
	if path, err := os.Readlink("/etc/localtime"); err == nil {
		return path
	}
	text, err := os.ReadFile("/etc/timezone")
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(string(text))
	zone, err := Load(name)
	if err != nil || !sameTimes(zone, time.Local) {
		return ""
	}
	return name
}

// Whether two zones have the same offsets in winter and in summer.
func sameTimes(one *time.Location, two *time.Location) bool {
	for month := time.January; month <= time.December; month++ {
		at := time.Date(2026, month, 1, 0, 0, 0, 0, time.UTC)
		_, oneOffset := at.In(one).Zone()
		_, twoOffset := at.In(two).Zone()
		if oneOffset != twoOffset {
			return false
		}
	}
	return true
}
