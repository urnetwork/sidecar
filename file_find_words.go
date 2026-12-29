//go:build !ios_extension && !sidecar_http

// The words a find says beside its results, the same on every surface: what it
// withheld, and what it did not search and why (DESIGN-COMPUTE §39.11).
package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// What the line about repos that answered from this device alone begins with.
const fileOfflinePrefix = "Offline: "

// What the line about repos whose names this device put away ends with: the act that reads them (FileFindArgs.More).
const fileAwayAct = ": Search more"

// How many matches the caller did not get because an untrusted writer or a
// tainted run made them. Empty where none was.
func (self *FileFindResult) WithheldLine() string {
	switch self.Withheld {
	case 0:
		return ""
	case 1:
		return "1 file from an untrusted writer withheld"
	}
	return fmt.Sprintf("%d files from untrusted writers withheld", self.Withheld)
}

// How many repos the find passed over because this device put their names away.
// where is the device in words, "on this phone".
func fileReposAway(count int, where string) string {
	if count == 1 {
		return "1 repo not searched " + where + fileAwayAct
	}
	return fmt.Sprintf("%d repos not searched %s%s", count, where, fileAwayAct)
}

// The one line of a find's coverage that Search more answers, "" where nothing is left to search so.
func fileAwayLine(coverage []string) string {
	at := slices.IndexFunc(coverage, func(line string) bool { return strings.HasSuffix(line, fileAwayAct) })
	if at < 0 {
		return ""
	}
	return coverage[at]
}

// The moment a device last knew a ref's names were current, as its person
// reads it: the time alone today, and the day before it otherwise.
func fileAsOf(at, now time.Time) string {
	at = at.In(now.Location())
	switch {
	case at.Year() != now.Year():
		return at.Format("Jan 2, 2006 15:04")
	case at.YearDay() != now.YearDay():
		return at.Format("Jan 2 15:04")
	}
	return at.Format("15:04")
}

// Adds the hosts a person's find did not ask to what it says of the repos. A
// device that is offline says both in one line.
func fileHostsCoverage(coverage, hosts []string) []string {
	if len(hosts) == 0 {
		return coverage
	}
	line := strings.Join(hosts, ", ") + " not searched"
	coverage = slices.Clone(coverage)
	for i, held := range coverage {
		if strings.HasPrefix(held, fileOfflinePrefix) {
			coverage[i] = held + "; " + line
			return coverage
		}
	}
	return append(coverage, line)
}
