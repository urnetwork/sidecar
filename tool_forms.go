//go:build !ios_extension && !sidecar_http

// The one reader and the one writer of an id and of a time (DESIGN-COMPUTE §31.5's table; CO-253). evs_repo_named.go has
// them for repositories and files.
//
// Written: an id in lower-case with its dashes, a time in RFC 3339 to the second with the offset of the network's time zone
// (CO-265; config_time_zone.go). Taken as well: an id in upper-case or without dashes, and its start where the caller looks
// among things that it can read; a time with another offset, one without, which is by the network's clocks, a date, which is
// the network's day, and milliseconds. A record, a card, a branch and a file's name keep 32 digits, and their writers their own functions.

package sidecar

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/timezone"
)

var (
	ErrToolId       = errors.New("an id is 32 hexadecimal digits, with dashes or without")
	ErrToolIdShared = errors.New("more than one has an id that begins so: give the whole id")
	ErrToolTime     = timezone.ErrTime
	// An hour that the clocks have twice in autumn, or skip in spring. The error names the times that there are.
	ErrToolTimeOffset = timezone.ErrTimeOffset
)

// An id as every tool writes it, "" for none.
func ToolIdText(id Id) string {
	if id == (Id{}) {
		return ""
	}
	return id.String()
}

// The text of an id as every tool writes it, for a value that is kept as text. One that is no id stays.
func ToolIdTextOf(text string) string {
	id, err := ParseId(text)
	if err != nil {
		return text
	}
	return id.String()
}

// The text of an id in the 32 digits that a record, a card and a file's name have it in. One that is no id stays.
func ToolIdDigits(text string) string {
	id, err := ParseId(text)
	if err != nil {
		return text
	}
	return hex.EncodeToString(id.Bytes())
}

// A record entry's targets as its grammar has them (RECORD.md section 6.4), where a tool wrote an id with dashes.
func ToolRecordTargets(targets []string) []string {
	written := slices.Clone(targets)
	for i, target := range written {
		if kind, id, ok := strings.Cut(target, ":"); ok {
			written[i] = kind + ":" + ToolIdDigits(id)
		}
	}
	return written
}

// An id that a caller gave, whole.
func ParseToolId(text string) (Id, error) {
	id, err := ParseId(strings.TrimPrefix(strings.TrimSpace(text), repoIdPrefix))
	if err != nil || id == (Id{}) {
		return Id{}, ErrToolId
	}
	return id, nil
}

// An id that a caller gave, whole or as the start of one of known, which holds what this caller can read. Never for an
// approval, a grant, a recipient or anything that is removed.
func ParseToolIdStart(text string, known []Id) (Id, error) {
	if id, err := ParseToolId(text); err == nil {
		return id, nil
	}
	digits, isStart := repoIdStart(strings.TrimSpace(text))
	if !isStart {
		return Id{}, ErrToolId
	}
	found := Id{}
	for _, id := range known {
		if !strings.HasPrefix(strings.ReplaceAll(id.String(), "-", ""), digits) || id == found {
			continue
		}
		if found != (Id{}) {
			return Id{}, ErrToolIdShared
		}
		found = id
	}
	if found == (Id{}) {
		return Id{}, ErrToolId
	}
	return found, nil
}

// A time as every tool writes it, "" for none. A nil zone is UTC: a network of a test's, and the command line's lists, which
// don't have the network's zone yet.
func (self *TimeZone) TimeText(at time.Time) string {
	return timezone.Text(at, self.location())
}

// A time that is kept as milliseconds, as every tool writes it. 0 is none.
func (self *TimeZone) MillisText(millis int64) string {
	if millis == 0 {
		return ""
	}
	return self.TimeText(time.UnixMilli(millis))
}

// The day of a time that is kept as milliseconds. 0 is none.
func (self *TimeZone) DayText(millis int64) string {
	day, _, _ := strings.Cut(self.MillisText(millis), "T")
	return day
}

// The text of a time in this zone, for a value that is kept as text. One that is no time stays.
func (self *TimeZone) TextOf(text string) string {
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return text
	}
	return self.TimeText(at)
}

// A time that a caller gave, the zero time for "": see timezone.Parse.
func (self *TimeZone) Parse(text string, isEnd bool) (time.Time, error) {
	return timezone.Parse(text, isEnd, self.location())
}

func (self *TimeZone) location() *time.Location {
	if self == nil || self.Location == nil {
		return time.UTC
	}
	return self.Location
}

// A time in UTC, for the command line's lists.
func ToolTimeText(at time.Time) string {
	return (*TimeZone)(nil).TimeText(at)
}

// See ToolTimeText.
func ToolMillisText(millis int64) string {
	return (*TimeZone)(nil).MillisText(millis)
}

// Whether err says what is wrong with an id, a time or a place that a caller gave, in words it may read.
func IsToolFormError(err error) bool {
	return IsEvsPlaceError(err) || errors.Is(err, ErrToolId) || errors.Is(err, ErrToolIdShared) || errors.Is(err, ErrToolTime) || errors.Is(err, ErrToolTimeOffset)
}
