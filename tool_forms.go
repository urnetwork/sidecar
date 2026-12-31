//go:build !ios_extension && !sidecar_http

// The one reader and the one writer of an id and of a time (DESIGN-COMPUTE §31.5's table; CO-253). evs_repo_named.go has
// them for repositories and files.
//
// Written: an id in lower-case with its dashes, a time in RFC 3339 to the second in UTC. Taken as well: an id in upper-case
// or without dashes, and its start where the caller looks among things that it can read; a time in another zone, a date and
// milliseconds. A record, a card, a branch and a file's name keep 32 digits, and their writers their own functions.

package sidecar

import (
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	ErrToolId       = errors.New("an id is 32 hexadecimal digits, with dashes or without")
	ErrToolIdShared = errors.New("more than one has an id that begins so: give the whole id")
	ErrToolTime     = errors.New("a time is like 2026-12-29T15:12:00Z")
	// The time of day of a place that the text doesn't name.
	ErrToolTimeZone = errors.New("in which zone is that time? End it with Z or an offset, as 2026-12-29T15:12:00Z")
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

// Whether text names id, in either form.
func ToolIdNames(text string, id Id) bool {
	named, err := ParseId(text)
	return err == nil && named == id
}

// Whether two texts name one id, each in either form. Texts that are no id are the same only when they are equal.
func ToolIdSame(a string, b string) bool {
	return ToolIdDigits(a) == ToolIdDigits(b)
}

// ToolIdSame of two texts <kind>:<id>, of one kind.
func ToolKindIdSame(a string, b string) bool {
	kindA, idA, _ := strings.Cut(a, ":")
	kindB, idB, _ := strings.Cut(b, ":")
	return kindA == kindB && ToolIdSame(idA, idB)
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

// A time as every tool writes it, "" for none.
func ToolTimeText(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

// A time that is kept as milliseconds, as every tool writes it. 0 is none.
func ToolMillisText(millis int64) string {
	if millis == 0 {
		return ""
	}
	return ToolTimeText(time.UnixMilli(millis))
}

// A time that a caller gave, the zero time for "". A date is the start of that day in UTC, or its end where isEnd.
func ParseToolTime(text string, isEnd bool) (time.Time, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return time.Time{}, nil
	}
	if at, err := time.Parse(time.RFC3339Nano, strings.ToUpper(text)); err == nil {
		return at, nil
	}
	if day, err := time.Parse(time.DateOnly, text); err == nil {
		if isEnd {
			return day.AddDate(0, 0, 1).Add(-time.Nanosecond), nil
		}
		return day, nil
	}
	if millis, err := strconv.ParseInt(text, 10, 64); err == nil && toolMillisMin <= millis && millis < toolMillisEnd {
		return time.UnixMilli(millis).UTC(), nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", time.DateTime, "2006-01-02 15:04"} {
		if _, err := time.Parse(layout, text); err == nil {
			return time.Time{}, ErrToolTimeZone
		}
	}
	return time.Time{}, ErrToolTime
}

// Whether err says what is wrong with an id, a time or a place that a caller gave, in words it may read.
func IsToolFormError(err error) bool {
	return IsEvsPlaceError(err) || errors.Is(err, ErrToolId) || errors.Is(err, ErrToolIdShared) || errors.Is(err, ErrToolTime) || errors.Is(err, ErrToolTimeZone)
}

// The whole numbers that are taken for milliseconds: of the years 2001 to 2286, so that none is a count of seconds or a year.
const (
	toolMillisMin = 1_000_000_000_000
	toolMillisEnd = 10_000_000_000_000
)
