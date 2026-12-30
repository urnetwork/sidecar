package curl

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

var weekdays = strings.Fields("mon tue wed thu fri sat sun")
var longWeekdays = strings.Fields("monday tuesday wednesday thursday friday saturday sunday")
var months = strings.Fields("jan feb mar apr may jun jul aug sep oct nov dec")

// The zones that dates name, in minutes from the first meridian eastwards.
var zoneMinutes = map[string]int{
	"gmt": 0, "ut": 0, "utc": 0, "wet": 0, "bst": 60, "wat": -60, "ast": -240, "adt": -180, "est": -300, "edt": -240,
	"cst": -360, "cdt": -300, "mst": -420, "mdt": -360, "pst": -480, "pdt": -420, "yst": -540, "ydt": -480, "hst": -600,
	"hdt": -540, "cat": -600, "ahst": -600, "nt": -660, "idlw": -720, "cet": 60, "met": 60, "mewt": 60, "mest": 120,
	"cest": 120, "mesz": 120, "fwt": 60, "fst": 120, "eet": 120, "wast": 420, "wadt": 480, "cct": 480, "jst": 540,
	"east": 600, "eadt": 660, "gst": 600, "nzt": 720, "nzst": 720, "nzdt": 780, "idle": 720,
}

// Reads a date as curl_getdate does, in whatever order its parts stand: a day, a month and a year, and a time, a weekday and a
// zone where it has them. One without a zone is GMT.
func parseDate(text string) (at time.Time, ok bool) {
	year, month, day, zone := -1, -1, -1, 0
	hasZone, hasWeekday, clock := false, false, time.Duration(-1)
	wantsYear := false
	for i, count := 0, 0; i < len(text) && count < 6; {
		b := text[i]
		start := i
		switch {
		case isLetter(b):
			for i < len(text) && isLetter(text[i]) {
				i++
			}
			word := strings.ToLower(text[start:i])
			minutes, isZone := zoneMinutes[word]
			at := slices.Index(months, word[:min(len(word), 3)])
			switch {
			case !hasWeekday && (slices.Contains(weekdays, word) || slices.Contains(longWeekdays, word)):
				hasWeekday = true
			case month < 0 && len(word) == 3 && at != -1:
				month = at + 1
			case !hasZone && isZone:
				hasZone, zone = true, minutes
			case !hasZone && len(word) == 1 && word != "j":
				// the military zones, of which only z is met
				hasZone, zone = true, militaryMinutes(word[0])
			default:
				return time.Time{}, false
			}
			count++
		case isDigit(b):
			for i < len(text) && isDigit(text[i]) {
				i++
			}
			if clock < 0 && i < len(text) && text[i] == ':' {
				read, end, ok := parseClock(text, start)
				if !ok {
					return time.Time{}, false
				}
				clock, i = read, end
				count++
				break
			}
			digits := text[start:i]
			number, err := strconv.Atoi(digits)
			if err != nil {
				return time.Time{}, false
			}
			isOffset := !hasZone && 0 < start && (text[start-1] == '+' || text[start-1] == '-') && len(digits) == 4 && number <= 1400
			switch {
			case isOffset:
				hasZone, zone = true, number/100*60+number%100
				if text[start-1] == '-' {
					zone = -zone
				}
			case len(digits) == 8 && year < 0 && month < 0 && day < 0:
				year, month, day = number/10000, number/100%100, number%100
			case !wantsYear && day < 0 && 0 < number && number < 32:
				day, wantsYear = number, true
			case year < 0:
				if year = number; year < 100 {
					if year += 2000; 2070 < year {
						year -= 100
					}
				}
				if day < 0 {
					wantsYear = false
				}
			default:
				return time.Time{}, false
			}
			count++
		default:
			i++
		}
	}
	if year < 1583 || month < 1 || 12 < month || day < 1 || 31 < day {
		return time.Time{}, false
	}
	return time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC).Add(max(clock, 0) - time.Duration(zone)*time.Minute), true
}

// A time of day, hh:mm or hh:mm:ss, and where it ends.
func parseClock(text string, start int) (clock time.Duration, end int, ok bool) {
	parts := []int{}
	for end = start; len(parts) < 3; end++ {
		first := end
		for end < len(text) && isDigit(text[end]) && end-first < 2 {
			end++
		}
		number, err := strconv.Atoi(text[first:end])
		if err != nil {
			return 0, 0, false
		}
		parts = append(parts, number)
		if end == len(text) || text[end] != ':' {
			break
		}
	}
	if len(parts) < 2 || 23 < parts[0] || 59 < parts[1] || 2 < len(parts) && 60 < parts[2] {
		return 0, 0, false
	}
	clock = time.Duration(parts[0])*time.Hour + time.Duration(parts[1])*time.Minute
	if 2 < len(parts) {
		clock += time.Duration(parts[2]) * time.Second
	}
	return clock, end, true
}

func militaryMinutes(letter byte) int {
	switch {
	case letter == 'z':
		return 0
	case letter < 'j':
		return -60 * int(letter-'a'+1)
	case letter < 'n':
		return -60 * int(letter-'a')
	}
	return 60 * int(letter-'n'+1)
}

func isLetter(b byte) bool { return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' }
func isDigit(b byte) bool  { return '0' <= b && b <= '9' }
