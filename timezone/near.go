// Suggest known zones for an unfamiliar place name.

package timezone

import (
	"cmp"
	"slices"
	"strings"
)

// The most names that Near gives.
const nearMaxCount = 5

// The zones that people mean by a name that is an offset: none is a zone's own, and some are said in several places.
var zonesOfOffsetNames = map[string][]string{
	"et": {"America/New_York"}, "est": {"America/New_York"}, "edt": {"America/New_York"}, "eastern": {"America/New_York"},
	"ct": {"America/Chicago"}, "cst": {"America/Chicago", "Asia/Shanghai"}, "cdt": {"America/Chicago"}, "central": {"America/Chicago"},
	"mt": {"America/Denver", "America/Phoenix"}, "mst": {"America/Denver", "America/Phoenix"}, "mdt": {"America/Denver"}, "mountain": {"America/Denver", "America/Phoenix"},
	"pt": {"America/Los_Angeles"}, "pst": {"America/Los_Angeles", "Asia/Manila"}, "pdt": {"America/Los_Angeles"}, "pacific": {"America/Los_Angeles"},
	"akst": {"America/Anchorage"}, "akdt": {"America/Anchorage"}, "hst": {"Pacific/Honolulu"},
	"bst": {"Europe/London"}, "wet": {"Europe/Lisbon"}, "west": {"Europe/Lisbon"},
	"cet": {"Europe/Berlin", "Europe/Paris", "Europe/Madrid", "Europe/Rome"}, "cest": {"Europe/Berlin", "Europe/Paris", "Europe/Madrid", "Europe/Rome"},
	"eet": {"Europe/Athens", "Europe/Helsinki", "Europe/Kyiv"}, "eest": {"Europe/Athens", "Europe/Helsinki", "Europe/Kyiv"}, "msk": {"Europe/Moscow"},
	"ist": {"Asia/Kolkata", "Europe/Dublin", "Asia/Jerusalem"}, "jst": {"Asia/Tokyo"}, "kst": {"Asia/Seoul"}, "sgt": {"Asia/Singapore"}, "hkt": {"Asia/Hong_Kong"},
	"aest": {"Australia/Sydney", "Australia/Brisbane"}, "aedt": {"Australia/Sydney"}, "acst": {"Australia/Adelaide", "Australia/Darwin"}, "awst": {"Australia/Perth"},
	"nzst": {"Pacific/Auckland"}, "nzdt": {"Pacific/Auckland"}, "brt": {"America/Sao_Paulo"},
}

// The names that somebody may have meant by one that is no zone's, the likeliest first: that of a city without its
// continent, a slip of the hand, a name for an offset. None where nothing is near.
func Near(name string) []string {
	word := fold(name)
	if word == "" || nameMaxByteCount < len(word) {
		return nil
	}
	offsetName := strings.TrimSuffix(strings.TrimSuffix(word, "_time"), "_standard")
	if zones := zonesOfOffsetNames[offsetName]; zones != nil {
		return slices.Clone(zones)
	}
	continent, city := cutLast(word)
	plain := strings.NewReplacer("-", "", "_", "")
	near := nearCities(func(candidate string) bool { return plain.Replace(candidate) == plain.Replace(city) })
	if len(near) == 0 && 2 < len(city) {
		near = nearCities(func(candidate string) bool {
			return strings.HasPrefix(candidate, city) || strings.HasSuffix(candidate, "_"+city)
		})
	}
	for most := 1; len(near) == 0 && most <= min(3, len(city)/3); most++ {
		near = nearCities(func(candidate string) bool { return editDistance(city, candidate) <= most })
	}
	// the one of the continent that was named goes first
	slices.SortStableFunc(near, func(a string, b string) int {
		aContinent, _ := cutLast(fold(a))
		bContinent, _ := cutLast(fold(b))
		return cmp.Compare(editDistance(continent, aContinent), editDistance(continent, bContinent))
	})
	return near[:min(len(near), nearMaxCount)]
}

// The zones whose city is near.
func nearCities(isNear func(city string) bool) []string {
	near := []string{}
	for _, name := range names() {
		if _, city := cutLast(fold(name)); isNear(city) {
			near = append(near, name)
		}
	}
	return near
}

// What stands before the last / of a name, and after it.
func cutLast(name string) (string, string) {
	if i := strings.LastIndexByte(name, '/'); 0 <= i {
		return name[:i], name[i+1:]
	}
	return "", name
}

// How many letters have to be put in, taken out, changed or swapped with the next to make one word of the other.
func editDistance(one string, two string) int {
	rows := make([][]int, len(one)+1)
	for i := range rows {
		rows[i] = make([]int, len(two)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(one); i++ {
		for j := 1; j <= len(two); j++ {
			cost := 1
			if one[i-1] == two[j-1] {
				cost = 0
			}
			rows[i][j] = min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+cost)
			if 1 < i && 1 < j && one[i-1] == two[j-2] && one[i-2] == two[j-1] {
				rows[i][j] = min(rows[i][j], rows[i-2][j-2]+1)
			}
		}
	}
	return rows[len(one)][len(two)]
}
