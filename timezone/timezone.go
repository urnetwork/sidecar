// Package timezone has the zones that a network's times are read and written in (DESIGN-COMPUTE §31.5; CO-265): their
// names, the zone of this device, and one writer and one reader of a time. It asks no network and depends on nothing of
// ours, so every other package may use it.
//
// A time is written for a person and for a model as 2026-12-29T09:12:00-06:00, with the offset that the zone has then,
// and never in UTC, which people find hard to read. The data of all zones is in the program, since Windows, the page and
// the phones have none that Go finds.
package timezone

import (
	_ "embed"
	"errors"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
)

// The longest name of a zone, far over that of the longest there is.
const nameMaxByteCount = 64

var ErrUnknown = errors.New("there is no such time zone")

// One name a line, as the zone data that Go ships has them, without those that are an offset and no place (EST, Etc/GMT+6).
//
//go:embed names.txt
var namesText string

var names = sync.OnceValue(func() []string { return strings.Fields(namesText) })

// Each name by its folded form.
var foldedNames = sync.OnceValue(func() map[string]string {
	folded := make(map[string]string, len(names()))
	for _, name := range names() {
		folded[fold(name)] = name
	}
	for _, name := range []string{"etc/utc", "etc/uct", "etc/zulu", "etc/universal", "uct", "zulu", "universal", "gmt", "etc/gmt"} {
		folded[name] = "UTC"
	}
	return folded
})

// The names that Resolve gives, in alphabetical order.
func Names() []string { return append([]string(nil), names()...) }

// A name as it is compared: in lower-case, with _ for a space and nothing around it.
func fold(name string) string {
	return strings.ToLower(strings.Join(strings.FieldsFunc(name, func(c rune) bool { return c == ' ' || c == '_' || c == '\t' || c == '\n' }), "_"))
}

// Whether a text has the form of a zone's name. It says nothing of whether there is one: a later release may know it.
func IsName(name string) bool {
	if name == "" || nameMaxByteCount < len(name) || name[0] == '/' || strings.Contains(name, "..") {
		return false
	}
	return strings.IndexFunc(name, func(c rune) bool {
		return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.ContainsRune("_+-/.", c))
	}) < 0
}

// The zone's own name for one that is written another way: "america/new york" is America/New_York.
func Resolve(name string) (string, bool) {
	resolved, ok := foldedNames()[fold(name)]
	return resolved, ok
}

var loaded sync.Map

// The zone of a name, one that Resolve gives or that this device's own data has. ErrUnknown for any other, a newer
// release's among them.
func Load(name string) (*time.Location, error) {
	if zone, ok := loaded.Load(name); ok {
		return zone.(*time.Location), nil
	}
	if !IsName(name) || strings.EqualFold(name, "local") {
		return nil, ErrUnknown
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		return nil, ErrUnknown
	}
	if _, ok := Resolve(name); ok {
		// the others are anybody's text, and could be without end
		loaded.Store(name, zone)
	}
	return zone, nil
}
