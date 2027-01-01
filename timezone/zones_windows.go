// Translate Windows zone names into names in the bundled data.

package timezone

import (
	_ "embed"
	"strings"
)

// A Windows name, a tab and ours, from Unicode's table, for the 131 that are a place, and UTC.
//
//go:embed windows_zones.txt
var windowsZonesText string

// Look up the equivalent place for a Windows time zone name.
func windowsZone(name string) string {
	for line := range strings.Lines(windowsZonesText) {
		if windows, ours, ok := strings.Cut(strings.TrimSpace(line), "\t"); ok && strings.EqualFold(windows, name) {
			return ours
		}
	}
	return ""
}
