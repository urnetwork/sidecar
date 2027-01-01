// Resolve the device's zone once its host supplies a name.

package timezone

import (
	"strings"
	"time"
)

// This device's own zone by its name, "" where the system tells an offset alone, or nothing: an offset is no zone, since
// it doesn't say when summer time begins.
func Device() string {
	name := deviceName()
	if _, within, ok := strings.Cut(name, "/zoneinfo/"); ok {
		name = within
	}
	for _, folder := range []string{"posix/", "right/"} {
		name = strings.TrimPrefix(name, folder)
	}
	resolved, ok := Resolve(name)
	if !ok {
		return ""
	}
	return resolved
}

// The zone that this device's clock is set to, the system's own where it has no name.
func DeviceLocation() *time.Location {
	if zone, err := Load(Device()); err == nil {
		return zone
	}
	return time.Local
}
