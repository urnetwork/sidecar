// Read the current Windows time zone name.

package timezone

import "golang.org/x/sys/windows/registry"

// Windows has names of its own (zones_windows.go).
func deviceName() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	name, _, err := key.GetStringValue("TimeZoneKeyName")
	if err != nil {
		return ""
	}
	return windowsZone(name)
}
