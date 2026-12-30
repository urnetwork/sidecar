//go:build ios

package timezone

import "os"

// Go has UTC on an iPhone. The system's own library reads this link.
func deviceName() string {
	for _, path := range []string{"/var/db/timezone/localtime", "/etc/localtime"} {
		if target, err := os.Readlink(path); err == nil {
			return target
		}
	}
	return ""
}
