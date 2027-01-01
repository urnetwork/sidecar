//go:build android

// Read the zone available to an Android host.

package timezone

import (
	"os/exec"
	"strings"
	"sync"
)

// Go has UTC on Android. The system's setting is a property, which every app may read.
var deviceName = sync.OnceValue(func() string {
	text, err := exec.Command("/system/bin/getprop", "persist.sys.timezone").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(text))
})
