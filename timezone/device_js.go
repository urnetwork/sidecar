//go:build js

// Read the browser's zone.

package timezone

import "syscall/js"

// The browser's word for it: Go has the offset alone.
func deviceName() string {
	intl := js.Global().Get("Intl")
	if intl.Type() != js.TypeObject {
		return ""
	}
	name := intl.Get("DateTimeFormat").New().Call("resolvedOptions").Get("timeZone")
	if name.Type() != js.TypeString {
		return ""
	}
	return name.String()
}
