//go:build js

package sidecar

import "syscall/js"

// Whether the browser says that its device has no network at all. False where it says nothing of it.
func browserOffline() bool {
	navigator := js.Global().Get("navigator")
	if navigator.Type() != js.TypeObject {
		return false
	}
	onLine := navigator.Get("onLine")
	return onLine.Type() == js.TypeBoolean && !onLine.Bool()
}
