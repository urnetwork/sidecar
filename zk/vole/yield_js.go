//go:build js

package vole

import "time"

// Go's wasm runs on the thread that calls it: a sleep lets that thread's event loop take a turn, so a Worker that proves
// still reads a cancel message.
func defaultYield() func() {
	return func() { time.Sleep(time.Millisecond) }
}
