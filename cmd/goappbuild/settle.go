//go:build wasip1 && !ur_standin

package main

// for the linkname
import _ "unsafe"

// Runs the other goroutines until all of them wait, and tells the host when the next timer is due: the hook of the runtime
// that this is built with (cmd/gotoolchain/library), and the last thing that an export does.
//
//go:linkname settle runtime.hostSettle
func settle()
