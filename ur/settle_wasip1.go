//go:build wasip1 && !ur_standin

package ur

// for the linkname
import _ "unsafe"

// Runs the other goroutines until all of them wait, and tells the host when the next timer is due. It is in the runtime
// that Go apps are built with (gotoolchain/library), and the last thing that an export does.
//
//go:linkname settle runtime.hostSettle
func settle()
