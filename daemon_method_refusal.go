//go:build !js && !ios_extension

// The refusals of an agent's shell by the dispatch (daemon_method_rules.go), which an app reads too: one that a person's
// agent started is itself below that agent, and says that the act is the person's.

package sidecar

import "errors"

var (
	// A method an agent's shell called that is the person's alone. The text is for the person too: while a caller is judged
	// by the names above it (daemon_content_guard.go), theirs under a node is refused as an agent's.
	ErrDaemonMethodPersonOnly = errors.New("this is for the person alone. Run it in a terminal of its own, which neither an agent nor node started, or do it in the app. An agent asks the person to do that")
	// A method an agent's shell called that no row judges.
	ErrDaemonMethodUnruled = errors.New("an agent's shell can't call this method. Run it in a terminal of its own, which neither an agent nor node started, or do it in the app. An agent asks the person to do that")
)
