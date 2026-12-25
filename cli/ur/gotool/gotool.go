// Package gotool is Go's compiler and linker inside ur, with the library that Go apps are built from (DESIGN-COMPUTE.md
// §58.3, Q-WASM-9). ur starts itself again for each call:
//
//	ur __go-tool <id> compile|link <the tool's arguments>
//
// No help names the command. A release's build puts the compiler in with an overlay, in place of linked.go
// (cmd/gotoolchain embed; cli/Makefile). Only the program ur may import this package, never the package cli: the desktop
// apps link that one, and have a compiler of their own.
//
// The call is served in init, before the rest of ur has started. Go initializes a package as soon as what it imports is
// ready, and this one imports the standard library alone, so a build of many packages doesn't wait for all of ur each
// time. Nothing else may be imported here.
package gotool

import (
	"fmt"
	"os"
	"strings"
)

const Command = "__go-tool"

// How a call ends whose id is another compiler's: ur was updated while the one that asks was running. Neither tool ends
// with it.
const ChangedExitCode = 86

// How an id begins. ur is also git-remote-ur, where git's words stand in the place of the command and the id.
const idPrefix = "h1:"

func init() {
	if len(os.Args) < 3 || os.Args[1] != Command || !strings.HasPrefix(os.Args[2], idPrefix) {
		return
	}
	if os.Args[2] != id {
		fmt.Fprintln(os.Stderr, "ur: this is another version of ur than the one that asks for its compiler")
		os.Exit(ChangedExitCode)
	}
	runTool(os.Args[3:])
}

// The hash of the compiler's source, empty in a ur that was built without it.
func Id() string {
	return id
}

// The library as a zip, with its manifest.json. Empty where Id is.
func Library() string {
	return library
}
