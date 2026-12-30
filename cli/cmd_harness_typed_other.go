//go:build !darwin && !linux

package cli

// Nothing here tells a command that a person typed from one that a program started, so ur asks at the terminal.
func urTypedHere(words ...string) (typed bool, foreground bool) {
	return false, true
}
