//go:build !ios_extension

package sidecar

import (
	"os"
)

// Marks a file that came from outside, such as one out of a message, so Windows warns before it runs and Office opens it
// without its macros. A copy made by the system keeps the mark; one whose bytes are written anew does not. On a disk
// that holds no such marks it fails, and the file is there all the same.
func MarkFileFromInternet(path string) error {
	return os.WriteFile(path+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o600)
}
