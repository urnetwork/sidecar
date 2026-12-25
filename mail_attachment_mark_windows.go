//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"os"
)

// Marks the file at path as one from the internet zone, as a browser's download is: Windows then warns before a program in
// it runs, and Office opens it in Protected View.
func markMailAttachment(path string) error {
	return os.WriteFile(path+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o600)
}
