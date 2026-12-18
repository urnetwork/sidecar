//go:build !darwin && !linux && !windows

// Do not read a file editor request from a pipe on unsupported hosts.
package main

import (
	"bufio"
	"time"
)

// There is no controlling terminal on this leg.
func urFileSurface(urTty) (*bufio.Reader, int, int, error) { return nil, 0, 0, errUrNoTty }

// Retain one terminal reader while still allowing idle editor updates.
func urFileInputReady(input int, remaining time.Duration) (bool, error) {
	return false, errUrNoTty
}
