//go:build !linux && !darwin

// The leftovers check reads processes and sockets on Linux and macOS alone (case_close_leftovers.go); elsewhere it
// says so, and the check fails rather than passing on nothing.

package sidecartest

import "errors"

var errCaseLeftoversPlatform = errors.New("this platform's processes and sockets are not read")

func caseProcesses() (map[int]*caseProcess, error) {
	return nil, errCaseLeftoversPlatform
}

func caseOpenSockets() ([]caseSocket, error) {
	return nil, errCaseLeftoversPlatform
}
