//go:build !sidecar_http

package sidecar

import "github.com/urnetwork/connect"

// Runs a read for the device list on its own goroutine, whose panic connect reports.
func goWorkerUseRead(read func()) {
	go connect.HandleError(read)
}
