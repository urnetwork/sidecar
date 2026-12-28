//go:build sidecar_http

package sidecar

// identity_worker_use_go.go on the leg that links no connect.
func goWorkerUseRead(read func()) {
	go read()
}
