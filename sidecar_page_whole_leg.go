//go:build js && wasm && sidecar_page && sidecar_page_whole && !ios_extension && !sidecar_http

// ur.io's page program with the storage service in it (sdk's js/Makefile, build_sidecar_whole_wasm): the page Worker runs it
// in the place of the smaller one while the storage that this browser holds moves to a plan's hosted storage, since the
// mover (storage_upgrade.go) holds the store open.

package sidecar

const sidecarPageWholeLeg = true
