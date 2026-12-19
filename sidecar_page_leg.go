//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

// The full ur.io Worker uses a distinct platform build.
package sidecar

// Each host separately requires live membership and current rights.
const sidecarEnrolledPageLeg = true
