//go:build (!js || !wasm || !sidecar_page) && !ios_extension && !sidecar_http

// Generic JavaScript builds cannot act as the enrolled member Worker.
package sidecar

// Other platforms retain their own bindings.
const sidecarEnrolledPageLeg = false
